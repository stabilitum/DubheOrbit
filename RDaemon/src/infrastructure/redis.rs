use std::num::NonZeroU64;
use std::time::Duration;

use deadpool_redis::redis::cmd;
use deadpool_redis::{
    Config as DeadpoolConfig, Connection, ConnectionAddr, ConnectionInfo, Pool, PoolConfig,
    RedisConnectionInfo, Runtime, Timeouts,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::RedisSection;
use crate::error::AppError;

const MAX_CACHE_KEY_BYTES: usize = 512;
const MAX_CACHE_KEY_PREFIX_BYTES: usize = 128;
const MAX_CACHE_KEY_SEGMENT_BYTES: usize = 128;
const MAX_REDIS_USERNAME_BYTES: usize = 128;

/// 由 `RedisStore::key` 生成的命名空间键，审计验证码入场标记使用此边界。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKey(String);

impl CacheKey {
    fn lease(&self) -> String {
        format!("{}:rebuild", self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RedisPoolStatus {
    pub max_size: usize,
    pub size: usize,
    pub available: usize,
    pub waiting: usize,
}

/// Optional single-node Redis access boundary.
///
/// Contract:
/// - Disabled mode never creates a pool and all network operations fail explicitly.
/// - Plain Redis connections are restricted to loopback hosts in this release.
/// - All cache operations require a validated, application-prefixed `CacheKey`.
/// - JSON payloads are bounded by `redis.maxValueBytes` before transmission.
/// - Complexity: O(k) key construction and O(n) JSON serialization; network command cost is
///   determined by Redis and payload size.
#[derive(Clone)]
pub struct RedisStore {
    enabled: bool,
    pool: Option<Pool>,
    key_prefix: String,
    max_value_bytes: usize,
}

impl RedisStore {
    pub fn new(config: &RedisSection) -> anyhow::Result<Self> {
        validate_key_prefix(&config.key_prefix)?;
        let max_value_bytes = config.effective_max_value_bytes();
        if !config.enabled {
            return Ok(Self {
                enabled: false,
                pool: None,
                key_prefix: config.key_prefix.clone(),
                max_value_bytes,
            });
        }

        validate_loopback_host(&config.host)?;
        if config.port == 0 {
            anyhow::bail!("redis.port must be positive");
        }
        validate_credentials(config)?;

        let connection_info = ConnectionInfo {
            addr: ConnectionAddr::Tcp(config.host.clone(), config.port),
            redis: RedisConnectionInfo {
                db: i64::from(config.database),
                username: non_empty(&config.username),
                password: non_empty(&config.password),
                ..RedisConnectionInfo::default()
            },
        };
        let mut pool_config = PoolConfig::new(config.pool.effective_max_connections());
        pool_config.timeouts = Timeouts {
            wait: Some(Duration::from_millis(
                config.pool.effective_wait_timeout_millis(),
            )),
            create: Some(Duration::from_millis(
                config.pool.effective_create_timeout_millis(),
            )),
            recycle: Some(Duration::from_millis(
                config.pool.effective_recycle_timeout_millis(),
            )),
        };
        let mut deadpool_config = DeadpoolConfig::from_connection_info(connection_info);
        deadpool_config.pool = Some(pool_config);
        let pool = deadpool_config.create_pool(Some(Runtime::Tokio1))?;

        Ok(Self {
            enabled: true,
            pool: Some(pool),
            key_prefix: config.key_prefix.clone(),
            max_value_bytes,
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn status(&self) -> Option<RedisPoolStatus> {
        self.pool.as_ref().map(|pool| {
            let status = pool.status();
            RedisPoolStatus {
                max_size: status.max_size,
                size: status.size,
                available: status.available,
                waiting: status.waiting,
            }
        })
    }

    /// Builds a prefixed, length- and charset-validated cache key.
    ///
    /// 审计入场标记采用 fail-closed：Redis 不可用时不得签发静默审计授权。
    pub fn key(&self, segments: &[&str]) -> Result<CacheKey, AppError> {
        if segments.is_empty() {
            return Err(AppError::BadRequest(
                "cache key requires at least one segment".to_string(),
            ));
        }
        let mut value = self.key_prefix.clone();
        for (index, segment) in segments.iter().enumerate() {
            validate_key_segment(segment)?;
            if index > 0 {
                value.push(':');
            }
            value.push_str(segment);
        }
        if value.len() > MAX_CACHE_KEY_BYTES {
            return Err(AppError::BadRequest("cache key is too long".to_string()));
        }
        Ok(CacheKey(value))
    }

    pub async fn acquire(&self) -> Result<Connection, AppError> {
        let pool = self
            .pool
            .as_ref()
            .ok_or_else(|| AppError::Cache("Redis is disabled".to_string()))?;
        pool.get().await.map_err(cache_error)
    }

    pub async fn ping(&self) -> Result<(), AppError> {
        let mut connection = self.acquire().await?;
        let response: String = cmd("PING")
            .query_async(&mut connection)
            .await
            .map_err(cache_error)?;
        if response != "PONG" {
            return Err(AppError::Cache(
                "unexpected Redis PING response".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn get_json<T>(&self, key: &CacheKey) -> Result<Option<T>, AppError>
    where
        T: DeserializeOwned,
    {
        let key = self.cache_key_str(key)?;
        let mut connection = self.acquire().await?;
        let payload: Option<Vec<u8>> = cmd("GET")
            .arg(key)
            .query_async(&mut connection)
            .await
            .map_err(cache_error)?;
        payload
            .map(|bytes| {
                if bytes.len() > self.max_value_bytes {
                    return Err(AppError::Cache(
                        "cached payload exceeds configured size limit".to_string(),
                    ));
                }
                serde_json::from_slice(&bytes)
                    .map_err(|error| AppError::Cache(format!("invalid cached JSON: {error}")))
            })
            .transpose()
    }

    /// 按请求顺序批量读取版本化文本。缺失、超限项均交由调用方回源。
    pub(crate) async fn read_batch(
        &self,
        keys: &[CacheKey],
    ) -> Result<Vec<Option<String>>, AppError> {
        let mut pipeline = deadpool_redis::redis::pipe();
        for key in keys {
            pipeline.cmd("GET").arg(self.cache_key_str(key)?);
        }
        let mut connection = self.acquire().await?;
        let mut values: Vec<Option<String>> = pipeline
            .query_async(&mut connection)
            .await
            .map_err(cache_error)?;
        for value in &mut values {
            if value
                .as_ref()
                .is_some_and(|v| v.len() > self.max_value_bytes)
            {
                *value = None;
            }
        }
        Ok(values)
    }

    /// 调用方必须使用包含对象版本的键。相同版本的并发回填只写一次。
    pub(crate) async fn populate_batch(
        &self,
        entries: &[(&CacheKey, &str)],
        ttl: NonZeroU64,
    ) -> Result<(), AppError> {
        let mut pipeline = deadpool_redis::redis::pipe();
        for (key, value) in entries {
            if value.len() <= self.max_value_bytes {
                pipeline
                    .cmd("SET")
                    .arg(self.cache_key_str(key)?)
                    .arg(*value)
                    .arg("EX")
                    .arg(ttl.get())
                    .arg("NX")
                    .ignore();
            }
        }
        let mut connection = self.acquire().await?;
        pipeline
            .query_async(&mut connection)
            .await
            .map_err(cache_error)
    }

    /// 为一个版本的投影申请短租约。竞争失败者等待持有者回填，进程退出后租约自行释放。
    pub(crate) async fn claim_rebuild(
        &self,
        key: &CacheKey,
        owner: uuid::Uuid,
    ) -> Result<bool, AppError> {
        self.cache_key_str(key)?;
        let mut connection = self.acquire().await?;
        let result = cmd("SET")
            .arg(key.lease())
            .arg(owner.to_string())
            .arg("NX")
            .arg("PX")
            .arg(5000)
            .query_async::<Option<String>>(&mut connection)
            .await
            .map_err(cache_error)?;
        Ok(result.is_some())
    }

    /// 查询失败或观察到版本变化时归还租约。过期持有者不能删除下一轮租约。
    pub(crate) async fn release_rebuild(
        &self,
        key: &CacheKey,
        owner: uuid::Uuid,
    ) -> Result<bool, AppError> {
        self.cache_key_str(key)?;
        let mut connection = self.acquire().await?;
        cmd("EVAL")
            .arg("if redis.call('GET',KEYS[1]) == ARGV[1] then return redis.call('DEL',KEYS[1]) end return 0")
            .arg(1)
            .arg(key.lease())
            .arg(owner.to_string())
            .query_async(&mut connection)
            .await
            .map_err(cache_error)
    }

    /// 仅持有当前租约的任务可原子回填并归还租约。租约已过期时丢弃写入。
    pub(crate) async fn publish_rebuild<T: Serialize>(
        &self,
        key: &CacheKey,
        owner: uuid::Uuid,
        value: &T,
        ttl: NonZeroU64,
    ) -> Result<bool, AppError> {
        let payload = serde_json::to_vec(value).map_err(AppError::internal_from)?;
        if payload.len() > self.max_value_bytes {
            return Err(AppError::Cache("读取投影超过容量上限".into()));
        }
        let mut connection = self.acquire().await?;
        cmd("EVAL")
            .arg(
                "if redis.call('GET',KEYS[1]) ~= ARGV[1] then return 0 end
                 redis.call('SET',KEYS[2],ARGV[2],'EX',ARGV[3])
                 redis.call('DEL',KEYS[1])
                 return 1",
            )
            .arg(2)
            .arg(key.lease())
            .arg(self.cache_key_str(key)?)
            .arg(owner.to_string())
            .arg(payload)
            .arg(ttl.get())
            .query_async(&mut connection)
            .await
            .map_err(cache_error)
    }

    pub async fn set_json<T>(
        &self,
        key: &CacheKey,
        value: &T,
        ttl_seconds: NonZeroU64,
    ) -> Result<(), AppError>
    where
        T: Serialize,
    {
        let key = self.cache_key_str(key)?;
        let payload = serde_json::to_vec(value)
            .map_err(|error| AppError::Cache(format!("cache serialization failed: {error}")))?;
        if payload.len() > self.max_value_bytes {
            return Err(AppError::BadRequest(
                "cache payload exceeds configured size limit".to_string(),
            ));
        }
        let mut connection = self.acquire().await?;
        cmd("SET")
            .arg(key)
            .arg(payload)
            .arg("EX")
            .arg(ttl_seconds.get())
            .query_async::<()>(&mut connection)
            .await
            .map_err(cache_error)?;
        Ok(())
    }

    /// 删除本应用命名空间内的缓存项。键已过期时同样成功，连接与命令错误返回给调用方。
    pub async fn delete(&self, key: &CacheKey) -> Result<(), AppError> {
        let key = self.cache_key_str(key)?;
        let mut connection = self.acquire().await?;
        cmd("DEL")
            .arg(key)
            .query_async::<usize>(&mut connection)
            .await
            .map_err(cache_error)?;
        Ok(())
    }

    fn cache_key_str<'a>(&self, key: &'a CacheKey) -> Result<&'a str, AppError> {
        if !key.as_str().starts_with(&self.key_prefix) {
            return Err(AppError::BadRequest(
                "cache key belongs to a different namespace".to_string(),
            ));
        }
        Ok(key.as_str())
    }
}

fn cache_error(error: impl std::fmt::Display) -> AppError {
    AppError::Cache(error.to_string())
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn validate_loopback_host(host: &str) -> anyhow::Result<()> {
    if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
        anyhow::bail!(
            "plain Redis connections are restricted to loopback hosts; remote Redis TLS is pending"
        );
    }
    Ok(())
}

fn validate_credentials(config: &RedisSection) -> anyhow::Result<()> {
    if !config.username.is_empty()
        && (config.username.len() > MAX_REDIS_USERNAME_BYTES
            || !config
                .username
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')))
    {
        anyhow::bail!(
            "redis.username contains invalid characters or exceeds {MAX_REDIS_USERNAME_BYTES} bytes"
        );
    }
    if config.password.chars().any(char::is_control) {
        anyhow::bail!("redis.password must not contain control characters");
    }
    Ok(())
}

fn validate_key_prefix(prefix: &str) -> anyhow::Result<()> {
    if prefix.is_empty()
        || prefix.len() > MAX_CACHE_KEY_PREFIX_BYTES
        || !prefix.ends_with(':')
        || !prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_' | b'.'))
    {
        anyhow::bail!(
            "redis.keyPrefix must be a safe non-empty prefix ending with ':' and at most {MAX_CACHE_KEY_PREFIX_BYTES} bytes"
        );
    }
    Ok(())
}

fn validate_key_segment(segment: &str) -> Result<(), AppError> {
    if segment.is_empty()
        || segment.len() > MAX_CACHE_KEY_SEGMENT_BYTES
        || !segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(AppError::BadRequest(
            "cache key segment contains invalid characters or length".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_store_builds_without_network_access() {
        // Redis now defaults to enabled, so construct an explicitly-disabled section to exercise
        // the "no pool when disabled" path.
        let config = RedisSection {
            enabled: false,
            ..RedisSection::default()
        };
        let store = RedisStore::new(&config).expect("disabled Redis store");
        assert!(!store.is_enabled());
        assert!(store.status().is_none());
    }

    #[test]
    fn enabled_loopback_pool_builds_lazily() {
        let config = RedisSection {
            enabled: true,
            ..RedisSection::default()
        };

        let store = RedisStore::new(&config).expect("lazy Redis pool");
        assert!(store.is_enabled());
        assert_eq!(store.status().expect("pool status").max_size, 16);
    }

    #[test]
    fn creates_namespaced_cache_key() {
        let store = RedisStore::new(&RedisSection::default()).expect("Redis store");
        let key = store.key(&["session", "user-1"]).expect("cache key");

        assert_eq!(key.as_str(), "adms:v1:session:user-1");
    }

    #[test]
    fn rejects_unsafe_cache_key_segment() {
        let store = RedisStore::new(&RedisSection::default()).expect("Redis store");
        let error = store
            .key(&["session", "../escape"])
            .expect_err("unsafe cache key");

        assert!(error.to_string().contains("cache key segment"));
    }

    #[test]
    fn rejects_plain_remote_redis() {
        let config = RedisSection {
            enabled: true,
            host: "redis.example.com".to_string(),
            ..RedisSection::default()
        };

        let error = RedisStore::new(&config)
            .err()
            .expect("remote plain Redis must fail");
        assert!(error.to_string().contains("loopback"));
    }

    #[test]
    fn rejects_unsafe_redis_username() {
        let config = RedisSection {
            enabled: true,
            username: "invalid username".to_string(),
            ..RedisSection::default()
        };

        let error = RedisStore::new(&config)
            .err()
            .expect("unsafe username must fail");
        assert!(error.to_string().contains("redis.username"));
    }

    #[tokio::test]
    async fn rejects_oversized_json_before_acquiring_connection() {
        let config = RedisSection {
            max_value_bytes: 4,
            ..RedisSection::default()
        };
        let store = RedisStore::new(&config).expect("Redis store");
        let key = store.key(&["test"]).expect("cache key");

        let error = store
            .set_json(
                &key,
                &"payload-too-large",
                NonZeroU64::new(30).expect("TTL"),
            )
            .await
            .expect_err("oversized payload");

        assert!(error.to_string().contains("size limit"));
    }

    #[test]
    fn rejects_cache_key_from_another_namespace() {
        let store = RedisStore::new(&RedisSection::default()).expect("Redis store");
        let foreign_key = CacheKey("other:v1:key".to_string());

        let error = store
            .cache_key_str(&foreign_key)
            .expect_err("foreign namespace");
        assert!(error.to_string().contains("different namespace"));
    }
}
