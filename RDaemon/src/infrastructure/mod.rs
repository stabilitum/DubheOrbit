pub mod database;
pub(crate) mod directory_flights;
pub mod redis;

use crate::config::AppConfig;

use self::database::DatabaseStore;
use self::redis::RedisStore;

/// Shared infrastructure access injected into services and repositories.
///
/// Contract:
/// - Construction validates configuration and creates lazy/on-demand pools only.
/// - It performs no migrations, seeds, repairs, or mandatory network handshakes.
/// - Clone is cheap because both underlying pools are internally reference counted.
/// - Complexity: O(1) construction excluding configuration validation.
#[derive(Clone)]
pub struct DataAccess {
    database: DatabaseStore,
    redis: RedisStore,
    read_redis: RedisStore,
    pub(crate) directory_fallback: std::sync::Arc<tokio::sync::Semaphore>,
    pub(crate) directory_flights: std::sync::Arc<directory_flights::DirectoryFlights>,
}

impl DataAccess {
    pub fn new(config: &AppConfig) -> anyhow::Result<Self> {
        let read_redis = match &config.read_redis {
            Some(read)
                if read.enabled && config.redis.enabled && read.port == config.redis.port =>
            {
                anyhow::bail!("读取缓存和安全状态 Redis 必须使用独立端口");
            }
            Some(read) => RedisStore::new(read)?,
            None => RedisStore::new(&crate::config::RedisSection {
                enabled: false,
                ..Default::default()
            })?,
        };
        Ok(Self {
            read_redis,
            directory_flights: Default::default(),
            // Redis 故障时给登录和写入预留连接，回源上限跟随主库连接池配置。
            directory_fallback: std::sync::Arc::new(tokio::sync::Semaphore::new(
                (config.database.pool.effective_max_connections() as usize / 2).max(1),
            )),
            database: DatabaseStore::new(&config.database.postgres, &config.database.pool)?,
            redis: RedisStore::new(&config.redis)?,
        })
    }

    pub fn database(&self) -> &DatabaseStore {
        &self.database
    }

    pub fn redis(&self) -> &RedisStore {
        &self.redis
    }

    pub fn read_redis(&self) -> &RedisStore {
        &self.read_redis
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn builds_all_lazy_stores_without_network_access() {
        let mut config: AppConfig = serde_yaml::from_str("{}").expect("default config");
        config.database.postgres.password = "test-password".to_string();
        config.redis.enabled = true;

        let access = DataAccess::new(&config).expect("data access");

        assert_eq!(access.database().status().size, 0);
        assert!(access.redis().is_enabled());
        assert!(!access.read_redis().is_enabled());
        config.read_redis = Some(config.redis.clone());
        assert!(DataAccess::new(&config).is_err());
        assert_eq!(access.redis().status().expect("Redis pool").size, 0);
    }
}
