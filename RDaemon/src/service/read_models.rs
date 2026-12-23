//! 系统租户的常驻读取投影。调用方先执行平台权限检查，后台只重建固定范围的公开和平台目录。
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use deadpool_redis::redis::cmd;
use serde_json::Value;
use tokio::sync::Mutex;
use tokio::time::timeout;
use uuid::Uuid;

use crate::error::AppError;
use crate::infrastructure::redis::{CacheKey, RedisStore};
use crate::security::audit_context::{self, AuditContext};
use crate::service::iam::IamService;
use crate::service::system::SystemService;
use crate::state::AppState;

mod hotspots;

const IO_LIMIT: Duration = Duration::from_millis(80);
const TTL: u64 = 7200;
static WARMED: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);
static HITS: AtomicU64 = AtomicU64::new(0);
static REBUILDS: AtomicU64 = AtomicU64::new(0);
const DIRECTORY_KINDS: [&str; 10] = [
    "users",
    "user-page",
    "user-detail",
    "departments",
    "members",
    "roles",
    "user-options",
    "role-options",
    "dashboard",
    "unread",
];

#[derive(Default)]
struct DirectoryStats {
    hits: AtomicU64,
    loads: AtomicU64,
    bypass: AtomicU64,
    fallback: AtomicU64,
    coalesced: AtomicU64,
    rejected: AtomicU64,
    changed: AtomicU64,
    unpublished: AtomicU64,
}

static DIRECTORY_STATS: std::sync::LazyLock<[DirectoryStats; DIRECTORY_KINDS.len()]> =
    std::sync::LazyLock::new(|| std::array::from_fn(|_| DirectoryStats::default()));

fn directory_stats() -> Value {
    Value::Object(
        DIRECTORY_KINDS
            .iter()
            .zip(DIRECTORY_STATS.iter())
            .map(|(kind, stats)| {
                (
                    (*kind).to_owned(),
                    serde_json::json!({
                        "hits": stats.hits.load(Ordering::Relaxed),
                        "loads": stats.loads.load(Ordering::Relaxed),
                        "bypass": stats.bypass.load(Ordering::Relaxed),
                        "fallback": stats.fallback.load(Ordering::Relaxed),
                        "coalesced": stats.coalesced.load(Ordering::Relaxed),
                        "rejected": stats.rejected.load(Ordering::Relaxed),
                        "changed": stats.changed.load(Ordering::Relaxed),
                        "unpublished": stats.unpublished.load(Ordering::Relaxed),
                    }),
                )
            })
            .collect(),
    )
}
const MODELS: [Model; 5] = [
    Model::Site,
    Model::Tenants,
    Model::EnabledTenants,
    Model::Packages,
    Model::Features,
];
static REBUILD: [Mutex<()>; MODELS.len()] = [const { Mutex::const_new(()) }; MODELS.len()];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Model {
    Site,
    Tenants,
    EnabledTenants,
    Packages,
    Features,
}

#[derive(sqlx::FromRow)]
struct Version {
    tenant: Uuid,
    model: String,
    object_uuid: Uuid,
    revision: i64,
}

const VERSIONS: &str = "SELECT (SELECT id FROM data.tenants WHERE is_system) AS tenant,
    model,object_uuid,revision FROM data.read_model_versions";

impl Model {
    fn name(self) -> &'static str {
        match self {
            Self::Site => "site",
            Self::Tenants | Self::EnabledTenants => "tenants",
            Self::Packages => "packages",
            Self::Features => "features",
        }
    }

    fn key(self, redis: &RedisStore, version: &Version) -> Result<CacheKey, AppError> {
        let resource = if self == Self::EnabledTenants {
            "enabled-tenants"
        } else {
            self.name()
        };
        redis.key(&[
            &version.tenant.to_string(),
            "directory",
            resource,
            &version.object_uuid.to_string(),
            &version.revision.to_string(),
        ])
    }

    async fn source(self, state: &AppState) -> Result<Value, AppError> {
        let pool = state.data_access.database().pool();
        let result = match self {
            Self::Site => {
                let value = SystemService::new(state.clone()).get_runtime_ui_settings().await?;
                return serde_json::to_value(value).map_err(AppError::internal_from);
            }
            Self::Tenants | Self::EnabledTenants => {
                sqlx::query_scalar(include_str!("../modules/tenant_directory/tenants.sql"))
                    .bind("")
                    .bind(100_i64)
                    .bind(0_i64)
                    .bind((self == Self::EnabledTenants).then_some(true))
                    .fetch_one(pool)
                    .await?
            }
            Self::Packages => {
                sqlx::query_scalar(include_str!("../modules/tenant_directory/packages.sql"))
                    .bind("")
                    .bind(100_i64)
                    .bind(0_i64)
                    .fetch_one(pool)
                    .await?
            }
            Self::Features => {
                sqlx::query_scalar(
                    "SELECT coalesce(jsonb_agg(jsonb_build_object('key',feature_key,'name',name,'module',module_code)
                     ORDER BY module_code,sort_order,feature_key),'[]'::jsonb) FROM data.assignable_package_features",
                )
                .fetch_one(pool)
                .await?
            }
        };
        Ok(result)
    }

    async fn version(self, state: &AppState) -> Result<Version, AppError> {
        Ok(sqlx::query_as(&format!("{VERSIONS} WHERE model=$1"))
            .bind(self.name())
            .fetch_one(state.data_access.database().pool())
            .await?)
    }

    async fn lookup(self, redis: &RedisStore, key: &CacheKey) -> Option<Value> {
        let value: Value = timeout(IO_LIMIT, redis.get_json(key)).await.ok()?.ok()??;
        let valid = match self {
            Self::Site => serde_json::from_value::<crate::domain::system::RuntimeUiSettingsView>(
                value.clone(),
            )
            .is_ok(),
            Self::Features => value.is_array(),
            _ => value["list"].is_array() && value["total"].is_u64(),
        };
        valid.then_some(value)
    }

    pub(crate) async fn read(self, state: &AppState) -> Result<Value, AppError> {
        let redis = state.data_access.read_redis();
        if !redis.is_enabled() {
            return self.source(state).await;
        }
        let version = self.version(state).await?;
        let key = self.key(redis, &version)?;
        if let Some(value) = self.lookup(redis, &key).await {
            HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(value);
        }
        self.rebuild(state, &version, &key).await
    }

    async fn rebuild(
        self,
        state: &AppState,
        version: &Version,
        key: &CacheKey,
    ) -> Result<Value, AppError> {
        let redis = state.data_access.read_redis();
        let _guard = timeout(Duration::from_secs(6), REBUILD[self as usize].lock())
            .await
            .map_err(|_| AppError::ServiceUnavailable)?;
        let owner = match claim_or_wait(redis, key, || self.lookup(redis, key)).await? {
            Claim::Hit(value) => return Ok(value),
            Claim::Rebuild(owner) => owner,
            Claim::Offline => return self.source(state).await,
        };
        REBUILDS.fetch_add(1, Ordering::Relaxed);
        let value = self.source(state).await?;
        let latest = self.version(state).await?;
        if latest.revision != version.revision || latest.object_uuid != version.object_uuid {
            return Err(AppError::ServiceUnavailable);
        }
        let ttl = NonZeroU64::new(TTL).expect("缓存有效期为正数");
        if !matches!(
            timeout(IO_LIMIT, redis.publish_rebuild(key, owner, &value, ttl)).await,
            Ok(Ok(true))
        ) {
            tracing::warn!(model = self.name(), "读取投影回填失败或租约已过期");
        }
        Ok(value)
    }

    fn refresh_after(self) -> Duration {
        let seconds = match self {
            Self::Site => 1800,
            Self::Features => 3600,
            _ => 900,
        };
        let percent = 85 + (Uuid::new_v4().as_u128() % 31) as u64;
        Duration::from_secs(seconds * percent / 100)
    }
}

enum Claim<T> {
    Hit(T),
    Rebuild(Uuid),
    Offline,
}

async fn claim_or_wait<T, F: Future<Output = Option<T>>>(
    redis: &RedisStore,
    key: &CacheKey,
    lookup: impl Fn() -> F,
) -> Result<Claim<T>, AppError> {
    let owner = Uuid::new_v4();
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut delay = 1;
    loop {
        if let Some(value) = lookup().await {
            return Ok(Claim::Hit(value));
        }
        match timeout(IO_LIMIT, redis.claim_rebuild(key, owner)).await {
            Ok(Ok(true)) => {
                // 其他进程可能在读取和申请租约之间已经完成回填。
                if let Some(value) = lookup().await {
                    let _ =
                        timeout(Duration::from_millis(2), redis.release_rebuild(key, owner)).await;
                    return Ok(Claim::Hit(value));
                }
                return Ok(Claim::Rebuild(owner));
            }
            Ok(Ok(false)) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                delay = (delay * 2).min(200);
            }
            Ok(Ok(false)) => return Err(AppError::ServiceUnavailable),
            _ => return Ok(Claim::Offline),
        }
    }
}

// 目录可见性依赖当前成员。平台及影子会话保留原有事务校验路径。
async fn directory_key(
    state: &AppState,
    resource: &str,
    members: Option<(&str, u32)>,
) -> Result<(CacheKey, Uuid), AppError> {
    if tenant_cache_enabled(state)
        && let Some(revision) = audit_context::session_revision()
    {
        let context = audit_context::current().ok_or(AppError::Unauthorized)?;
        if revision.expires_at <= crate::time::now_epoch_millis() {
            return Err(AppError::Unauthorized);
        }
        let stamp = sqlx::query_as("SELECT tenant,subject,stamp,department_uuid FROM api.directory_stamp($1,$2,$3,$4,$5,$6,$7)")
            .bind(context.tenant_id)
            .bind(context.actor_id)
            .bind(revision.version)
            .bind(revision.epoch)
            .bind(members.map(|(id, _)| id))
            .bind(matches!(resource, "dashboard" | "unread"))
            .bind(resource == "unread")
            .fetch_optional(state.data_access.database().pool())
            .await?
            .ok_or(AppError::Unauthorized)?;
        return stamp_key(state, resource, members, stamp);
    }
    let mut tx = state.data_access.database().begin().await?;
    let result = directory_key_in(state, resource, members, &mut tx).await?;
    tx.commit().await?;
    Ok(result)
}

async fn directory_key_in(
    state: &AppState,
    resource: &str,
    members: Option<(&str, u32)>,
    tx: &mut sqlx::PgConnection,
) -> Result<(CacheKey, Uuid), AppError> {
    let revision = audit_context::session_revision();
    if revision.is_some_and(|v| v.expires_at <= crate::time::now_epoch_millis()) {
        return Err(AppError::Unauthorized);
    }
    let (tenant, user, version, group): (Uuid, Uuid, String, Option<Uuid>) = sqlx::query_as(
        "SELECT u.tenant_id,u.object_uuid,concat_ws('.',u.authz_version,t.session_epoch,
            coalesce(d.revision,0),(SELECT revision FROM data.read_model_versions WHERE model='features'),
            (SELECT revision FROM data.read_model_versions WHERE model='policy'),t.package_id,
            CASE WHEN $2 THEN coalesce(d.notice_revision,0) END,
            CASE WHEN $3 THEN coalesce((SELECT i.revision FROM data.inbox_versions i
                WHERE (i.tenant_id,i.user_id)=(u.tenant_id,u.id)),0) END),
            (SELECT g.object_uuid FROM data.iam_user_groups g WHERE g.tenant_id=u.tenant_id AND g.id=$1)
         FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
         LEFT JOIN data.directory_versions d ON d.tenant_id=t.id
         WHERE u.tenant_id=data.session_tenant() AND u.status AND u.id=current_setting('adms.actor_id',true)
           AND ($4::bigint IS NULL OR (u.authz_version,t.session_epoch)=($4,$5))",
    )
    .bind(members.map(|(id, _)| id))
    .bind(matches!(resource, "dashboard" | "unread"))
    .bind(resource == "unread")
    .bind(revision.map(|v| v.version))
    .bind(revision.map(|v| v.epoch))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::Forbidden("目录身份不可用".into()))?;
    stamp_key(state, resource, members, (tenant, user, version, group))
}

fn stamp_key(
    state: &AppState,
    resource: &str,
    members: Option<(&str, u32)>,
    (tenant, user, version, group): (Uuid, Uuid, String, Option<Uuid>),
) -> Result<(CacheKey, Uuid), AppError> {
    let redis = state.data_access.read_redis();
    if let Some((_, size)) = members {
        let group = group.ok_or_else(|| AppError::NotFound("部门不存在或不可见".into()))?;
        let key = redis.key(&[
            &tenant.to_string(),
            "dept",
            "members",
            &group.to_string(),
            &user.to_string(),
            &size.to_string(),
            &version,
        ])?;
        return Ok((key, user));
    }
    let key = redis.key(&[
        &tenant.to_string(),
        "directory",
        resource,
        &user.to_string(),
        &version,
    ])?;
    Ok((key, user))
}

/// 已授权的租户目录按当前主体和权限版本隔离。空结果只保留二十秒。
pub(super) async fn directory<T>(
    state: &AppState,
    resource: &'static str,
    source: impl Clone + AsyncFnOnce(&mut sqlx::PgConnection) -> Result<Vec<T>, AppError>,
) -> Result<Vec<T>, AppError>
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    cached_directory(state, resource, None, source, Vec::is_empty).await
}

pub(super) async fn member_page(
    state: &AppState,
    group: &str,
    size: u32,
    source: impl Clone + AsyncFnOnce(&mut sqlx::PgConnection) -> Result<Value, AppError>,
) -> Result<Value, AppError> {
    let members = Some((group, size));
    cached_directory(state, "members", members, source, |page| {
        page["total"].as_u64() == Some(0)
    })
    .await
}

pub(crate) fn tenant_cache_enabled(state: &AppState) -> bool {
    state.data_access.read_redis().is_enabled()
        && audit_context::current()
            .is_some_and(|ctx| ctx.tenant_id.is_some() && !ctx.platform_scope)
        && audit_context::SHADOW.try_with(|_| ()).is_err()
}

async fn load_directory<T>(
    state: &AppState,
    resource: &str,
    members: Option<(&str, u32)>,
    stats: &DirectoryStats,
    source: impl AsyncFnOnce(&mut sqlx::PgConnection) -> Result<T, AppError>,
    capture: bool,
) -> Result<(T, Option<CacheKey>), AppError> {
    #[cfg(feature = "iam-benchmark")]
    let _ = crate::http::defense::DIRECTORY_SOURCE.try_with(|source| source.set("origin"));
    stats.loads.fetch_add(1, Ordering::Relaxed);
    let mut tx = if resource == "users" || resource.starts_with("user-") {
        user_directory_tx(state).await?
    } else {
        state.data_access.database().directory_snapshot().await?
    };
    let observed = if capture {
        Some(directory_key_in(state, resource, members, &mut tx).await?.0)
    } else {
        None
    };
    let value = source(&mut tx).await?;
    tx.commit().await?;
    Ok((value, observed))
}

async fn cached_directory<T>(
    state: &AppState,
    resource: &str,
    members: Option<(&str, u32)>,
    source: impl Clone + AsyncFnOnce(&mut sqlx::PgConnection) -> Result<T, AppError>,
    empty: impl Fn(&T) -> bool,
) -> Result<T, AppError>
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let index = DIRECTORY_KINDS
        .iter()
        .position(|&kind| {
            resource == kind
                || resource
                    .strip_prefix(kind)
                    .is_some_and(|suffix| suffix.starts_with('-'))
        })
        .ok_or(AppError::Internal)?;
    let stats = &DIRECTORY_STATS[index];
    let redis = state.data_access.read_redis();
    if !tenant_cache_enabled(state) {
        stats.bypass.fetch_add(1, Ordering::Relaxed);
        return Ok(
            load_directory(state, resource, members, stats, source, false)
                .await?
                .0,
        );
    }
    let (key, user) = directory_key(state, resource, members).await?;
    hotspots::observe(redis, user, resource);
    let claim = claim_or_wait(redis, &key, || async {
        timeout(IO_LIMIT, redis.get_json(&key)).await.ok()?.ok()?
    });
    // 在线目录只使用一次等待预算，避免沿用后台预热的秒级超时。
    let owner = match timeout(Duration::from_millis(4), claim)
        .await
        .unwrap_or(Ok(Claim::Offline))?
    {
        Claim::Hit(value) => {
            #[cfg(feature = "iam-benchmark")]
            let _ = crate::http::defense::DIRECTORY_SOURCE.try_with(|source| source.set("hit"));
            stats.hits.fetch_add(1, Ordering::Relaxed);
            HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(value);
        }
        Claim::Rebuild(owner) => owner,
        Claim::Offline => {
            stats.fallback.fetch_add(1, Ordering::Relaxed);
            let budget = tokio::time::Instant::now() + Duration::from_millis(12);
            let leader = match state.data_access.directory_flights.enter(key.as_str()) {
                Ok(leader) => Some(leader),
                Err(mut waiting) => {
                    let result = if matches!(
                        timeout(Duration::from_millis(8), waiting.changed()).await,
                        Ok(Ok(()))
                    ) {
                        waiting.borrow().clone()
                    } else {
                        None
                    };
                    if let Some(bytes) = result
                        && let Ok(value) = serde_json::from_slice::<T>(&bytes)
                        && directory_key(state, resource, members).await?.0 == key
                    {
                        stats.coalesced.fetch_add(1, Ordering::Relaxed);
                        #[cfg(feature = "iam-benchmark")]
                        let _ = crate::http::defense::DIRECTORY_SOURCE
                            .try_with(|source| source.set("origin"));
                        return Ok(value);
                    }
                    None
                }
            };
            let _permit =
                tokio::time::timeout_at(budget, state.data_access.directory_fallback.acquire())
                    .await
                    .map_err(|_| {
                        stats.rejected.fetch_add(1, Ordering::Relaxed);
                        AppError::ServiceUnavailable
                    })?
                    .map_err(|_| AppError::Internal)?;
            // 排队期间其他请求可能已经回填，只接受仍与当前身份版本一致的结果。
            if let Ok(Ok(Some(value))) =
                timeout(Duration::from_millis(2), redis.get_json::<T>(&key)).await
                && directory_key(state, resource, members).await?.0 == key
            {
                #[cfg(feature = "iam-benchmark")]
                let _ = crate::http::defense::DIRECTORY_SOURCE.try_with(|source| source.set("hit"));
                stats.hits.fetch_add(1, Ordering::Relaxed);
                HITS.fetch_add(1, Ordering::Relaxed);
                if let Some(leader) = leader {
                    leader.publish(&value);
                }
                return Ok(value);
            }
            REBUILDS.fetch_add(1, Ordering::Relaxed);
            let (value, snapshot) =
                load_directory(state, resource, members, stats, source, leader.is_some()).await?;
            if let Some(leader) = leader
                && snapshot.as_ref() == Some(&key)
            {
                leader.publish(&value);
            }
            return Ok(value);
        }
    };
    REBUILDS.fetch_add(1, Ordering::Relaxed);
    let release = || async {
        let _ = timeout(Duration::from_millis(2), redis.release_rebuild(&key, owner)).await;
    };
    let refreshed = async {
        let (value, snapshot) =
            load_directory(state, resource, members, stats, source.clone(), true).await?;
        let fresh = snapshot.as_ref() == Some(&key)
            && directory_key(state, resource, members).await?.0 == key;
        Ok::<_, AppError>((value, fresh))
    }
    .await;
    let (value, fresh) = match refreshed {
        Ok(result) => result,
        Err(error) => {
            release().await;
            return Err(error);
        }
    };
    if !fresh {
        release().await;
        // 只重读一次，不把新快照写进原来的键。
        stats.changed.fetch_add(1, Ordering::Relaxed);
        return Ok(
            load_directory(state, resource, members, stats, source, false)
                .await?
                .0,
        );
    }
    let seconds = if empty(&value) {
        20
    } else {
        directory_ttl(resource)
    };
    let ttl = NonZeroU64::new(seconds).expect("缓存有效期为正数");
    let published = timeout(
        Duration::from_millis(3),
        redis.publish_rebuild(&key, owner, &value, ttl),
    )
    .await;
    if !matches!(published, Ok(Ok(true))) {
        stats.unpublished.fetch_add(1, Ordering::Relaxed);
        release().await;
    }
    Ok(value)
}

fn directory_ttl(resource: &str) -> u64 {
    match resource {
        "unread" | "users" => 180,
        "dashboard" => 300,
        _ => 900,
    }
}

/// 缓存由服务端构造的目录查询。参数仅作为摘要参与键，联系人在返回前重新授权读取。
pub(crate) async fn directory_query(
    state: &AppState,
    kind: &'static str,
    params: &Value,
    source: impl Clone + AsyncFnOnce(&mut sqlx::PgConnection) -> Result<Value, AppError>,
) -> Result<Value, AppError> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(params.to_string().as_bytes());
    let resource = format!("{kind}-{digest:x}");
    cached_directory(state, &resource, None, source, |value| {
        value.is_null() || value["list"].as_array().is_some_and(Vec::is_empty)
    })
    .await
}

/// 仅在用户目录的只读事务内限制权限视图的联表规划开销。身份和行级策略仍按当前请求执行。
pub(crate) async fn user_directory_tx(
    state: &AppState,
) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, AppError> {
    let mut tx = state.data_access.database().directory_snapshot().await?;
    sqlx::query(
        "SELECT set_config('join_collapse_limit','4',true),
                set_config('from_collapse_limit','4',true),
                set_config('plan_cache_mode','force_generic_plan',true),
                set_config('jit','off',true)",
    )
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

#[derive(Clone, Copy)]
pub(crate) enum UserRead<'a> {
    Detail(&'a str),
    Page(&'a str, Option<bool>, Option<&'a str>, i64, i64),
}

pub(crate) async fn user_read(state: &AppState, query: UserRead<'_>) -> Result<Value, AppError> {
    use sha2::{Digest, Sha256};
    let resource = match &query {
        UserRead::Page("", None, None, 20, 0) => "users".to_owned(),
        UserRead::Page(term, status, group, size, offset) => {
            let params = serde_json::json!([term, status, group, size, offset]);
            format!(
                "user-page-v2-{:x}",
                Sha256::digest(params.to_string().as_bytes())
            )
        }
        UserRead::Detail(id) => format!("user-detail-{:x}", Sha256::digest(id.as_bytes())),
    };
    let source = async |tx: &mut sqlx::PgConnection| {
        let value: Value = match query {
            UserRead::Detail(id) => {
                sqlx::query_scalar(include_str!("../modules/iam/directory-detail.sql"))
                    .bind(id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .unwrap_or(Value::Null)
            }
            UserRead::Page(term, status, group, size, offset) => {
                sqlx::query_scalar(include_str!("../modules/iam/directory-page.sql"))
                    .bind(term)
                    .bind(status)
                    .bind(group)
                    .bind(size)
                    .bind(offset)
                    .fetch_one(&mut *tx)
                    .await?
            }
        };
        Ok(value)
    };
    cached_directory(state, &resource, None, source, |value| {
        value.is_null() || value["total"] == 0
    })
    .await
}

async fn user_summaries(state: &AppState) -> Result<Value, AppError> {
    user_read(state, UserRead::Page("", None, None, 20, 0)).await
}

pub(crate) async fn users(state: &AppState) -> Result<Value, AppError> {
    let page = user_summaries(state).await?;
    with_contacts(state, page).await
}

/// 列表和单个属性共用同一次联系方式授权查询。失去详情权限时拒绝返回旧快照。
pub(crate) async fn with_contacts(state: &AppState, mut page: Value) -> Result<Value, AppError> {
    let detail = page.get("list").is_none();
    let rows = if detail {
        std::slice::from_mut(&mut page)
    } else {
        page["list"]
            .as_array_mut()
            .ok_or(AppError::Internal)?
            .as_mut_slice()
    };
    let ids: Vec<_> = rows
        .iter()
        .filter(|row| detail || row["canReadDetail"] == true)
        .filter_map(|row| row["id"].as_str())
        .collect();
    if !ids.is_empty() {
        let mut tx = user_directory_tx(state).await?;
        let contacts: Value = sqlx::query_scalar(
            "SELECT coalesce(jsonb_object_agg(id,jsonb_build_object('email',email,'phone',phone)),'{}')
             FROM data.iam_users u WHERE tenant_id=data.session_tenant() AND id=ANY($1)
               AND EXISTS(SELECT FROM data.visible_user_memberships m WHERE m.can_read_detail
               AND (m.tenant_id,m.id)=(u.tenant_id,u.id))",
        )
        .bind(ids)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        for row in rows {
            if !detail && row["canReadDetail"] != true {
                continue;
            }
            let id = row["id"].as_str().ok_or(AppError::Internal)?;
            let contact = contacts
                .get(id)
                .ok_or_else(|| AppError::NotFound("用户不存在或不可见".into()))?;
            row["email"] = contact["email"].clone();
            row["phone"] = contact["phone"].clone();
        }
    }
    Ok(page)
}

pub(crate) async fn unread(state: &AppState) -> Result<Value, AppError> {
    let source = async |tx: &mut sqlx::PgConnection| {
        let value: Value = sqlx::query_scalar("SELECT api.notice_page(1,0,true)")
            .fetch_one(&mut *tx)
            .await?;
        Ok(value)
    };
    cached_directory(state, "unread", None, source, |page| page["total"] == 0).await
}

pub(crate) async fn dashboard(state: &AppState) -> Result<Value, AppError> {
    let source = async |tx: &mut sqlx::PgConnection| {
        let value = sqlx::query_scalar("SELECT overview FROM data.current_dashboard_overview")
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| AppError::Forbidden("当前身份不能查看分析台".into()))?;
        Ok(value)
    };
    cached_directory(state, "dashboard", None, source, |_| false).await
}

async fn renew(redis: &RedisStore, key: &CacheKey, ttl: u64) -> Result<bool, AppError> {
    let mut conn = redis.acquire().await?;
    // 空目录只按初次回填的短期限保存。检查和续期由 Redis 原子执行。
    cmd("EVAL")
        .arg(
            r#"local value = redis.call('GET', KEYS[1])
             if not value then return 0 end
             if value == '[]' or string.find(value, '"list":[]', 1, true) then return 1 end
             return redis.call('EXPIRE', KEYS[1], ARGV[1])"#,
        )
        .arg(1)
        .arg(key.as_str())
        .arg(ttl)
        .query_async(&mut conn)
        .await
        .map_err(|e| AppError::Cache(e.to_string()))
}

async fn missing(redis: &RedisStore, keys: &[CacheKey]) -> Result<bool, AppError> {
    let mut conn = redis.acquire().await?;
    let count = cmd("EXISTS")
        .arg(keys.iter().map(CacheKey::as_str).collect::<Vec<_>>())
        .query_async::<usize>(&mut conn)
        .await
        .map_err(|e| AppError::Cache(e.to_string()))?;
    Ok(count != keys.len())
}

fn resident_keys(redis: &RedisStore, versions: &[Version]) -> Result<Vec<CacheKey>, AppError> {
    MODELS
        .iter()
        .map(|model| {
            let version = versions
                .iter()
                .find(|v| v.model == model.name())
                .ok_or(AppError::Internal)?;
            model.key(redis, version)
        })
        .collect()
}

/// 部署探针只报告当前版本的常驻投影是否全部存在，运行中允许展示数据降级回源。
pub(crate) async fn readiness(state: &AppState) -> &'static str {
    let redis = state.data_access.read_redis();
    if !redis.is_enabled() {
        return "disabled";
    }
    let check = async {
        let versions = sqlx::query_as::<_, Version>(VERSIONS)
            .fetch_all(state.data_access.database().pool())
            .await?;
        missing(redis, &resident_keys(redis, &versions)?).await
    };
    match timeout(Duration::from_secs(1), check).await {
        Ok(Ok(false)) => "ready",
        Ok(Ok(true)) => "warming",
        _ => "unavailable",
    }
}

async fn maintain(
    state: &AppState,
    check_presence: bool,
    due: &mut [Option<(i64, Instant)>; MODELS.len()],
) -> Result<(), AppError> {
    let db = state.data_access.database();
    let pool = db.status();
    if pool.idle == 0 && pool.size >= db.pool().options().get_max_connections().saturating_sub(1) {
        return Ok(());
    }
    let redis = state.data_access.read_redis();
    let versions = sqlx::query_as::<_, Version>(VERSIONS)
        .fetch_all(state.data_access.database().pool())
        .await?;
    if check_presence {
        let keys = resident_keys(redis, &versions)?;
        if timeout(IO_LIMIT, missing(redis, &keys))
            .await
            .map_err(|_| AppError::Cache("读取缓存超时".into()))??
        {
            due.fill(None);
        }
    }
    for model in MODELS {
        let Some(version) = versions.iter().find(|v| v.model == model.name()) else {
            continue;
        };
        let slot = &mut due[model as usize];
        if slot.is_some_and(|(rev, next)| rev == version.revision && next > Instant::now()) {
            continue;
        }
        let key = model.key(redis, version)?;
        match timeout(IO_LIMIT, renew(redis, &key, TTL)).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => {
                model.rebuild(state, version, &key).await?;
            }
            _ => return Err(AppError::Cache("读取缓存暂不可用".into())),
        }
        *slot = Some((version.revision, Instant::now() + model.refresh_after()));
    }
    Ok(())
}

/// 仅供平台概况展示，读取实例的原始 INFO 留在服务端。
pub(crate) async fn overview(state: &AppState) -> Value {
    let redis = state.data_access.read_redis();
    let Some(pool) = redis.status() else {
        return serde_json::json!({ "status": "disabled", "directory": directory_stats() });
    };
    let started = Instant::now();
    let request = async {
        let mut conn = redis.acquire().await.ok()?;
        cmd("INFO").query_async::<String>(&mut conn).await.ok()
    };
    let Ok(Some(info)) = timeout(IO_LIMIT, request).await else {
        return serde_json::json!({ "status": "unavailable", "waiting": pool.waiting, "directory": directory_stats() });
    };
    let counter = |field: &str| {
        info.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name == field).then(|| value.parse::<u64>().ok()).flatten()
        })
    };
    serde_json::json!({
        "status": "online",
        "waiting": pool.waiting,
        "elapsedMs": started.elapsed().as_secs_f64() * 1000.0,
        "usedBytes": counter("used_memory"),
        "budgetBytes": counter("maxmemory"),
        "hits": counter("keyspace_hits"),
        "misses": counter("keyspace_misses"),
        "evicted": counter("evicted_keys"),
        "expired": counter("expired_keys"),
        "warmed": WARMED.load(Ordering::Relaxed),
        "warmFailures": FAILURES.load(Ordering::Relaxed),
        "modelHits": HITS.load(Ordering::Relaxed),
        "modelRebuilds": REBUILDS.load(Ordering::Relaxed),
        "directory": directory_stats(),
        "hotRenewals": hotspots::renewals(),
    })
}

async fn warm_directory(
    state: &AppState,
    resource: &str,
    expected_user: Option<Uuid>,
) -> Result<bool, AppError> {
    let redis = state.data_access.read_redis();
    let (key, user) = directory_key(state, resource, None).await?;
    if expected_user.is_some_and(|expected| expected != user) {
        return Ok(false);
    }
    let ttl = directory_ttl(resource);
    let present = timeout(IO_LIMIT, renew(redis, &key, ttl))
        .await
        .map_err(|_| AppError::ServiceUnavailable)??;
    if present {
        return Ok(true);
    }
    match resource {
        "departments" => {
            IamService::new(state.clone()).department_tree().await?;
        }
        "roles" => {
            IamService::new(state.clone()).role_list().await?;
        }
        "users" => {
            user_summaries(state).await?;
        }
        "dashboard" => {
            dashboard(state).await?;
        }
        "unread" => {
            unread(state).await?;
        }
        _ => return Err(AppError::Internal),
    }
    if missing(redis, &[key]).await? {
        return Err(AppError::ServiceUnavailable);
    }
    Ok(true)
}

// 任务只保存游标。每轮从当前租户成员中选择有效的管理身份，读取仍经过租户 RLS。
async fn warm_tenant(state: &AppState, tenant: Uuid) -> Result<(), AppError> {
    let db = state.data_access.database();
    let mut tx = db.begin_scoped(Some(tenant), false).await?;
    let actor: Option<String> = sqlx::query_scalar(
        "SELECT u.id FROM data.iam_users u
         JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id)=(u.tenant_id,u.id)
         JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
         WHERE u.tenant_id=$1 AND u.status AND NOT u.bootstrap_admin AND r.status
           AND r.tenant_role_key IN ('tenant.owner','tenant.admin')
         ORDER BY r.tenant_role_key DESC,u.created_at,u.id LIMIT 1",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(actor_id) = actor else {
        return Ok(());
    };
    let context = AuditContext {
        actor_id,
        tenant_id: Some(tenant),
        request_id: None,
        platform_scope: false,
    };
    audit_context::scope(context, async {
        for resource in ["departments", "roles", "dashboard", "users"] {
            warm_directory(state, resource, None).await?;
            WARMED.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    })
    .await
}

fn within_budget(info: &Value) -> bool {
    match (info["usedBytes"].as_u64(), info["budgetBytes"].as_u64()) {
        (Some(used), Some(budget)) if budget > 0 => used < budget / 100 * 85,
        _ => false,
    }
}

async fn maintain_tenants(state: AppState) {
    let db = state.data_access.database();
    let mut cursor = Uuid::nil();
    loop {
        let info = overview(&state).await;
        if !within_budget(&info) || db.status().idle == 0 {
            tokio::time::sleep(Duration::from_secs(10)).await;
            continue;
        }
        let batch = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM data.tenants WHERE enabled AND NOT is_system AND id>$1 ORDER BY id LIMIT 16",
        )
        .bind(cursor)
        .fetch_all(db.pool())
        .await;
        let Ok(tenants) = batch else {
            FAILURES.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(10)).await;
            continue;
        };
        if tenants.is_empty() {
            cursor = Uuid::nil();
            let delay = 26 + (Uuid::new_v4().as_u128() % 9) as u64;
            tokio::time::sleep(Duration::from_secs(delay)).await;
            continue;
        }
        for tenant in tenants {
            if db.status().idle == 0 {
                break;
            }
            cursor = tenant;
            let maintain = async {
                warm_tenant(&state, tenant).await?;
                hotspots::maintain(&state, tenant, &info).await
            };
            let result = timeout(Duration::from_secs(8), maintain).await;
            if !matches!(result, Ok(Ok(()))) {
                FAILURES.fetch_add(1, Ordering::Relaxed);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

pub(crate) fn spawn(state: AppState) {
    if !state.data_access.read_redis().is_enabled() {
        return;
    }
    tokio::spawn(maintain_tenants(state.clone()));
    tokio::spawn(async move {
        let mut due = [None; MODELS.len()];
        let mut next_check = Instant::now();
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let check_presence = Instant::now() >= next_check;
            if check_presence {
                next_check = Instant::now() + Duration::from_secs(10);
            }
            if maintain(&state, check_presence, &mut due).await.is_err() {
                tracing::warn!("读取投影维护失败，稍后重新核对版本");
                due.fill(None);
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_refresh_stops_at_capacity_or_without_telemetry() {
        assert!(!within_budget(&Value::Null));
        for (used, expected) in [(84, true), (85, false), (100, false)] {
            let info = serde_json::json!({"usedBytes": used, "budgetBytes": 100});
            assert_eq!(within_budget(&info), expected);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn readiness_requires_every_current_resident_version() {
        use crate::service::recording_audit::entry_tests::isolated_redis;
        let (_server, redis) = isolated_redis().await;
        let tenant = Uuid::new_v4();
        let mut versions = ["site", "tenants", "packages", "features"].map(|model| Version {
            tenant,
            model: model.into(),
            object_uuid: Uuid::new_v4(),
            revision: 1,
        });
        assert!(resident_keys(&redis, &versions[..3]).is_err());
        let keys = resident_keys(&redis, &versions).unwrap();
        assert!(missing(&redis, &keys).await.unwrap());
        let ttl = NonZeroU64::new(30).unwrap();
        let entries: Vec<_> = keys.iter().map(|key| (key, "{}")).collect();
        redis.populate_batch(&entries, ttl).await.unwrap();
        assert!(!missing(&redis, &keys).await.unwrap());
        versions[0].revision += 1;
        let latest = resident_keys(&redis, &versions).unwrap();
        assert!(missing(&redis, &latest).await.unwrap());
        redis
            .populate_batch(&[(&latest[0], "{}")], ttl)
            .await
            .unwrap();
        assert!(!missing(&redis, &latest).await.unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn layout_pipeline_preserves_order_and_separates_versions() {
        use crate::service::recording_audit::entry_tests::isolated_redis;
        let (_server, redis) = isolated_redis().await;
        let key = |tenant: &str, version: &str| {
            redis
                .key(&[tenant, "asset", "layout", "object", version])
                .unwrap()
        };
        let first = key("one", "1");
        let second = key("one", "2");
        let other = key("two", "1");
        let ttl = NonZeroU64::new(30).unwrap();
        redis
            .populate_batch(&[(&first, "old"), (&second, "new")], ttl)
            .await
            .unwrap();
        redis
            .populate_batch(&[(&second, "late")], ttl)
            .await
            .unwrap();
        let values = redis.read_batch(&[second, other, first]).await.unwrap();
        assert_eq!(values, [Some("new".into()), None, Some("old".into())]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refresh_preserves_negative_ttl_and_rebuilds_after_eviction() {
        use crate::service::recording_audit::entry_tests::isolated_redis;
        let (_server, store) = isolated_redis().await;
        let key = store.key(&["test", "empty"]).unwrap();
        let ttl = NonZeroU64::new(20).unwrap();
        let empty = serde_json::json!({"total":0,"list":[]});
        store.set_json(&key, &empty, ttl).await.unwrap();
        assert!(renew(&store, &key, 900).await.unwrap());
        let mut conn = store.acquire().await.unwrap();
        let remaining = cmd("TTL")
            .arg(key.as_str())
            .query_async::<i64>(&mut conn)
            .await
            .unwrap();
        assert!((1..=20).contains(&remaining));
        drop(conn);
        store.delete(&key).await.unwrap();
        assert!(!renew(&store, &key, 900).await.unwrap());
        let owner = Uuid::new_v4();
        assert!(store.claim_rebuild(&key, owner).await.unwrap());
        let stale = Uuid::new_v4();
        assert!(!store.release_rebuild(&key, stale).await.unwrap());
        assert!(!store.publish_rebuild(&key, stale, &0, ttl).await.unwrap());
        assert!(store.publish_rebuild(&key, owner, &1, ttl).await.unwrap());
        assert_eq!(store.get_json::<i32>(&key).await.unwrap(), Some(1));
        assert!(store.claim_rebuild(&key, owner).await.unwrap());
        assert!(store.release_rebuild(&key, owner).await.unwrap());
        assert!(store.claim_rebuild(&key, stale).await.unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cold_readers_wait_for_one_publication() {
        use crate::service::recording_audit::entry_tests::isolated_redis;
        let (_server, store) = isolated_redis().await;
        let key = store.key(&["test", "cold"]).unwrap();
        let mut readers = tokio::task::JoinSet::new();
        for _ in 0..100 {
            let store = store.clone();
            let key = key.clone();
            readers.spawn(async move {
                let lookup = || async { store.get_json::<i32>(&key).await.unwrap() };
                match claim_or_wait(&store, &key, lookup).await.unwrap() {
                    Claim::Hit(value) => {
                        assert_eq!(value, 42);
                        false
                    }
                    Claim::Rebuild(owner) => {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        let ttl = NonZeroU64::new(30).unwrap();
                        assert!(store.publish_rebuild(&key, owner, &42, ttl).await.unwrap());
                        true
                    }
                    Claim::Offline => panic!("隔离 Redis 连接失败"),
                }
            });
        }
        let mut rebuilds = 0;
        while let Some(result) = readers.join_next().await {
            rebuilds += usize::from(result.unwrap());
        }
        assert_eq!(rebuilds, 1);
    }

    #[test]
    fn namespace_separates_filter_revision_and_tenant() {
        let redis = RedisStore::new(&crate::config::RedisSection::default()).unwrap();
        let mut version = Version {
            tenant: Uuid::new_v4(),
            model: "tenants".into(),
            object_uuid: Uuid::new_v4(),
            revision: 1,
        };
        let key = Model::Tenants.key(&redis, &version).unwrap();
        assert_ne!(key, Model::EnabledTenants.key(&redis, &version).unwrap());
        version.revision += 1;
        assert_ne!(key, Model::Tenants.key(&redis, &version).unwrap());
        version.revision = 1;
        version.tenant = Uuid::new_v4();
        assert_ne!(key, Model::Tenants.key(&redis, &version).unwrap());
    }

    #[test]
    fn twelve_hours_without_requests_do_not_expire_resident_models() {
        for model in MODELS {
            let mut next = 0;
            let mut expires = TTL;
            for second in (0..=12 * 3600).step_by(10) {
                assert!(second < expires);
                if second >= next {
                    next = second + model.refresh_after().as_secs();
                    expires = second + TTL;
                }
            }
        }
    }

    #[test]
    fn refresh_precedes_expiration_even_with_jitter() {
        for model in MODELS {
            for _ in 0..100 {
                let interval = model.refresh_after().as_secs();
                assert!((765..TTL).contains(&interval));
            }
        }
    }
}
