//! 每租户按用户 UUID 分片，队列只记录实际请求。后台续期不会延长热度。
use std::sync::atomic::{AtomicU64, Ordering};

use deadpool_redis::redis::cmd;
use serde_json::Value;
use tokio::time::timeout;
use uuid::Uuid;

use super::{IO_LIMIT, directory_ttl, warm_directory};
use crate::error::AppError;
use crate::infrastructure::redis::{CacheKey, RedisStore};
use crate::security::audit_context::{self, AuditContext};
use crate::state::AppState;

static RENEWALS: AtomicU64 = AtomicU64::new(0);
const SHARDS: u8 = 8;

pub(super) fn renewals() -> u64 {
    RENEWALS.load(Ordering::Relaxed)
}

fn queue(redis: &RedisStore, tenant: Uuid, shard: u8) -> Result<CacheKey, AppError> {
    redis.key(&[&tenant.to_string(), "cache", "refresh", &shard.to_string()])
}

// 仅保存最近八次真实访问，足以判断一天两次或一周八次，不随请求量增长。
const OBSERVE: &str = "
local now = tonumber(redis.call('TIME')[1])
local history = {now}
local recent = false
for stamp in string.gmatch(redis.call('GET',KEYS[2]) or '', '%d+') do
    local age = now - tonumber(stamp)
    if age >= 0 and age < 604800 then
        if age < 86400 then recent = true end
        table.insert(history, stamp)
        if #history == 8 then break end
    end
end
redis.call('SET',KEYS[2],table.concat(history,','),'EX',604800)
if not recent and #history < 8 then return 0 end
redis.call('ZADD',KEYS[1],'NX',now+tonumber(ARGV[2]),ARGV[1])
redis.call('ZREMRANGEBYRANK',KEYS[1],1000,-1)
redis.call('EXPIRE',KEYS[1],604800)
return 1";

pub(super) fn observe(redis: &RedisStore, user: Uuid, resource: &str) {
    let Some(ctx) = audit_context::current() else {
        return;
    };
    let Some(tenant) = ctx.tenant_id else {
        return;
    };
    if ctx.request_id.is_none() || resource == "members" {
        return;
    }
    let redis = redis.clone();
    let resource = resource.to_owned();
    tokio::spawn(async move {
        let _ = timeout(IO_LIMIT, async {
            let shard = user.as_bytes()[0] % SHARDS;
            let due = queue(&redis, tenant, shard)?;
            let heat = heat_key(&redis, tenant, user, &resource)?;
            let mut conn = redis.acquire().await?;
            cmd("EVAL")
                .arg(OBSERVE)
                .arg(2)
                .arg(due.as_str())
                .arg(heat.as_str())
                .arg(format!("{user}/{resource}"))
                .arg(interval(&resource))
                .query_async::<i32>(&mut conn)
                .await
                .map_err(|e| AppError::Cache(e.to_string()))
        })
        .await;
    });
}

fn heat_key(
    redis: &RedisStore,
    tenant: Uuid,
    user: Uuid,
    resource: &str,
) -> Result<CacheKey, AppError> {
    redis.key(&[
        &tenant.to_string(),
        "cache",
        "visits",
        &user.to_string(),
        resource,
    ])
}

fn interval(resource: &str) -> u64 {
    let jitter = 85 + (Uuid::new_v4().as_u128() % 31) as u64;
    directory_ttl(resource) * jitter / 300
}

fn budget(info: &Value) -> usize {
    match (info["usedBytes"].as_u64(), info["budgetBytes"].as_u64()) {
        (Some(used), Some(max)) if max > 0 && used < max / 100 * 75 => 8,
        _ if super::within_budget(info) => 1,
        _ => 0,
    }
}

pub(super) async fn maintain(state: &AppState, tenant: Uuid, info: &Value) -> Result<(), AppError> {
    let redis = state.data_access.read_redis();
    let db = state.data_access.database();
    let mut remaining = budget(info);
    let first = Uuid::new_v4().as_bytes()[0] % SHARDS;
    for offset in 0..SHARDS {
        if remaining == 0 || db.status().idle == 0 {
            break;
        }
        let key = queue(redis, tenant, (first + offset) % SHARDS)?;
        let mut conn = redis.acquire().await?;
        let due = cmd("EVAL")
            .arg("return redis.call('ZRANGEBYSCORE',KEYS[1],0,redis.call('TIME')[1],'LIMIT',0,ARGV[1])")
            .arg(1)
            .arg(key.as_str())
            .arg(remaining)
            .query_async::<Vec<String>>(&mut conn)
            .await
            .map_err(|e| AppError::Cache(e.to_string()))?;
        drop(conn);
        remaining -= due.len();
        for member in due {
            let Some((token, resource)) = member.split_once('/') else {
                continue;
            };
            let Ok(user) = Uuid::parse_str(token) else {
                continue;
            };
            if !matches!(
                resource,
                "roles" | "departments" | "users" | "unread" | "dashboard"
            ) {
                continue;
            }
            let heat = heat_key(redis, tenant, user, resource)?;
            let mut conn = redis.acquire().await?;
            let active = cmd("EVAL")
                .arg(
                    "local now=tonumber(redis.call('TIME')[1])
                      if tonumber(redis.call('ZSCORE',KEYS[1],ARGV[1]) or '0')>now then return 0 end
                      if redis.call('ZREM',KEYS[1],ARGV[1])==0 then return 0 end
                      local visits=redis.call('GET',KEYS[2]) or ''
                      local day,week=0,0
                      for stamp in string.gmatch(visits,'%d+') do
                          local age=now-tonumber(stamp)
                          if age>=0 and age<86400 then day=day+1 end
                          if age>=0 and age<604800 then week=week+1 end
                      end
                      if day<2 and week<8 then return 0 end
                      redis.call('ZADD',KEYS[1],now+tonumber(ARGV[2]),ARGV[1])
                      redis.call('EXPIRE',KEYS[1],604800)
                      return 1",
                )
                .arg(2)
                .arg(key.as_str())
                .arg(heat.as_str())
                .arg(&member)
                .arg(interval(resource))
                .query_async::<bool>(&mut conn)
                .await
                .map_err(|e| AppError::Cache(e.to_string()))?;
            drop(conn);
            if !active {
                continue;
            }
            let mut tx = db.begin_scoped(Some(tenant), false).await?;
            let actor = sqlx::query_scalar::<_, String>(
                "SELECT id FROM data.iam_users WHERE tenant_id=$1 AND object_uuid=$2 AND status",
            )
            .bind(tenant)
            .bind(user)
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            let Some(actor_id) = actor else { continue };
            let ctx = AuditContext {
                actor_id,
                tenant_id: Some(tenant),
                request_id: None,
                platform_scope: false,
            };
            let refresh = warm_directory(state, resource, Some(user));
            if audit_context::scope(ctx, refresh).await? {
                RENEWALS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn repeated_reads_schedule_one_tenant_local_refresh() {
        use crate::service::recording_audit::entry_tests::isolated_redis;
        let (_server, redis) = isolated_redis().await;
        let tenant = Uuid::new_v4();
        let user = Uuid::new_v4();
        let due = queue(&redis, tenant, 0).unwrap();
        let other = queue(&redis, Uuid::new_v4(), 0).unwrap();
        let heat = heat_key(&redis, tenant, user, "users").unwrap();
        let mut conn = redis.acquire().await.unwrap();
        let mut first_due = None;
        for (expected, delay) in [(0, 60), (1, 60), (1, 600)] {
            let scheduled = cmd("EVAL")
                .arg(OBSERVE)
                .arg(2)
                .arg(due.as_str())
                .arg(heat.as_str())
                .arg(format!("{user}/users"))
                .arg(delay)
                .query_async::<i32>(&mut conn)
                .await
                .unwrap();
            assert_eq!(scheduled, expected);
            let score = cmd("ZSCORE")
                .arg(due.as_str())
                .arg(format!("{user}/users"))
                .query_async::<Option<i64>>(&mut conn)
                .await
                .unwrap();
            if expected == 0 {
                assert!(score.is_none());
            } else {
                let due_at = score.unwrap();
                assert_eq!(*first_due.get_or_insert(due_at), due_at);
            }
        }
        let visits = cmd("GET")
            .arg(heat.as_str())
            .query_async::<String>(&mut conn)
            .await
            .unwrap();
        assert_eq!(visits.split(',').count(), 3);
        for (key, expected) in [(due, 1), (other, 0)] {
            let count = cmd("ZCARD")
                .arg(key.as_str())
                .query_async::<i32>(&mut conn)
                .await
                .unwrap();
            assert_eq!(count, expected);
        }
    }

    #[test]
    fn capacity_limits_and_refresh_margin() {
        for (used, count) in [(74, 8), (75, 1), (85, 0)] {
            let info = serde_json::json!({"usedBytes":used,"budgetBytes":100});
            assert_eq!(budget(&info), count);
        }
        for resource in ["roles", "dashboard", "users"] {
            assert!(interval(resource) * 2 < directory_ttl(resource));
        }
    }
}
