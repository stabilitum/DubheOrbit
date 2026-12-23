//! SNMP 审计 relay —— **A2：真正写审计**（PLAN-03 P4b 方案 A 第二步）。
//!
//! ## 做什么
//!
//! 从 `adms_snmp` 的 outbox 领取事件，把它作为一条审计写入**主库**，然后标记已发布：
//!
//! 1. `api.record_inbox_event(...)` 登记去重（主库 `inbox_event` 主键是
//!    `(consumer_name, event_id)`）；
//! 2. 若**首次**登记 → `audit.append_command_audit(...)` 写审计；
//! 3. 两步在**同一事务**内提交；
//! 4. 成功后 `api.mark_outbox_published(...)`；失败则指数退避 `reschedule_outbox_event`，
//!    超过上限进死信。
//!
//! ## 为什么"登记 + 写审计"必须同事务
//!
//! - 先写审计再登记：登记失败 → 重试会**重复写审计**；
//! - 两步分开提交：审计失败但登记已提交 → 重试看到"已处理"而**跳过审计**，
//!   审计**永久丢失**。
//!
//! 同一事务保证二者要么都生效、要么都不生效——重试因此天然幂等。
//!
//! ## 需要的环境变量
//!
//! 密码**只以 0600 文件下发**，不进入环境变量本体、也不进入 URL（避免出现在
//! `systemctl show` 与进程列表）：
//!
//! - `ADMS_SNMP_RELAY_SNMP_PASSWORD_FILE`：`adms_snmp` 侧 relay 角色的密码文件
//! - `ADMS_SNMP_RELAY_MAIN_PASSWORD_FILE`：主库侧 relay 角色的密码文件
//!
//! 两个变量必须指向同一角色的同一密码；PostgreSQL 角色密码是集群级属性。
//! `--check` 仅验证双库连接和函数权限，不领取事件、不写审计。
//! 其余连接参数为**固定值**（`127.0.0.1:5432`、库名与角色名），与项目其余执行面一致——
//! relay 不需要一份可被篡改的连接串。
//!
//! 缺任一密码文件即**退出**（fail-closed）：配置不全时不应静默空转——"起来了但什么都没做"
//! 比"没起来"更难发现。

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;

/// 租约持有者标识，写入 `lease_owner`（只有持有者能标记/重排）。
const LEASE_OWNER: &str = "snmp-audit-relay";
/// 单次领取上限：A1 是链路验证，取小值避免一次改动太多事件状态。
const CLAIM_LIMIT: i32 = 8;
/// 租约时长：必须 ≤1 小时（SQL 侧校验）。
const LEASE_MS: i64 = 60_000;
/// 循环间隔。
const TICK: Duration = Duration::from_secs(30);
/// 主库 `audit.inbox_event` 的消费者名（去重键的一半）。
const CONSUMER_NAME: &str = "snmp-audit-relay";
/// 投递失败时的错误码（写入 `last_error_code`，便于按原因排查）。
const DELIVER_ERROR_CODE: &str = "audit_write_failed";
/// 审计展示字段的固定值（§10 M4 派生规则）。
const DISPLAY_LEVEL: &str = "INFO";
const DISPLAY_SOURCE: &str = "snmp";
/// 超过该尝试次数进死信：继续重试只会掩盖"这条事件永远写不进去"。
const MAX_ATTEMPTS: i32 = 8;
/// 退避基数与上限。
const BACKOFF_BASE_MS: i64 = 1_000;
const BACKOFF_MAX_MS: i64 = 5 * 60_000;
/// 数据库固定参数：仅本机 PostgreSQL（与项目其余执行面一致）。
const DATABASE_HOST: &str = "127.0.0.1";
const DATABASE_PORT: u16 = 5432;
/// `adms_snmp` 库名。
const SNMP_DATABASE: &str = "adms_snmp";
/// 主库库名。
const MAIN_DATABASE: &str = "device_manage";
/// 两库共用同一个集群角色和密码，不能分别轮换。
const RELAY_ROLE: &str = "adms_snmp_relay";

/// 计算重排后的可见时间。纯函数，便于单测。
///
/// 读取必需**密码文件**的内容（去首尾空白）；路径缺失、不可读或内容空白都算配置错误。
///
/// 刻意不读"环境变量里的密码本体"：那会让密钥出现在 `systemctl show` 与进程环境里。
fn require_secret_file(env_name: &str) -> anyhow::Result<String> {
    let path = std::env::var(env_name)
        .map_err(|_| anyhow::anyhow!("缺少必需环境变量 {env_name}（应为密码文件路径）"))?;
    let value = std::fs::read_to_string(&path)
        .map_err(|_| anyhow::anyhow!("无法读取 {env_name} 指向的密码文件：{path}"))?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        anyhow::bail!("{env_name} 指向的密码文件为空：{path}");
    }
    Ok(trimmed.to_string())
}

/// 组装连接串（密码做最小 URL 编码，避免特殊字符破坏 userinfo 解析）。
fn database_url(database: &str, password: &str) -> String {
    format!(
        "postgres://{}:{}@{}:{}/{}",
        RELAY_ROLE,
        urlencode(password),
        DATABASE_HOST,
        DATABASE_PORT,
        database
    )
}

/// 最小 URL 编码：只转义会破坏 `userinfo` 的字符。
fn urlencode(raw: &str) -> String {
    let mut encoded = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'%' => encoded.push_str("%25"),
            b'@' => encoded.push_str("%40"),
            b':' => encoded.push_str("%3A"),
            b'/' => encoded.push_str("%2F"),
            b'?' => encoded.push_str("%3F"),
            b'#' => encoded.push_str("%23"),
            b' ' => encoded.push_str("%20"),
            other => encoded.push(other as char),
        }
    }
    encoded
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--check"] {
        let (snmp_pool, main_pool) = connect_pools().await?;
        check_permissions(&snmp_pool, &main_pool).await?;
        tracing::info!("SNMP 审计 relay 双库连接和最小函数权限检查通过");
        return Ok(());
    }
    if !args.is_empty() {
        anyhow::bail!("仅支持无参数运行或 --check");
    }

    // 密码文件或数据库可能在部署激活时尚未就绪；保持服务存活并重试，
    // 避免一个可恢复的依赖时序问题阻断整套服务激活。
    loop {
        match connect_pools().await {
            Ok((snmp_pool, main_pool)) => {
                tracing::info!("SNMP 审计 relay 已启动（A2：领取 → 写主库审计 → 标记已发布）");
                let mut ticker = tokio::time::interval(TICK);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    if let Err(error) = tick_once(&snmp_pool, &main_pool).await {
                        tracing::warn!(
                            error_kind = "snmp_audit_relay_tick",
                            "本轮回合失败：{error}"
                        );
                    }
                }
            }
            Err(error) => {
                tracing::warn!(
                    error_kind = "snmp_audit_relay_connect",
                    "依赖未就绪，5 秒后重试：{error}"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

async fn connect_pools() -> anyhow::Result<(sqlx::PgPool, sqlx::PgPool)> {
    let snmp_password = require_secret_file("ADMS_SNMP_RELAY_SNMP_PASSWORD_FILE")?;
    let main_password = require_secret_file("ADMS_SNMP_RELAY_MAIN_PASSWORD_FILE")?;
    if snmp_password != main_password {
        anyhow::bail!("双库 relay 密码不一致：同一集群角色必须使用同一凭据");
    }
    let snmp_pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&database_url(SNMP_DATABASE, &snmp_password))
        .await
        .map_err(|error| connection_error(SNMP_DATABASE, &error))?;
    let main_pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&database_url(MAIN_DATABASE, &main_password))
        .await
        .map_err(|error| connection_error(MAIN_DATABASE, &error))?;
    Ok((snmp_pool, main_pool))
}

/// 仅输出稳定分类，不输出可能含连接串或凭据的驱动错误文本。
fn connection_error(database: &str, error: &sqlx::Error) -> anyhow::Error {
    let reason = match error {
        sqlx::Error::Database(error) => match error.code().as_deref() {
            Some("28P01" | "28000") => "authentication_failed",
            Some("3D000") => "database_missing",
            Some("42501") => "permission_denied",
            _ => "database_rejected",
        },
        sqlx::Error::PoolTimedOut => "connection_timeout",
        sqlx::Error::Io(_) => "transport_failed",
        _ => "connection_failed",
    };
    tracing::warn!(database, reason, "SNMP 审计 relay 数据库连接失败");
    anyhow::anyhow!("relay 数据库连接失败：{database}，reason={reason}")
}

/// 无副作用部署门禁：验证当前登录身份的实际函数权限，且拒绝任何业务表权限。
async fn check_permissions(
    snmp_pool: &sqlx::PgPool,
    main_pool: &sqlx::PgPool,
) -> anyhow::Result<()> {
    for (pool, functions) in [
        (
            snmp_pool,
            &[
                "api.claim_outbox_events(text,bigint,bigint,integer)",
                "api.mark_outbox_published(uuid,text,bigint)",
                "api.reschedule_outbox_event(uuid,text,bigint,text,boolean)",
            ][..],
        ),
        (
            main_pool,
            &[
                "api.record_inbox_event(text,uuid,uuid,text,smallint,text,text,bigint)",
                "audit.append_audit_event_v2(uuid,text,text,text,jsonb,bigint,text,text,text,text,text,text,text)",
            ][..],
        ),
    ] {
        let identity_ok: bool = sqlx::query_scalar(
            "SELECT current_user = $1 AND has_schema_privilege(current_user, 'api', 'USAGE')
             AND has_schema_privilege(current_user, 'audit', 'USAGE')
             AND NOT EXISTS (
               SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname IN ('api', 'data', 'audit') AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
               AND has_table_privilege(current_user, c.oid,
                 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'))",
        )
        .bind(RELAY_ROLE)
        .fetch_one(pool)
        .await
        .map_err(|_| anyhow::anyhow!("relay 身份及表权限检查失败"))?;
        anyhow::ensure!(identity_ok, "relay 身份或最小权限合同不满足");
        for function in functions {
            let executable: bool = sqlx::query_scalar(
                "SELECT COALESCE(has_function_privilege(current_user, to_regprocedure($1), 'EXECUTE'), false)",
            )
            .bind(function)
            .fetch_one(pool)
            .await
            .map_err(|_| anyhow::anyhow!("relay 函数权限检查失败"))?;
            anyhow::ensure!(executable, "relay 缺少必需函数或 EXECUTE 权限：{function}");
        }
    }
    Ok(())
}

/// 从 `adms_snmp` 领取到的一条事件（只取写审计所需的列）。
#[derive(Debug, sqlx::FromRow)]
struct ClaimedEvent {
    event_id: uuid::Uuid,
    operation_id: uuid::Uuid,
    event_type: String,
    schema_version: i16,
    aggregate_type: String,
    aggregate_id: String,
    traceparent: Option<String>,
    tracestate: Option<String>,
    /// `payload` 是 JSONB，但 crate 未启用 sqlx 的 `json` feature，故取 `::text`。
    payload_text: String,
    attempt_count: i32,
}

/// 一次领取 → 逐条写审计 → 按结果标记或退避。
async fn tick_once(snmp_pool: &sqlx::PgPool, main_pool: &sqlx::PgPool) -> anyhow::Result<()> {
    let now_ms = now_ms();
    let owner = format!("{LEASE_OWNER}-{}", uuid::Uuid::new_v4());
    let events: Vec<ClaimedEvent> = sqlx::query_as(
        "SELECT event_id, operation_id, event_type, schema_version, aggregate_type,
                aggregate_id, traceparent, tracestate, payload::text AS payload_text,
                attempt_count
         FROM api.claim_outbox_events($1, $2, $3, $4)",
    )
    .bind(&owner)
    .bind(now_ms)
    .bind(now_ms.saturating_add(LEASE_MS))
    .bind(CLAIM_LIMIT)
    .fetch_all(snmp_pool)
    .await?;
    if events.is_empty() {
        return Ok(());
    }
    let mut delivered = 0_u64;
    let mut deferred = 0_u64;
    for event in &events {
        match deliver(main_pool, event, now_ms).await {
            Ok(()) => {
                // 标记已发布失败**不能**视为投递失败：审计已经写下，重试会因 inbox 去重而成
                // 幂等。这里只记日志，事件会在租约到期后被重新领取并走到"已处理"分支。
                if let Err(error) = mark_published(snmp_pool, &owner, event.event_id, now_ms).await
                {
                    tracing::warn!(
                        error_kind = "snmp_audit_relay_mark_failed",
                        "审计已写入但标记已发布失败（将由租约到期后重试）：{error}"
                    );
                }
                delivered += 1;
            }
            Err(error) => {
                let attempt = event.attempt_count.saturating_add(1);
                let dead_letter = attempt >= MAX_ATTEMPTS;
                tracing::warn!(
                    error_kind = "snmp_audit_relay_deliver_failed",
                    attempt,
                    dead_letter,
                    "写入审计失败：{error}"
                );
                if let Err(reschedule_error) = reschedule(
                    snmp_pool,
                    &owner,
                    event.event_id,
                    backoff_at_ms(now_ms, attempt),
                    dead_letter,
                )
                .await
                {
                    tracing::warn!(
                        error_kind = "snmp_audit_relay_reschedule_failed",
                        "重新排期失败：{reschedule_error}"
                    );
                }
                deferred += 1;
            }
        }
    }
    tracing::info!(
        claimed = events.len(),
        delivered,
        deferred,
        "审计 relay 本轮回合完成"
    );
    Ok(())
}

/// 在主库**单个事务内**完成"去重登记 + 写审计"。
///
/// 顺序与原子性都很关键：
/// - 若先写审计再登记去重，登记失败会导致重试**重复写审计**；
/// - 若两步分开提交，审计写失败但去重已提交，则重试会看到"已处理"并**跳过审计**，
///   审计就永久丢失了。
///
/// 放在同一事务里，两者要么都生效、要么都不生效。
async fn deliver(
    main_pool: &sqlx::PgPool,
    event: &ClaimedEvent,
    now_ms: i64,
) -> anyhow::Result<()> {
    let mut tx = main_pool.begin().await?;
    let freshly_recorded: bool =
        sqlx::query_scalar("SELECT api.record_inbox_event($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(CONSUMER_NAME)
            .bind(event.event_id)
            .bind(event.operation_id)
            .bind(&event.event_type)
            .bind(event.schema_version)
            .bind(event.traceparent.as_deref())
            .bind(event.tracestate.as_deref())
            .bind(now_ms)
            .fetch_one(&mut *tx)
            .await?;
    if freshly_recorded {
        let payload: serde_json::Value = serde_json::from_str(&event.payload_text)?;
        let actor = payload
            .get("actorId")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        anyhow::ensure!(
            actor.len() <= 64
                && actor.bytes().all(|byte| byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'_' | b'.' | b':')),
            "审计操作人无效"
        );
        sqlx::query("SELECT set_config('adms.actor_id',$1,TRUE)")
            .bind(actor)
            .execute(&mut *tx)
            .await?;
        // PLAN-03 §10 M4：写 v2（带展示字段），使审计页迁到 `audit_event` 后不丢列。
        // 展示字段按固定规则派生；`ip`/`fingerprint` 显式 NULL——relay 没有客户端上下文，
        // 凭空造值只会变成假证据。
        sqlx::query(
            "SELECT audit.append_audit_event_v2(\
             $1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(event.event_id)
        .bind(&event.event_type)
        .bind(&event.aggregate_type)
        .bind(&event.aggregate_id)
        .bind(&event.payload_text)
        .bind(now_ms)
        .bind(DISPLAY_LEVEL)
        .bind(DISPLAY_SOURCE)
        .bind(source_name_for(&event.event_type))
        .bind(&event.event_type)
        .bind(Option::<String>::None)
        .bind(Option::<String>::None)
        .bind(&event.aggregate_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// 标记事件已发布（只有持有租约的 owner 能成功）。
async fn mark_published(
    snmp_pool: &sqlx::PgPool,
    owner: &str,
    event_id: uuid::Uuid,
    now_ms: i64,
) -> anyhow::Result<()> {
    sqlx::query("SELECT api.mark_outbox_published($1, $2, $3)")
        .bind(event_id)
        .bind(owner)
        .bind(now_ms)
        .execute(snmp_pool)
        .await?;
    Ok(())
}

/// 退避重排。
async fn reschedule(
    snmp_pool: &sqlx::PgPool,
    owner: &str,
    event_id: uuid::Uuid,
    available_at_ms: i64,
    dead_letter: bool,
) -> anyhow::Result<()> {
    sqlx::query("SELECT api.reschedule_outbox_event($1, $2, $3, $4, $5)")
        .bind(event_id)
        .bind(owner)
        .bind(available_at_ms)
        .bind(DELIVER_ERROR_CODE)
        .bind(dead_letter)
        .execute(snmp_pool)
        .await?;
    Ok(())
}

/// 退避时间：指数增长并封顶，避免失败事件把数据库打满。
///
/// `attempt` 从 1 开始；用 `saturating_*` 保证极端输入不回绕成负数
/// （负数会让事件立刻可见 → 忙循环）。
fn backoff_at_ms(now_ms: i64, attempt: i32) -> i64 {
    let exponent = u32::try_from(attempt.saturating_sub(1)).unwrap_or(u32::MAX);
    let delay = BACKOFF_BASE_MS.saturating_mul(1_i64 << exponent.min(20));
    now_ms.saturating_add(delay.min(BACKOFF_MAX_MS))
}

/// `source_name` 派生：取事件类型前两段，便于审计页按来源归类。
///
/// 例：`snmp.runner_config.upserted` → `snmp.runner_config`；单段时原样返回。
/// 长度天然远小于 255（事件类型上限 128），无需再截断。
fn source_name_for(event_type: &str) -> String {
    let mut segments = event_type.split('.');
    let head = segments.next().unwrap_or(DISPLAY_SOURCE);
    match segments.next() {
        Some(second) => format!("{head}.{second}"),
        None => head.to_string(),
    }
}

/// 当前毫秒时间戳（与项目其余部分一致，使用 `time` crate）。
fn now_ms() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp() * 1_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "仅 CI 临时 PostgreSQL 双库夹具执行"]
    async fn relay_database_contract() {
        let snmp = sqlx::PgPool::connect(&std::env::var("RELAY_TEST_SNMP_URL").unwrap())
            .await
            .unwrap();
        let main = sqlx::PgPool::connect(&std::env::var("RELAY_TEST_MAIN_URL").unwrap())
            .await
            .unwrap();
        let admin = sqlx::PgPool::connect(&std::env::var("RELAY_TEST_ADMIN_URL").unwrap())
            .await
            .unwrap();
        check_permissions(&snmp, &main).await.unwrap();
        for pool in [&snmp, &main] {
            assert!(
                sqlx::query("SELECT * FROM audit.outbox_event")
                    .execute(pool)
                    .await
                    .is_err()
            );
        }
        let event_id = uuid::Uuid::new_v4();
        sqlx::query(
            "SELECT api.enqueue_outbox_event($1, $2, 'snmp.device.updated', 1::smallint,
             'device', 'relay-test', '{}'::jsonb, 0, 0)",
        )
        .bind(event_id)
        .bind(uuid::Uuid::new_v4())
        .execute(&admin)
        .await
        .unwrap();
        tick_once(&snmp, &main).await.unwrap();
        let status: String =
            sqlx::query_scalar("SELECT status FROM audit.outbox_event WHERE event_id = $1")
                .bind(event_id)
                .fetch_one(&admin)
                .await
                .unwrap();
        assert_eq!(status, "PUBLISHED");
        tick_once(&snmp, &main).await.unwrap();
    }

    #[test]
    fn connection_failure_diagnostics_do_not_contain_driver_text() {
        let error = sqlx::Error::Io(std::io::Error::other("不应输出的连接凭据"));
        let diagnostic = connection_error(SNMP_DATABASE, &error).to_string();
        assert!(diagnostic.contains("transport_failed"));
        assert!(!diagnostic.contains("不应输出"));
    }

    #[test]
    fn backoff_grows_then_caps() {
        assert_eq!(backoff_at_ms(0, 1), BACKOFF_BASE_MS);
        assert_eq!(backoff_at_ms(0, 2), BACKOFF_BASE_MS * 2);
        assert_eq!(backoff_at_ms(0, 3), BACKOFF_BASE_MS * 4);
        // 封顶：不允许无限增长把事件推到遥不可及的未来。
        assert_eq!(backoff_at_ms(0, 99), BACKOFF_MAX_MS);
        // 极端输入不得回绕成负数（否则事件立刻可见 → 忙循环）。
        assert_eq!(
            backoff_at_ms(i64::MAX / 2, 99),
            (i64::MAX / 2).saturating_add(BACKOFF_MAX_MS)
        );
    }

    #[test]
    fn source_name_takes_first_two_segments() {
        assert_eq!(
            source_name_for("snmp.runner_config.upserted"),
            "snmp.runner_config"
        );
        assert_eq!(source_name_for("snmp.device.deleted"), "snmp.device");
        // 单段事件类型不得 panic，也不得产生空串。
        assert_eq!(source_name_for("health"), "health");
    }

    #[test]
    fn url_encoding_escapes_userinfo_breakers() {
        // 密码里的 `@`/`:`/`/`/`%` 若原样拼接会破坏 userinfo 解析，导致连错库或认证失败。
        assert_eq!(urlencode("a@b:c/d%21"), "a%40b%3Ac%2Fd%2521");
        assert_eq!(urlencode("plain-Secret_1"), "plain-Secret_1");
    }

    #[test]
    fn database_url_embeds_encoded_password() {
        let url = database_url(SNMP_DATABASE, "p@ss:word");
        assert!(url.starts_with("postgres://adms_snmp_relay:"));
        assert!(url.contains("p%40ss%3Aword"));
        assert!(url.ends_with("/adms_snmp"));
    }
}
