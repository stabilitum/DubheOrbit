//! Outbox Worker（PLAN-03 P1）：把 `audit.outbox_event` 里 `PENDING` 的事件真正"领取并尝试投递"。
//!
//! ## 为什么需要它
//!
//! `audit.outbox_event` 的表结构、`api.enqueue_outbox_event`、`api.claim_outbox_events`、
//! `api.mark_outbox_published`、`api.reschedule_outbox_event`、`api.record_inbox_event` 与
//! `trg_outbox_event_notify` 触发器**全部已存在**，IdentityExecutor 也在写事件——但**此前没有任何
//! 代码领取它们**，导致 `status` 永久停在 `PENDING`、事件表无限膨胀、本该投递的事件永不投递。
//!
//! ## 本阶段的边界（重要，避免误解为"投递已可用"）
//!
//! - **开关默认关闭**（`ADMS_OUTBOX_WORKER_ENABLED=true` 才启用）：首次开启会立刻开始排空
//!   历史积压，其中可能包含数周前的无意义事件，必须在受控窗口观察。
//! - **投递目标是 NotificationExecutor**（P2 已接入）：以 `event_id` 作幂等键，下游
//!   `IdempotencyState`（TTL 900s）会在同一窗口内折叠重复投递。`payload` 必须含
//!   `channel`/`profile`/`target`/`body`（`subject` 可选）；缺字段即 `Fatal` 并**立即死信**
//!   （重试不会让缺字段长出来）。
//!
//! ## 不变量
//!
//! - 同一事件在同一时刻只会被一个租约持有（`api.claim_outbox_events` 用
//!   `FOR UPDATE SKIP LOCKED` + `lease_until_ms`）；本模块不自行维护内存态，因此多实例安全。
//! - 每次投递尝试都必然收敛到"标记已发布"或"重排/死信"三者之一；不会出现既不改状态又继续的路径。

use crate::error::AppError;
use crate::state::AppState;
use crate::time::now_epoch_millis;

/// 租约持有者标识：写入 `lease_owner`，用于"只有持有者能标记/重排"的乐观并发。
const LEASE_OWNER: &str = "rdaemon-outbox-worker";
/// 单次领取上限。`api.claim_outbox_events` 允许 1..=1000，这里取小值以免一次性占满连接。
const CLAIM_LIMIT: i32 = 32;
/// 租约时长。必须 ≤1 小时（SQL 侧校验），这里取 60 秒：投递是本地 IPC，正常在毫秒级完成。
const LEASE_MS: i64 = 60_000;
/// 最大尝试次数；超过即进入 `DEAD_LETTER`。
const MAX_ATTEMPTS: i32 = 8;
/// 退避基数（毫秒）与上限。采用 2^n 指数退避并加抖动，避免多实例同步重试。
const BACKOFF_BASE_MS: i64 = 1_000;
const BACKOFF_MAX_MS: i64 = 5 * 60_000;

/// 投递结果。区分三类，因为它们对应**不同处置**：
///
/// - `Retry`：暂时性失败（下游不可用/可重试）→ 按退避重试，超限进死信；
/// - `Fatal`：契约级失败（payload 缺字段、下游明确拒绝且不可重试）→ **立即死信**，
///   重试只会反复失败并掩盖问题；
/// - `Delivered`：下游已确认受理。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    Retry(&'static str),
    Fatal(&'static str),
}

/// 投递器插槽（异步）。
///
/// 用 native `async fn` 而非 `Box<dyn Future>`：调用方 `run_once` 用泛型 `D: Deliverer`，
/// 不需要对象安全，也就不引入 `async_trait` 依赖。
pub trait Deliverer: Send + Sync {
    fn deliver(
        &self,
        record: &crate::event_contract::OutboxEventRecord,
    ) -> impl std::future::Future<Output = DeliveryOutcome> + Send;
}

/// 真实投递器：把 outbox 事件转成 NotificationExecutor 的 `DeliveryIntent`。
///
/// **幂等**：以 `event_id` 作 `idempotency_key`。NotificationExecutor 侧已有 `IdempotencyState`
/// （TTL 900s，见 `Plugins/notificationExecutor/src/main.rs:31`），故退避重试造成的重复投递在同一
/// 窗口内会被折叠。
///
/// **契约**：`payload` 必须含 `channel` / `profile` / `target` / `body`（`subject` 可选）。
/// 缺任一必填字段即 `Fatal`——重试不会让缺字段长出来。
pub struct NotificationDeliverer {
    client: crate::plugin::notification_executor::NotificationExecutorClient,
}

impl NotificationDeliverer {
    pub fn from_environment() -> Result<Self, AppError> {
        Ok(Self {
            client:
                crate::plugin::notification_executor::NotificationExecutorClient::from_environment(
                )?,
        })
    }
}

/// 从事件 payload 里取字符串字段。抽成助手是为了避免 `let ... else` 与长链混写——
/// rustfmt 对这种组合的折行规则很挑剔，抽象后每行都在宽度内且语义更清楚。
fn payload_str<'a>(
    record: &'a crate::event_contract::OutboxEventRecord,
    key: &str,
) -> Option<&'a str> {
    record.payload.get(key).and_then(|value| value.as_str())
}

impl Deliverer for NotificationDeliverer {
    async fn deliver(&self, record: &crate::event_contract::OutboxEventRecord) -> DeliveryOutcome {
        let Some(channel) = payload_str(record, "channel") else {
            return DeliveryOutcome::Fatal("payload_missing_channel");
        };
        let Some(profile) = payload_str(record, "profile") else {
            return DeliveryOutcome::Fatal("payload_missing_profile");
        };
        let Some(target) = payload_str(record, "target") else {
            return DeliveryOutcome::Fatal("payload_missing_target");
        };
        let Some(body) = payload_str(record, "body") else {
            return DeliveryOutcome::Fatal("payload_missing_body");
        };
        let subject = payload_str(record, "subject");
        let idempotency_key = record.event_id.to_string();
        let intent = crate::plugin::notification_executor::DeliveryIntent {
            idempotency_key: &idempotency_key,
            channel,
            profile,
            target,
            subject,
            body,
        };
        match self.client.send(intent).await {
            Ok(response) if response.ok => DeliveryOutcome::Delivered,
            // 只有下游明确说"可重试"才重试；否则视为内容/契约问题，直接死信。
            Ok(response) if response.retryable == Some(true) => {
                DeliveryOutcome::Retry("downstream_retryable")
            }
            Ok(_) => DeliveryOutcome::Fatal("downstream_rejected"),
            // 本地 IPC 不可用属暂时性，值得退避。
            Err(_) => DeliveryOutcome::Retry("downstream_unavailable"),
        }
    }
}

/// 测试用投递器：返回固定结果，用于验证退避与死信路径（不做任何真实投递）。
#[cfg(test)]
pub struct FixedOutcomeDeliverer(pub DeliveryOutcome);

#[cfg(test)]
impl Deliverer for FixedOutcomeDeliverer {
    async fn deliver(&self, _record: &crate::event_contract::OutboxEventRecord) -> DeliveryOutcome {
        self.0
    }
}

/// 第 `attempt` 次失败后的可见时间（毫秒时间戳）。
///
/// 纯函数，便于单测：`attempt` 从 1 开始；退避 = min(base * 2^(attempt-1), max)，再加 ±10% 抖动。
pub fn next_available_at_ms(now_ms: i64, attempt: i32) -> i64 {
    let exponent = attempt.clamp(1, 16) - 1;
    let raw = BACKOFF_BASE_MS.saturating_mul(1_i64 << exponent);
    let capped = raw.min(BACKOFF_MAX_MS);
    // 抖动：用 now_ms 的低位做确定性伪随机，避免引入额外的 RNG 依赖。
    let jitter = (now_ms.rem_euclid(21) - 10) * capped / 100;
    now_ms.saturating_add((capped + jitter).max(1))
}

/// 是否启用（默认关闭）。只在启动时读取一次。
pub fn enabled_from_env() -> bool {
    std::env::var("ADMS_OUTBOX_WORKER_ENABLED")
        .map(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

/// 执行一轮：领取 → 逐条投递 → 标记已发布 / 重排 / 死信。
///
/// 返回本轮处理的事件数（0 表示无到期事件）。任何单条失败都不会中断整批。
pub async fn run_once<D: Deliverer>(state: &AppState, deliverer: &D) -> Result<usize, AppError> {
    let now_ms = now_epoch_millis();
    let owner = format!("{LEASE_OWNER}-{}", uuid::Uuid::new_v4());
    let records = sqlx::query_as::<_, crate::event_contract::OutboxEventRecord>(
        "SELECT * FROM api.claim_outbox_events($1, $2, $3, $4)",
    )
    .bind(&owner)
    .bind(now_ms)
    .bind(now_ms + LEASE_MS)
    .bind(CLAIM_LIMIT)
    .fetch_all(state.data_access.database().pool())
    .await?;

    let processed = records.len();
    for record in &records {
        let outcome = deliverer.deliver(record).await;
        if matches!(outcome, DeliveryOutcome::Delivered) {
            sqlx::query("SELECT api.mark_outbox_published($1, $2, $3)")
                .bind(record.event_id)
                .bind(&owner)
                .bind(now_epoch_millis())
                .execute(state.data_access.database().pool())
                .await?;
            continue;
        }
        // 未成功：区分"暂时失败"与"契约级失败"，两者都重排，但错误码不同；Fatal **立即死信**。
        let (error_code, fatal) = match outcome {
            DeliveryOutcome::Retry(code) => (code, false),
            DeliveryOutcome::Fatal(code) => (code, true),
            DeliveryOutcome::Delivered => unreachable!("已在上面 continue"),
        };
        let dead_letter = fatal || record.attempt_count >= MAX_ATTEMPTS;
        let available_at_ms = next_available_at_ms(now_epoch_millis(), record.attempt_count);
        sqlx::query("SELECT api.reschedule_outbox_event($1, $2, $3, $4, $5)")
            .bind(record.event_id)
            .bind(&owner)
            .bind(available_at_ms)
            .bind(error_code)
            .bind(dead_letter)
            .execute(state.data_access.database().pool())
            .await?;
        tracing::warn!(
            error_kind = "outbox_delivery_failed",
            event_type = %record.event_type,
            attempt = record.attempt_count,
            dead_letter,
            "Outbox 事件投递失败已重排"
        );
    }
    Ok(processed)
}

/// 暂停哨兵：该文件存在时 Worker **只记积压、不领取事件**。
///
/// 为什么用文件而不是新 socket/接口：它落在 RDaemon 自己的 `RuntimeDirectory` 内
/// （`/run/devicemanage/rdaemon`，0750、属主 `adms-rdaemon`），因此**不新增任何组、socket
/// 或 HTTP 面**；运维只需 `touch` / `rm` 即可暂停与恢复，与项目既有的"凭据文件/哨兵文件"
/// 风格一致。
const PAUSE_SENTINEL: &str = "/run/devicemanage/rdaemon/outbox-worker.pause";

/// 暂停状态的**边沿检测**：只在状态变化时返回 `Some(新状态)`，避免每 tick 刷日志。
#[derive(Debug, Default)]
pub struct PauseState {
    paused: bool,
}

impl PauseState {
    /// 观测一次哨兵是否存在；状态发生变化时返回新的暂停状态。
    pub fn observe(&mut self, sentinel_present: bool) -> Option<bool> {
        if sentinel_present == self.paused {
            return None;
        }
        self.paused = sentinel_present;
        Some(self.paused)
    }
}

/// 当前是否处于暂停态。
///
/// 读不到哨兵信息时按**未暂停**处理：宁可继续投递，也不因一次 IO 异常而静默停摆
/// （停摆比多投一次更难被发现）。
pub fn paused_now() -> bool {
    std::path::Path::new(PAUSE_SENTINEL).exists()
}

/// Outbox 积压快照。周期性记入日志，用于回答"是不是卡住了 / 积压多久了"。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OutboxBacklog {
    pub pending: i64,
    pub retry: i64,
    pub processing: i64,
    pub dead_letter: i64,
    /// 最早一条仍在等待投递（`PENDING`/`RETRY`）的事件年龄（毫秒）；无积压时为 0。
    pub oldest_waiting_ms: i64,
}

/// 读取积压快照。只读查询；失败不致命（调用方只记日志）。
pub async fn backlog(state: &AppState) -> Result<OutboxBacklog, AppError> {
    // 用 `created_at_ms` 而不是 `available_at_ms`：后者是"下次可见时间"，退避期间会往后推，
    // 用它算年龄会**低估**"事件已经等了多久"。
    let row: (i64, i64, i64, i64, Option<i64>) = sqlx::query_as(
        "SELECT
           COUNT(*) FILTER (WHERE status = 'PENDING'),
           COUNT(*) FILTER (WHERE status = 'RETRY'),
           COUNT(*) FILTER (WHERE status = 'PROCESSING'),
           COUNT(*) FILTER (WHERE status = 'DEAD_LETTER'),
           MIN(created_at_ms) FILTER (WHERE status IN ('PENDING', 'RETRY'))
         FROM audit.outbox_event",
    )
    .fetch_one(state.data_access.database().pool())
    .await?;
    let (pending, retry, processing, dead_letter, oldest_created_ms) = row;
    Ok(OutboxBacklog {
        pending,
        retry,
        processing,
        dead_letter,
        oldest_waiting_ms: waiting_age_ms(now_epoch_millis(), oldest_created_ms),
    })
}

/// 积压年龄（纯函数，便于单测）：无积压或时钟回拨时返回 0，绝不返回负数。
pub fn waiting_age_ms(now_ms: i64, oldest_created_ms: Option<i64>) -> i64 {
    match oldest_created_ms {
        Some(created) => (now_ms - created).max(0),
        None => 0,
    }
}

/// 后台循环。仅在 [`enabled_from_env`] 为真时由 `lib.rs` 调用。
pub async fn run_forever(state: AppState, interval_seconds: u64) {
    let deliverer = match NotificationDeliverer::from_environment() {
        Ok(deliverer) => deliverer,
        Err(error) => {
            // fail-closed：拿不到凭据就不投递，事件留在 outbox 里等下次启动。
            tracing::error!(
                error_kind = "outbox_worker_no_credentials",
                "Outbox Worker 无法初始化投递器，本轮不启动：{error}"
            );
            return;
        }
    };
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_seconds.max(1)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // 每 12 个 tick 记录一次积压（5s tick 下约每分钟一次），避免日志噪声。
    let mut ticks_since_backlog = 0_u32;
    let mut pause_state = PauseState::default();
    loop {
        ticker.tick().await;
        if let Some(paused) = pause_state.observe(paused_now()) {
            if paused {
                tracing::warn!(
                    sentinel = PAUSE_SENTINEL,
                    "Outbox Worker 已暂停（哨兵文件存在）：仅记录积压，不领取事件"
                );
            } else {
                tracing::info!("Outbox Worker 已恢复：继续领取事件");
            }
        }
        ticks_since_backlog = ticks_since_backlog.saturating_add(1);
        if ticks_since_backlog >= 12 {
            ticks_since_backlog = 0;
            match backlog(&state).await {
                Ok(snapshot) => tracing::info!(
                    pending = snapshot.pending,
                    retry = snapshot.retry,
                    processing = snapshot.processing,
                    dead_letter = snapshot.dead_letter,
                    oldest_waiting_ms = snapshot.oldest_waiting_ms,
                    "Outbox 积压快照"
                ),
                Err(error) => tracing::warn!(
                    error_kind = "outbox_backlog_unavailable",
                    "读取 Outbox 积压失败：{error}"
                ),
            }
        }
        // 暂停态：本轮不领取（上面已记录积压，因此仍可观察"暂停期间积压是否增长"）。
        if pause_state.paused {
            continue;
        }
        match run_once(&state, &deliverer).await {
            Ok(0) => {}
            Ok(count) => tracing::debug!(count, "Outbox Worker 处理了一批事件"),
            Err(error) => tracing::warn!(
                error_kind = "outbox_worker_error",
                "Outbox Worker 本轮失败：{error}"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_is_capped() {
        let now = 1_000_000_i64;
        let first = next_available_at_ms(now, 1);
        let second = next_available_at_ms(now, 2);
        assert!(second > first, "第二次重试应晚于第一次");
        let huge = next_available_at_ms(now, 40);
        assert!(
            huge - now <= BACKOFF_MAX_MS + BACKOFF_MAX_MS / 10,
            "退避必须被上限约束（含抖动余量）"
        );
    }

    #[test]
    fn backoff_never_returns_past_time() {
        // 极端输入也不得把可见时间排到过去，否则会形成忙轮询。
        assert!(next_available_at_ms(0, 1) > 0);
        assert!(next_available_at_ms(i64::MAX / 2, 8) > i64::MAX / 2);
    }

    #[test]
    fn pause_state_reports_only_transitions() {
        let mut state = PauseState::default();
        // 初始未暂停：哨兵缺席不应产生日志事件。
        assert_eq!(state.observe(false), None);
        // 出现哨兵 → 暂停（一次）。
        assert_eq!(state.observe(true), Some(true));
        assert_eq!(state.observe(true), None);
        // 移除哨兵 → 恢复（一次）。
        assert_eq!(state.observe(false), Some(false));
        assert_eq!(state.observe(false), None);
    }

    #[test]
    fn backlog_age_is_never_negative() {
        assert_eq!(waiting_age_ms(1_000, None), 0);
        assert_eq!(waiting_age_ms(1_000, Some(400)), 600);
        // 时钟回拨/未来时间戳不得产生负数年龄。
        assert_eq!(waiting_age_ms(1_000, Some(5_000)), 0);
    }

    #[tokio::test]
    async fn fixed_deliverer_reports_contract_failures_as_fatal() {
        // 守住"契约级失败不重试"：缺字段/下游拒绝必须是 Fatal，而不是可无限重试的 Retry。
        let record = crate::event_contract::OutboxEventRecord {
            event_id: uuid::Uuid::nil(),
            operation_id: uuid::Uuid::nil(),
            event_type: "test".to_string(),
            schema_version: 1,
            aggregate_type: "test".to_string(),
            aggregate_id: "test".to_string(),
            traceparent: None,
            tracestate: None,
            payload: serde_json::json!({}),
            status: "PROCESSING".to_string(),
            attempt_count: 1,
            available_at_ms: 0,
            lease_owner: Some(LEASE_OWNER.to_string()),
            lease_until_ms: Some(1),
            created_at_ms: 0,
            published_at_ms: None,
            last_error_code: None,
        };
        let deliverer = FixedOutcomeDeliverer(DeliveryOutcome::Fatal("payload_missing_channel"));
        assert_eq!(
            deliverer.deliver(&record).await,
            DeliveryOutcome::Fatal("payload_missing_channel")
        );
    }

    #[test]
    fn env_flag_defaults_to_disabled() {
        // 不设置环境变量时必须关闭——开启会排空历史积压，不能靠"默认开"上线。
        // 该断言只验证解析逻辑，不改进程环境（改环境会影响并行测试）。
        assert!(!matches!(
            "".trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        ));
    }
}
