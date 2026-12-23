//! 告警规则命中后写入所属租户的外发队列。执行器重新校验投递许可，记录认领、重试及回执。

use std::collections::HashSet;

use uuid::Uuid;

use crate::domain::alerts::AlertRecord;
use crate::domain::snmp_action::{DispatchActionKind, DispatchStatus, NewActionDispatchValues};
use crate::error::AppError;
use crate::plugin::notification_executor::{DeliveryIntent, NotificationExecutorClient};
use crate::plugin::snmp_executor::SnmpExecutorClient;
use crate::service::snmp_action_dsl::{Action, ActionRule, AlertContext, parse_rule};
use crate::state::AppState;
use crate::time::now_epoch_millis;

/// 单条已解析规则：id/name 便于溯源，body 为求值用的 AST。
struct ParsedRule {
    id: String,
    name: String,
    rule: ActionRule,
}

/// 派发规划的产物：一条待落库的动作记录（拥有所有权，便于纯函数返回与单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDispatch {
    pub rule_id: String,
    pub rule_name: String,
    pub action_kind: DispatchActionKind,
    pub target: Option<String>,
    pub status: DispatchStatus,
    pub detail: Option<String>,
    pub scheduled_at: Option<i64>,
    pub expires_at: Option<i64>,
}

/// 去重键：同一告警下 (规则, 动作类型, 目标) 只派发一次，避免 repeat tick 刷屏。
fn dedup_key(
    rule_id: &str,
    kind: DispatchActionKind,
    target: Option<&str>,
) -> (String, String, String) {
    (
        rule_id.to_string(),
        kind.as_str().to_string(),
        target.unwrap_or("").to_string(),
    )
}

/// 秒偏移转未来 epoch-millis 绝对时刻，饱和运算防溢出。
fn future_millis(now: i64, seconds: u64) -> i64 {
    let offset = (seconds as i64).saturating_mul(1000);
    now.saturating_add(offset)
}

/// 纯派发规划：对每条已解析规则求值，命中则把其动作序列映射为待落库记录。
///
/// - `existing_keys`：该告警下已存在的派发去重键，命中即跳过（幂等，防 repeat 刷屏）。
/// - `silenced`：该告警当前处于静默窗口时，抑制新的通知类动作（email/webhook/sms/escalate），
///   但 silence 记录自身仍可落（用于续期，去重键会挡住重复）。
/// - `now`：本次 tick 时刻（epoch-millis），保证同批时间一致。
///
/// 无副作用、无 I/O，便于单测覆盖优先级、去重、静默抑制、时长换算等分支。
fn plan_dispatches(
    rules: &[ParsedRule],
    ctx: &AlertContext<'_>,
    existing_keys: &HashSet<(String, String, String)>,
    silenced: bool,
    now: i64,
) -> Vec<PlannedDispatch> {
    let mut planned = Vec::new();
    let mut seen: HashSet<(String, String, String)> = existing_keys.clone();

    for parsed in rules {
        if !parsed.rule.matches(ctx) {
            continue;
        }
        for action in &parsed.rule.actions {
            let candidate = map_action(&parsed.id, &parsed.name, action, now);
            let is_notify = !matches!(candidate.action_kind, DispatchActionKind::Silence);
            // 静默窗口内抑制通知类动作；silence 自身放行（重复由去重键拦截）。
            if silenced && is_notify {
                continue;
            }
            let key = dedup_key(
                &candidate.rule_id,
                candidate.action_kind,
                candidate.target.as_deref(),
            );
            if seen.contains(&key) {
                continue;
            }
            seen.insert(key);
            planned.push(candidate);
        }
    }
    planned
}

/// 把单个 DSL 动作映射为一条待落库派发记录（含状态/目标/调度时刻/明细）。
fn map_action(rule_id: &str, rule_name: &str, action: &Action, now: i64) -> PlannedDispatch {
    let base = |kind, target, status, detail, scheduled_at, expires_at| PlannedDispatch {
        rule_id: rule_id.to_string(),
        rule_name: rule_name.to_string(),
        action_kind: kind,
        target,
        status,
        detail,
        scheduled_at,
        expires_at,
    };
    match action {
        Action::Email(addr) => base(
            DispatchActionKind::Email,
            Some(addr.clone()),
            DispatchStatus::Pending,
            None,
            None,
            None,
        ),
        Action::Webhook(url) => base(
            DispatchActionKind::Webhook,
            Some(url.clone()),
            DispatchStatus::Pending,
            None,
            None,
            None,
        ),
        Action::Sms(number) => base(
            DispatchActionKind::Sms,
            Some(number.clone()),
            DispatchStatus::Pending,
            None,
            None,
            None,
        ),
        Action::Escalate { after_seconds, to } => base(
            DispatchActionKind::Escalate,
            Some(to.clone()),
            DispatchStatus::Scheduled,
            Some(format!("将于 {after_seconds}s 后升级至 {to}")),
            Some(future_millis(now, *after_seconds)),
            None,
        ),
        Action::Silence { for_seconds } => {
            // for_seconds==0 表示本告警生命周期静默（expires_at 为空）。
            let expires_at = if *for_seconds == 0 {
                None
            } else {
                Some(future_millis(now, *for_seconds))
            };
            base(
                DispatchActionKind::Silence,
                None,
                DispatchStatus::Silenced,
                Some("命中静默：抑制后续通知".to_string()),
                None,
                expires_at,
            )
        }
    }
}

/// 告警动作派发器。规则、去重、静默和通知状态均由 SNMP Executor 维护；RDaemon 只负责解析
/// DSL、规划动作并调用通知适配器。
#[derive(Clone)]
pub struct ActionDispatcher {
    executor: SnmpExecutorClient,
    database: crate::infrastructure::database::DatabaseStore,
    after: Option<Uuid>,
}

impl ActionDispatcher {
    pub fn new(state: &AppState) -> Self {
        Self {
            database: state.data_access.database().clone(),
            after: None,
            executor: SnmpExecutorClient::new(
                state
                    .config
                    .plugins
                    .snmp_watcher
                    .api
                    .executor_socket_path
                    .clone(),
            ),
        }
    }

    // 每个后台循环拥有独立游标。按主库的真实租户轮转，单次 tick 有限额，禁用的租户也要结清待发作业。
    async fn next_realms(&mut self, limit: i64) -> Result<Vec<Uuid>, AppError> {
        let count = limit.clamp(1, 32);
        let realms = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM data.tenants WHERE $1::uuid IS NULL OR id > $1 ORDER BY id LIMIT $2",
        )
        .bind(self.after)
        .bind(count)
        .fetch_all(self.database.pool())
        .await?;
        self.after = if realms.len() as i64 == count {
            realms.last().copied()
        } else {
            None
        };
        Ok(realms)
    }

    /// 提升到点的升级动作：把 `scheduled` 且 `scheduled_at <= now` 的升级记录翻为 `pending`（进入
    /// 外发件箱等待投递适配器）。状态守卫保证并发 tick 幂等，只有一次翻转成功。返回本次提升条数。
    ///
    /// 副作用：通过 SNMP Executor 原子更新 `snmp_action_dispatch`；IPC 或数据库失败向调用方传播。
    pub async fn promote_due_escalations(&mut self, limit: i64) -> Result<u64, AppError> {
        let now = now_epoch_millis();
        let realms = self.next_realms(limit).await?;
        let quota = limit / (realms.len() as i64).max(1);
        let mut total = 0;
        for realm in realms {
            match self
                .executor
                .promote_due_escalations(realm, now, quota)
                .await
            {
                Ok(rows) => total += rows.len() as u64,
                Err(error) => tracing::warn!(tenant_id = %realm, %error, "提升本租户到期通知失败"),
            }
        }
        Ok(total)
    }

    /// 对一条刚起/续的告警执行动作派发。以设备投影确认的租户加载启用规则并解析（不可解析者告警并跳过，绝不 panic），
    /// 依据既有派发记录去重、依据活跃静默窗口抑制通知，命中动作落库并打结构化 tracing。
    ///
    /// 副作用：`snmp_action_dispatch` 表 INSERT（每命中一个新动作一行）。无网络投递——email/webhook/
    /// sms 仅以 `pending` 持久化。单条动作落库失败被记录并吞掉，绝不因一个动作拖垮整条告警链路。
    pub async fn dispatch_for_alert(
        &self,
        tenant_id: Uuid,
        alert: &AlertRecord,
    ) -> Result<u64, AppError> {
        let enabled = self
            .executor
            .list_action_rules(tenant_id)
            .await?
            .into_iter()
            .filter(|rule| rule.enabled)
            .collect::<Vec<_>>();
        if enabled.is_empty() {
            return Ok(0);
        }

        // 解析：跳过语法错误的规则（保存期已校验，此处防御历史脏数据），不中断整批。
        let mut parsed_rules = Vec::with_capacity(enabled.len());
        for record in enabled {
            match parse_rule(&record.rule_text) {
                Ok(rule) => parsed_rules.push(ParsedRule {
                    id: record.id,
                    name: record.name,
                    rule,
                }),
                Err(error) => tracing::warn!(
                    error_kind = "snmp_action_parse",
                    rule_id = %record.id,
                    "启用的动作规则解析失败，本次跳过：{error}"
                ),
            }
        }
        if parsed_rules.is_empty() {
            return Ok(0);
        }

        let now = now_epoch_millis();
        let duration_seconds = alert.last_seen_at.saturating_sub(alert.first_seen_at) / 1000;
        let device = alert
            .device_name
            .as_deref()
            .unwrap_or(alert.source_name.as_str());
        let ctx = AlertContext {
            level: alert.level.as_str(),
            device,
            source: alert.source_type.as_str(),
            event: alert.event_type.as_str(),
            oid_name: alert.oid_name.as_deref().unwrap_or(""),
            value: alert.formatted_value.as_deref().unwrap_or(""),
            repeat: i64::from(alert.repeat_count),
            duration_seconds,
        };

        // 既有派发键（去重）与活跃静默窗口（抑制通知），均按本告警作用域查询。
        let existing = self
            .executor
            .list_action_dispatches(tenant_id, &alert.id)
            .await?;
        let existing_keys: HashSet<(String, String, String)> = existing
            .iter()
            .map(|row| {
                (
                    row.rule_id.clone(),
                    row.action_kind.clone(),
                    row.target.clone().unwrap_or_default(),
                )
            })
            .collect();
        let silenced = existing.iter().any(|row| {
            row.status == "silenced" && row.expires_at.is_none_or(|expires_at| expires_at > now)
        });

        let planned = plan_dispatches(&parsed_rules, &ctx, &existing_keys, silenced, now);
        let mut inserted = 0u64;
        for item in &planned {
            let id = format!("actdisp-{}", Uuid::new_v4());
            let values = NewActionDispatchValues {
                id: &id,
                alert_id: &alert.id,
                rule_id: &item.rule_id,
                rule_name: &item.rule_name,
                action_kind: item.action_kind,
                target: item.target.as_deref(),
                status: item.status,
                detail: item.detail.as_deref(),
                scheduled_at: item.scheduled_at,
                expires_at: item.expires_at,
                now_epoch_millis: now,
            };
            match self
                .executor
                .insert_action_dispatch(tenant_id, &values)
                .await
            {
                Ok(_) => {
                    inserted += 1;
                    tracing::info!(
                        alert_id = %alert.id,
                        rule_id = %item.rule_id,
                        action = item.action_kind.as_str(),
                        status = item.status.as_str(),
                        "告警动作已派发（外发件箱）"
                    );
                }
                Err(error) => tracing::warn!(
                    error_kind = "snmp_action_dispatch",
                    alert_id = %alert.id,
                    rule_id = %item.rule_id,
                    action = item.action_kind.as_str(),
                    "动作派发落库失败：{error}"
                ),
            }
        }
        Ok(inserted)
    }

    /// Claims and delivers a bounded notification batch. The durable row is claimed before the
    /// network call and committed by the SNMP Executor; a process crash therefore leaves only an
    /// expired lease to recover. `delivery_id` is stable for the logical row and is passed to the
    /// adapter as its idempotency key.
    pub async fn deliver_pending(&mut self, limit: i64) -> Result<u64, AppError> {
        let realms = self.next_realms(limit).await?;
        let quota = limit / (realms.len() as i64).max(1);
        let mut sent = 0;
        let mut client = None;
        for realm in realms {
            match self.deliver_for_realm(realm, quota, &mut client).await {
                Ok(count) => sent += count,
                Err(error) => tracing::warn!(tenant_id = %realm, %error, "处理本租户通知失败"),
            }
        }
        Ok(sent)
    }

    async fn delivery_permitted(&self, tenant_id: Uuid) -> Result<bool, AppError> {
        Ok(sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM data.tenants t JOIN data.tenant_package_features f ON f.package_id=t.package_id
                   WHERE t.id=$1 AND t.enabled AND f.feature_key='feature.alert-panel.action-rules.manage')",
            ).bind(tenant_id).fetch_one(self.database.pool()).await?)
    }

    async fn deliver_for_realm(
        &self,
        tenant_id: Uuid,
        limit: i64,
        adapter: &mut Option<NotificationExecutorClient>,
    ) -> Result<u64, AppError> {
        let mut sent = 0_u64;
        // 每行开始外发时才领取，使队尾不会在等待其他通知的过程中丢失租约。
        for _ in 0..limit {
            let now = now_epoch_millis();
            let lease_until = now.saturating_add(60_000);
            let permitted = self.delivery_permitted(tenant_id).await?;
            let Some(row) = self
                .executor
                .claim_due_notifications(tenant_id, permitted, now, 1, lease_until)
                .await?
                .pop()
            else {
                break;
            };
            if !self.delivery_permitted(tenant_id).await? {
                self.executor
                    .mark_notification_failure(
                        tenant_id,
                        &row.id,
                        row.attempt_count,
                        "租户或套餐授权已失效",
                        false,
                        now,
                        now,
                    )
                    .await?;
                continue;
            }
            let channel = match row.action_kind.as_str() {
                "email" => "email",
                "webhook" => "webhook",
                "sms" => "sms",
                // Escalation has one target and is delivered through the default email adapter.
                "escalate" => "email",
                _ => {
                    let _ = self
                        .executor
                        .mark_notification_failure(
                            tenant_id,
                            &row.id,
                            row.attempt_count,
                            "不支持的通知动作",
                            false,
                            now,
                            now,
                        )
                        .await;
                    continue;
                }
            };
            let Some(target) = row.target.as_deref() else {
                let _ = self
                    .executor
                    .mark_notification_failure(
                        tenant_id,
                        &row.id,
                        row.attempt_count,
                        "通知目标为空",
                        false,
                        now,
                        now,
                    )
                    .await;
                continue;
            };
            let fallback = format!("ADMS 告警 {} 命中规则 {}", row.alert_id, row.rule_name);
            let body = row.body.as_deref().unwrap_or(&fallback);
            let intent = DeliveryIntent {
                idempotency_key: &row.id,
                channel,
                profile: &row.profile,
                target,
                subject: row.subject.as_deref(),
                body,
            };
            let result = match adapter {
                Some(client) => client.send(intent).await,
                None => match NotificationExecutorClient::from_environment() {
                    Ok(client) => adapter.insert(client).send(intent).await,
                    Err(error) => Err(error),
                },
            };
            match result {
                Ok(response) if response.ok => {
                    let delivery_id = response.delivery_id.unwrap_or_else(|| row.id.clone());
                    if self
                        .executor
                        .mark_notification_sent(
                            tenant_id,
                            &row.id,
                            row.attempt_count,
                            &delivery_id,
                            now,
                        )
                        .await
                        .unwrap_or(false)
                    {
                        sent += 1;
                    }
                }
                Ok(response) => {
                    let detail = response.error.as_deref().unwrap_or("通知投递失败");
                    let retry_at = retry_at(now, row.attempt_count);
                    let _ = self
                        .executor
                        .mark_notification_failure(
                            tenant_id,
                            &row.id,
                            row.attempt_count,
                            detail,
                            response.retryable == Some(true),
                            retry_at,
                            now,
                        )
                        .await;
                }
                Err(_) => {
                    let retry_at = retry_at(now, row.attempt_count);
                    let _ = self
                        .executor
                        .mark_notification_failure(
                            tenant_id,
                            &row.id,
                            row.attempt_count,
                            "通知执行面不可用",
                            true,
                            retry_at,
                            now,
                        )
                        .await;
                }
            }
        }
        Ok(sent)
    }
}

fn retry_at(now: i64, attempt_count: i32) -> i64 {
    let exponent = attempt_count.saturating_sub(1).clamp(0, 10) as u32;
    let delay_seconds = 5_i64.saturating_mul(1_i64 << exponent).min(3_600);
    now.saturating_add(delay_seconds.saturating_mul(1_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造一条 ERROR / SNMP 告警上下文，命中蓝图示例的 level>=ERROR AND source=="SNMP"。
    fn error_ctx() -> AlertContext<'static> {
        AlertContext {
            level: "ERROR",
            device: "sw-core-01",
            source: "SNMP",
            event: "接口下线",
            oid_name: "ifOperStatus",
            value: "down",
            repeat: 5,
            duration_seconds: 120,
        }
    }

    fn parse(id: &str, name: &str, text: &str) -> ParsedRule {
        ParsedRule {
            id: id.to_string(),
            name: name.to_string(),
            rule: parse_rule(text).expect("测试规则应可解析"),
        }
    }

    #[test]
    fn plans_matched_actions_in_priority_order() {
        let rules = vec![parse(
            "r1",
            "接口告警",
            r#"WHEN level >= ERROR AND source == "SNMP" THEN email("ops@x.com"), webhook("https://h.x/a")"#,
        )];
        let planned = plan_dispatches(&rules, &error_ctx(), &HashSet::new(), false, 1_000);
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[0].action_kind, DispatchActionKind::Email);
        assert_eq!(planned[0].status, DispatchStatus::Pending);
        assert_eq!(planned[1].action_kind, DispatchActionKind::Webhook);
    }

    #[test]
    fn non_matching_rule_yields_nothing() {
        let rules = vec![parse(
            "r1",
            "仅 WARN",
            r#"WHEN level >= ERROR AND oid.name contains "ifInErrors" THEN email("ops@x.com")"#,
        )];
        let planned = plan_dispatches(&rules, &error_ctx(), &HashSet::new(), false, 1_000);
        assert!(planned.is_empty());
    }

    #[test]
    fn dedup_skips_already_dispatched_action() {
        let rules = vec![parse(
            "r1",
            "接口告警",
            r#"WHEN level >= ERROR THEN email("ops@x.com")"#,
        )];
        let mut existing = HashSet::new();
        existing.insert((
            "r1".to_string(),
            "email".to_string(),
            "ops@x.com".to_string(),
        ));
        let planned = plan_dispatches(&rules, &error_ctx(), &existing, false, 1_000);
        assert!(planned.is_empty(), "已派发的同一动作不应重复");
    }

    #[test]
    fn silence_suppresses_notifications_but_keeps_silence_row() {
        let rules = vec![parse(
            "r1",
            "接口告警",
            r#"WHEN level >= ERROR THEN email("ops@x.com"), silence(for=30m)"#,
        )];
        let planned = plan_dispatches(&rules, &error_ctx(), &HashSet::new(), true, 1_000);
        assert_eq!(planned.len(), 1, "静默期应抑制 email，仅保留 silence");
        assert_eq!(planned[0].action_kind, DispatchActionKind::Silence);
    }

    #[test]
    fn silence_lifetime_has_no_expiry_but_windowed_does() {
        let lifetime = vec![parse("r1", "静默", r#"WHEN level >= ERROR THEN silence()"#)];
        let planned = plan_dispatches(&lifetime, &error_ctx(), &HashSet::new(), false, 1_000);
        assert_eq!(planned[0].expires_at, None);

        let windowed = vec![parse(
            "r2",
            "静默",
            r#"WHEN level >= ERROR THEN silence(for=30m)"#,
        )];
        let planned = plan_dispatches(&windowed, &error_ctx(), &HashSet::new(), false, 1_000);
        assert_eq!(planned[0].expires_at, Some(1_000 + 1_800 * 1_000));
    }

    #[test]
    fn escalate_is_scheduled_with_future_time() {
        let rules = vec![parse(
            "r1",
            "升级",
            r#"WHEN level >= ERROR THEN escalate(after=15m, to="manager@x.com")"#,
        )];
        let planned = plan_dispatches(&rules, &error_ctx(), &HashSet::new(), false, 1_000);
        assert_eq!(planned[0].action_kind, DispatchActionKind::Escalate);
        assert_eq!(planned[0].status, DispatchStatus::Scheduled);
        assert_eq!(planned[0].scheduled_at, Some(1_000 + 900 * 1_000));
        assert_eq!(planned[0].target.as_deref(), Some("manager@x.com"));
    }

    #[test]
    fn silence_active_still_schedules_nothing_for_notify_actions() {
        // 静默期内 escalate 亦属通知类，应被抑制。
        let rules = vec![parse(
            "r1",
            "升级",
            r#"WHEN level >= ERROR THEN escalate(after=15m, to="m@x.com")"#,
        )];
        let planned = plan_dispatches(&rules, &error_ctx(), &HashSet::new(), true, 1_000);
        assert!(planned.is_empty());
    }
}
