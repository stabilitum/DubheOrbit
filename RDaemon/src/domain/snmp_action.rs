use serde::{Deserialize, Serialize};

/// `adms_snmp.snmp_action_rule` 的动作规则行投影。`rule_text` 保存纯文本 DSL；服务在提交给
/// Executor 前完成校验，告警器加载后再次解析。`priority` 越小越先执行。
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ActionRuleRecord {
    pub id: String,
    pub name: String,
    pub rule_text: String,
    pub priority: i32,
    pub enabled: bool,
    pub description: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Action-rule view for the admin API, camelCase to match the frontend.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionRuleView {
    pub id: String,
    pub name: String,
    pub rule_text: String,
    pub priority: i32,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl From<ActionRuleRecord> for ActionRuleView {
    fn from(record: ActionRuleRecord) -> Self {
        Self {
            id: record.id,
            name: record.name,
            rule_text: record.rule_text,
            priority: record.priority,
            enabled: record.enabled,
            description: record.description,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

/// Create/update request for an action rule. `id` is present only for updates. Unknown fields are
/// rejected so a typo does not silently no-op. The service validates `rule_text` via the DSL engine,
/// normalizes strings, and clamps `priority`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveActionRuleRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub rule_text: String,
    #[serde(default)]
    pub priority: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    /// Session op-token proving the caller re-authorized this write. Consumed once by the service
    /// against the `snmp.action-rule.write` scope before persisting.
    pub op_token: String,
}

/// Delete request body carrying the op-token for a write re-authorization. DELETE has no natural
/// body field otherwise; mirrors the assets/IAM delete pattern so the frontend op-token flow is
/// uniform across modules.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteActionRuleRequest {
    pub op_token: String,
}

/// Requeues one dead-letter action after an operator explicitly re-authorizes the retry.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplayActionDispatchRequest {
    pub alert_id: String,
    pub op_token: String,
}

/// Which whitelisted action produced a dispatch row. Serialized as the lowercase token stored in
/// `snmp_action_dispatch.action_kind`, matching the DSL action names so the frontend can label them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DispatchActionKind {
    Email,
    Webhook,
    Sms,
    Escalate,
    Silence,
}

impl DispatchActionKind {
    /// Lowercase token persisted in the `action_kind` column and echoed to the frontend.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Webhook => "webhook",
            Self::Sms => "sms",
            Self::Escalate => "escalate",
            Self::Silence => "silence",
        }
    }
}

/// Lifecycle status of a dispatch row. `pending` is eligible for a delivery lease, `delivering` has
/// a bounded lease, and `sent`/`dead_letter` are terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DispatchStatus {
    Pending,
    Scheduled,
    Silenced,
}

impl DispatchStatus {
    /// Lowercase token persisted in the `status` column and echoed to the frontend.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Scheduled => "scheduled",
            Self::Silenced => "silenced",
        }
    }
}

/// `adms_snmp.snmp_action_dispatch` 的动作派发行投影；DSL 每次为告警触发动作时生成一行。
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ActionDispatchRecord {
    pub id: String,
    pub alert_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub action_kind: String,
    pub profile: String,
    pub target: Option<String>,
    pub subject: Option<String>,
    pub body: Option<String>,
    pub status: String,
    pub detail: Option<String>,
    pub scheduled_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub next_attempt_at: Option<i64>,
    pub delivery_id: Option<String>,
    pub sent_at: Option<i64>,
    pub dead_lettered_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Action-dispatch view for the admin API, camelCase to match the frontend alert panel.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionDispatchView {
    pub id: String,
    pub alert_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub action_kind: String,
    pub profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheduled_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    pub attempt_count: i32,
    pub max_attempts: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dead_lettered_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl From<ActionDispatchRecord> for ActionDispatchView {
    fn from(record: ActionDispatchRecord) -> Self {
        Self {
            id: record.id,
            alert_id: record.alert_id,
            rule_id: record.rule_id,
            rule_name: record.rule_name,
            action_kind: record.action_kind,
            profile: record.profile,
            target: record.target,
            status: record.status,
            detail: record.detail,
            scheduled_at: record.scheduled_at,
            expires_at: record.expires_at,
            attempt_count: record.attempt_count,
            max_attempts: record.max_attempts,
            next_attempt_at: record.next_attempt_at,
            delivery_id: record.delivery_id,
            sent_at: record.sent_at,
            dead_lettered_at: record.dead_lettered_at,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

/// Values for inserting one dispatch row. Borrowed to avoid cloning on the alerter hot path.
pub struct NewActionDispatchValues<'a> {
    pub id: &'a str,
    pub alert_id: &'a str,
    pub rule_id: &'a str,
    pub rule_name: &'a str,
    pub action_kind: DispatchActionKind,
    pub target: Option<&'a str>,
    pub status: DispatchStatus,
    pub detail: Option<&'a str>,
    pub scheduled_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub now_epoch_millis: i64,
}
