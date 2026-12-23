use serde::{Deserialize, Serialize};

/// 工单只展示指定设备的无数据规则；不返回同租户其他规则或监控配置。
#[derive(Debug, Deserialize, Serialize, sqlx::FromRow)]
pub struct DiagnosisNodataRule {
    pub id: String,
    pub name: String,
    pub seconds: i32,
    pub revision: i64,
}

/// 封存后的终局结果。未知、缺字段或 IPC 失败不能解释成未执行。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodataSettlement {
    Applied(i64),
    Sealed,
}

/// 执行面只接受已获客户批准的单字段变更；所有字段来自服务端锁定的工单版本。
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosisNodataChange {
    pub tenant_id: uuid::Uuid,
    pub report_id: uuid::Uuid,
    pub ticket_id: uuid::Uuid,
    pub device_id: String,
    pub rule_id: String,
    pub revision: i64,
    pub old_seconds: i32,
    pub new_seconds: i32,
    pub executor_id: String,
    pub reviewer_id: String,
    pub deadline_ms: i64,
    pub dispatch_until_ms: i64,
}

/// Comparison operators a trigger rule can apply to a monitor item's latest sample. `Change` fires
/// when the value differs from the previously seen one; `NoData` fires when no fresh sample arrived
/// within the rule's `nodata_seconds` window. The rest are value-vs-threshold comparisons that fall
/// back to string comparison when either side is non-numeric (numeric operators simply do not match
/// a non-numeric value rather than erroring). The wire form is the lowercase token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TriggerOperator {
    Gt,
    Ge,
    Lt,
    Le,
    Eq,
    Ne,
    Change,
    Nodata,
}

impl TriggerOperator {
    /// Parses the wire token (case-insensitive) into an operator, or None if unrecognized. Shared
    /// source of truth for service-side validation and evaluation.
    pub fn from_token(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "gt" => Some(Self::Gt),
            "ge" => Some(Self::Ge),
            "lt" => Some(Self::Lt),
            "le" => Some(Self::Le),
            "eq" => Some(Self::Eq),
            "ne" => Some(Self::Ne),
            "change" => Some(Self::Change),
            "nodata" => Some(Self::Nodata),
            _ => None,
        }
    }

    /// The canonical lowercase token persisted in the database and sent over the wire.
    pub fn as_token(self) -> &'static str {
        match self {
            Self::Gt => "gt",
            Self::Ge => "ge",
            Self::Lt => "lt",
            Self::Le => "le",
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Change => "change",
            Self::Nodata => "nodata",
        }
    }

    /// True when the operator compares against `threshold` (which must therefore be present). The
    /// change/nodata operators need no threshold.
    pub fn needs_threshold(self) -> bool {
        !matches!(self, Self::Change | Self::Nodata)
    }
}

/// `adms_snmp.snmp_trigger_rule` 的触发规则行投影。`device_id`/`item_id` 为 NULL 表示任意；
/// 指定 `item_id` 时只匹配该监控项，仅指定 `device_id` 时匹配设备上的全部启用项。
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct TriggerRuleRecord {
    pub id: String,
    pub name: String,
    pub device_id: Option<String>,
    pub item_id: Option<String>,
    pub operator: String,
    pub threshold: Option<String>,
    pub nodata_seconds: i32,
    pub level: String,
    pub enabled: bool,
    pub description: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// 列表只返回已授权设备的显示名称及监控范围；具体标识及备注另需详情授权。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TriggerRuleSummary {
    pub id: String,
    pub name: String,
    pub device_name: Option<String>,
    pub specific_item: bool,
    pub operator: String,
    pub threshold: Option<String>,
    pub nodata_seconds: i32,
    pub level: String,
    pub enabled: bool,
}

impl From<TriggerRuleView> for TriggerRuleSummary {
    fn from(rule: TriggerRuleView) -> Self {
        Self {
            id: rule.id,
            name: rule.name,
            device_name: rule.device_name,
            specific_item: rule.item_id.is_some(),
            operator: rule.operator,
            threshold: rule.threshold,
            nodata_seconds: rule.nodata_seconds,
            level: rule.level,
            enabled: rule.enabled,
        }
    }
}

/// Trigger-rule view for the admin API, camelCase to match the frontend.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TriggerRuleView {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    pub operator: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<String>,
    pub nodata_seconds: i32,
    pub level: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// 每次评估开始时从 `adms_snmp.snmp_trigger_state` 读取的规则与监控项状态子集。
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct TriggerStateRecord {
    pub state: String,
    pub last_value: Option<String>,
    pub changed_at: i64,
    pub alert_id: Option<String>,
}

/// 一次评估输入：规则、具体监控项及其 `adms_snmp` 最新样本。`mapped_value` 优先参与比较，
/// 缺失时回退到 `raw_value`；从未产生样本时 `sample_checked_at` 为 None。
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct TriggerItemSample {
    pub rule_id: String,
    pub item_id: String,
    pub device_id: String,
    pub device_name: Option<String>,
    pub item_name: String,
    pub item_key: String,
    pub snmp_oid: String,
    pub mapped_value: Option<String>,
    pub raw_value: Option<String>,
    pub sample_state: Option<String>,
    pub sample_checked_at: Option<i64>,
}

impl From<TriggerRuleRecord> for TriggerRuleView {
    fn from(record: TriggerRuleRecord) -> Self {
        Self {
            id: record.id,
            name: record.name,
            device_name: None,
            device_id: record.device_id,
            item_id: record.item_id,
            operator: record.operator,
            threshold: record.threshold,
            nodata_seconds: record.nodata_seconds,
            level: record.level,
            enabled: record.enabled,
            description: record.description,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

/// Create/update request for a trigger rule. `id` is present only for updates. Unknown fields are
/// rejected so a typo does not silently no-op. The service validates operator/level/threshold and
/// clamps `nodata_seconds`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveTriggerRuleRequest {
    pub expected_revision: Option<i64>,
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub item_id: Option<String>,
    pub operator: String,
    #[serde(default)]
    pub threshold: Option<String>,
    #[serde(default)]
    pub nodata_seconds: Option<i32>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    /// Session op-token proving the caller re-authorized this write. Consumed once by the service
    /// against the `snmp.trigger-rule.write` scope before persisting.
    pub op_token: String,
}

/// Delete request body carrying the op-token for a write re-authorization, mirroring the assets/IAM
/// delete pattern so the frontend op-token flow is uniform across modules.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteTriggerRuleRequest {
    pub op_token: String,
}

#[derive(Debug, Serialize)]
pub struct TargetOption {
    pub id: String,
    pub name: String,
}
#[derive(Debug, Serialize)]
pub struct TargetOptions {
    pub list: Vec<TargetOption>,
    pub wildcard: bool,
    pub items: Vec<TargetOption>,
}

/// 只授予写权限时，启停响应不附带受详情权限保护的监控项和备注。
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum TriggerWriteResult {
    Detail(Box<TriggerRuleView>),
    Status {
        id: String,
        enabled: bool,
        #[serde(rename = "updatedAt")]
        updated_at: i64,
    },
}
