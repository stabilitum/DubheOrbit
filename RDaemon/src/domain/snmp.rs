use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SnmpOidEnumValue {
    pub value: i64,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SnmpOidIndex {
    pub name: String,
    pub oid: String,
    pub syntax: String,
    pub implied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SnmpOidPollPlan {
    pub mode: String,
    pub oid: String,
    pub value_type: String,
    pub preprocessing: String,
    pub value_map: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SnmpOidEntry {
    pub key: String,
    pub oid: String,
    pub kind: String,
    pub module: String,
    pub syntax: String,
    pub textual_convention: String,
    pub units: String,
    pub description: String,
    pub status: String,
    pub access: String,
    pub indexes: Vec<SnmpOidIndex>,
    pub augments: String,
    pub enums: Vec<SnmpOidEnumValue>,
    pub poll_plan: Option<SnmpOidPollPlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SnmpOidLibraryWarning {
    pub code: String,
    pub message: String,
    pub line: Option<usize>,
    pub key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SnmpOidLibraryStats {
    pub parsed: usize,
    pub accepted: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SnmpOidLibraryParseView {
    pub format: String,
    pub entries: Vec<SnmpOidEntry>,
    #[serde(default)]
    pub oids: BTreeMap<String, String>,
    pub warnings: Vec<SnmpOidLibraryWarning>,
    pub stats: SnmpOidLibraryStats,
}

// ---- Global runner config --------------------------------------------------------------------

/// Global SNMP-Watcher runner configuration, mirroring the frontend `SnmpConfigPayload`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnmpConfigSaveRequest {
    pub polling_enabled: bool,
    pub interval_seconds: i32,
    pub timeout_ms: i32,
    pub retries: i32,
    pub trap_enabled: bool,
    pub trap_listen_host: String,
    pub trap_listen_port: i32,
    pub max_samples: i32,
    pub version: String,
    pub target_host: String,
    pub target_port: i32,
    /// Named OID map (e.g. sysName/cpu/memory/...). Stored verbatim as a JSON object.
    pub oids: BTreeMap<String, String>,
    /// Single-use二次授权 token；服务层强制消费（scope `snmp.config.write`）。
    /// 依据 CLAUDE.md 规则 15，缺失即拒绝，绝不放行。
    pub op_token: Option<String>,
}

/// Runtime status of the SNMP-Watcher worker, mirroring the frontend `SnmpRuntimeStatus`. All
/// fields come from the worker HTTP API; when the worker is unreachable, `running` is false.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnmpRuntimeStatusView {
    pub running: bool,
    pub polling_enabled: bool,
    pub trap_enabled: bool,
    pub target_host: String,
    pub target_port: i32,
    pub target_count: i64,
    pub item_count: i64,
    pub sample_count: i64,
    pub last_poll_at: Option<String>,
    pub last_poll_status: String,
    pub last_poll_message: String,
    pub desired_revision: String,
    pub active_revision: String,
    /// Number of enabled targets whose CredentialLease denied the last completed polling cycle.
    pub lease_degraded_targets: i64,
}

/// 平台只接收执行器健康与修订；内部状态还包含目标地址和轮询消息。
fn serialize_worker_health<S: serde::Serializer>(
    status: &SnmpRuntimeStatusView,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Health<'a> {
        running: bool,
        desired_revision: &'a str,
        active_revision: &'a str,
    }
    Health {
        running: status.running,
        desired_revision: &status.desired_revision,
        active_revision: &status.active_revision,
    }
    .serialize(serializer)
}

/// 平台采集参数和执行器健康状态。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnmpConfigView {
    pub polling_enabled: bool,
    pub interval_seconds: i32,
    pub timeout_ms: i32,
    pub retries: i32,
    pub trap_enabled: bool,
    pub trap_listen_host: String,
    pub trap_listen_port: i32,
    pub max_samples: i32,
    pub version: String,
    pub target_host: String,
    pub target_port: i32,
    pub oids: BTreeMap<String, String>,
    #[serde(serialize_with = "serialize_worker_health")]
    pub runtime_status: SnmpRuntimeStatusView,
    pub updated_at: i64,
}

/// Persisted global runner config projection.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct SnmpRunnerConfigRecord {
    pub polling_enabled: bool,
    pub interval_seconds: i32,
    pub timeout_ms: i32,
    pub retries: i32,
    pub trap_enabled: bool,
    pub trap_listen_host: String,
    pub trap_listen_port: i32,
    pub max_samples: i32,
    pub version: String,
    pub target_host: String,
    pub target_port: i32,
    pub oids_json: String,
    pub updated_at: i64,
}

impl SnmpRunnerConfigRecord {
    /// Parses the stored OID JSON object into a sorted map; a malformed value yields an empty map.
    pub fn oids(&self) -> BTreeMap<String, String> {
        serde_json::from_str(&self.oids_json).unwrap_or_default()
    }
}

/// Config push result, mirroring the frontend `SnmpPushResult`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnmpPushResultView {
    pub status: String,
    pub message: String,
    pub reloaded_at: i64,
    /// 执行面快照携带的 OID map 内容版本（etag）。前端和漂移检查会将它与 worker 运行状态
    /// 报告的版本比较。
    pub oid_version: String,
    /// Number of named OIDs in the pushed library snapshot.
    pub oid_count: usize,
    /// Immutable configuration revision requested from the worker.
    pub desired_revision: String,
}

/// Runner/connection test result, mirroring the frontend `SnmpTestResponse`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnmpTestResultView {
    pub status: String,
    pub latency_ms: i64,
    pub sample_data: serde_json::Value,
}

/// 平台运行器检查仅公开与配置页相同的状态摘要。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnmpRunnerTestView {
    pub status: &'static str,
    pub latency_ms: u64,
    #[serde(serialize_with = "serialize_worker_health")]
    pub sample_data: SnmpRuntimeStatusView,
}

/// 受限的单次 SNMP GET 请求。执行面从活动快照解析目标和凭据，调用方不能提交主机、
/// 端口或密钥。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnmpProbeRequest {
    pub device_id: String,
    pub oid: String,
    pub timeout_ms: i32,
}

// ---- OID libraries ---------------------------------------------------------------------------

/// OID library view, mirroring the frontend `SnmpOidLibrary`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnmpOidLibraryView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub source: String,
    pub oid_count: i32,
    pub oids: BTreeMap<String, String>,
    pub entries: Vec<SnmpOidEntry>,
    #[serde(default = "default_metadata_version")]
    pub metadata_version: String,
    #[serde(default = "default_source_format")]
    pub source_format: String,
    #[serde(default)]
    pub source_fingerprint: String,
    pub warnings: Vec<SnmpOidLibraryWarning>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// `POST /snmp/push` 请求体：只需携带二次授权 token。
///
/// 该端点的服务层方法 `SnmpService::push_config()` 还被设备批量动作等**内部路径**调用
/// （`service/assets.rs`），那些路径的授权已在各自入口消费，因此 op-token 在本端点
/// 的 **handler 层**消费，不放进服务层，避免内部调用被迫重复消费同一 token。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnmpPushRequest {
    pub op_token: Option<String>,
}

/// OID library import request, mirroring the frontend `SnmpOidLibraryImportRequest`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnmpOidLibraryImportRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub oids: BTreeMap<String, String>,
    #[serde(default)]
    pub entries: Vec<SnmpOidEntry>,
    #[serde(default)]
    pub source_format: Option<String>,
    #[serde(default)]
    pub source_fingerprint: Option<String>,
    #[serde(default)]
    pub warnings: Vec<SnmpOidLibraryWarning>,
    /// 二次授权 token（scope `snmp.config.write`）；缺失即拒绝。
    pub op_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct SnmpOidLibraryRecord {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub source: String,
    pub oid_count: i32,
    pub oids_json: String,
    #[serde(default)]
    pub metadata_json: String,
    #[serde(default = "default_metadata_version")]
    pub metadata_version: String,
    #[serde(default = "default_source_format")]
    pub source_format: String,
    #[serde(default)]
    pub source_fingerprint: String,
    #[serde(default)]
    pub warnings_json: String,
    pub created_at: i64,
    pub updated_at: i64,
}

fn default_metadata_version() -> String {
    "1".to_string()
}

fn default_source_format() -> String {
    "text".to_string()
}

impl SnmpOidLibraryRecord {
    pub fn into_view(self) -> SnmpOidLibraryView {
        let oids = serde_json::from_str(&self.oids_json).unwrap_or_default();
        let entries = serde_json::from_str(&self.metadata_json).unwrap_or_default();
        let warnings = serde_json::from_str(&self.warnings_json).unwrap_or_default();
        SnmpOidLibraryView {
            id: self.id,
            name: self.name,
            description: self.description.unwrap_or_default(),
            source: self.source,
            oid_count: self.oid_count,
            oids,
            entries,
            metadata_version: self.metadata_version,
            source_format: self.source_format,
            source_fingerprint: self.source_fingerprint,
            warnings,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

// ---- Device monitoring config ----------------------------------------------------------------

/// One SNMP monitor item, mirroring the frontend `SnmpMonitorItem`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnmpMonitorItemView {
    pub id: String,
    pub device_id: String,
    pub name: String,
    pub key: String,
    pub snmp_oid: String,
    pub value_type: String,
    pub delay_seconds: i32,
    pub timeout_ms: i32,
    pub enabled: bool,
    pub preprocessing: String,
    pub value_map_json: String,
    pub last_raw_value: String,
    pub last_mapped_value: String,
    pub last_state: String,
    pub last_error: String,
    pub last_checked_at: Option<i64>,
    pub next_check_at: Option<i64>,
    pub created_at: Option<i64>,
    pub updated_at: Option<i64>,
}

/// Device monitoring config view, mirroring the frontend `DeviceMonitoringConfig`. The SNMP v3
/// `authPassphrase`/`privPassphrase` are intentionally returned blank: secrets are stored
/// encrypted and never echoed. A blank passphrase on save means "keep the stored value".
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceMonitoringConfigView {
    pub device_id: String,
    pub enabled: bool,
    pub oid_library_id: String,
    pub oid_library_name: String,
    pub oid_library_json: String,
    pub version: String,
    pub community: String,
    pub port: i32,
    pub security_level: String,
    pub security_name: String,
    pub auth_protocol: String,
    pub auth_passphrase: String,
    pub priv_protocol: String,
    pub priv_passphrase: String,
    pub context_name: String,
    pub bulk_enabled: bool,
    pub max_repetitions: i32,
    pub poll_interval_seconds: i32,
    pub timeout_ms: i32,
    pub retry_count: i32,
    pub trap_enabled: bool,
    pub alert_enabled: bool,
    pub status: String,
    pub status_color: String,
    pub last_message: String,
    pub last_polled_at: Option<i64>,
    pub last_success_at: Option<i64>,
    pub last_error_at: Option<i64>,
    pub last_alert_level: String,
    pub last_alert_content: String,
    pub items: Vec<SnmpMonitorItemView>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// One monitor item in a save request, mirroring the frontend `SaveSnmpMonitorItemRequest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveSnmpMonitorItemRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub key: String,
    pub snmp_oid: String,
    pub value_type: String,
    pub delay_seconds: i32,
    pub timeout_ms: i32,
    pub enabled: bool,
    #[serde(default)]
    pub preprocessing: Option<String>,
    #[serde(default)]
    pub value_map_json: Option<String>,
}

/// Device monitoring save request, mirroring the frontend `SaveDeviceMonitoringRequest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveDeviceMonitoringRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    pub inherit_platform: Option<String>,
    pub enabled: bool,
    #[serde(default)]
    pub oid_library_id: Option<String>,
    pub version: String,
    /// v1/v2c community；省略或空值表示保留执行面中已托管的值，避免编辑其他字段时回显密钥。
    #[serde(default)]
    pub community: Option<String>,
    pub port: i32,
    #[serde(default)]
    pub security_level: Option<String>,
    #[serde(default)]
    pub security_name: Option<String>,
    #[serde(default)]
    pub auth_protocol: Option<String>,
    #[serde(default)]
    pub auth_passphrase: Option<String>,
    #[serde(default)]
    pub priv_protocol: Option<String>,
    #[serde(default)]
    pub priv_passphrase: Option<String>,
    #[serde(default)]
    pub context_name: Option<String>,
    #[serde(default)]
    pub bulk_enabled: Option<bool>,
    #[serde(default)]
    pub max_repetitions: Option<i32>,
    pub poll_interval_seconds: i32,
    pub timeout_ms: i32,
    pub retry_count: i32,
    pub trap_enabled: bool,
    pub alert_enabled: bool,
    #[serde(default)]
    pub items: Option<Vec<SaveSnmpMonitorItemRequest>>,
    /// 二次授权 token（scope `assets.device.monitoring.update`）；缺失即拒绝。
    pub op_token: Option<String>,
}

/// SNMP Executor 返回的设备配置权威记录；托管凭据不进入该记录，也不向视图回显。
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct DeviceSnmpConfigRecord {
    pub device_id: String,
    pub enabled: bool,
    pub oid_library_id: Option<String>,
    pub oid_library_name: Option<String>,
    pub oid_library_json: Option<String>,
    pub version: String,
    pub port: i32,
    pub security_level: String,
    pub security_name: Option<String>,
    pub auth_protocol: Option<String>,
    pub priv_protocol: Option<String>,
    pub context_name: Option<String>,
    pub bulk_enabled: bool,
    pub max_repetitions: i32,
    pub poll_interval_seconds: i32,
    pub timeout_ms: i32,
    pub retry_count: i32,
    pub trap_enabled: bool,
    pub alert_enabled: bool,
    pub status: String,
    pub status_color: String,
    pub last_message: Option<String>,
    pub last_polled_at: Option<i64>,
    pub last_success_at: Option<i64>,
    pub last_error_at: Option<i64>,
    pub last_alert_level: Option<String>,
    pub last_alert_content: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct SnmpMonitorItemRecord {
    pub id: String,
    pub device_id: String,
    pub name: String,
    pub item_key: String,
    pub snmp_oid: String,
    pub value_type: String,
    pub delay_seconds: i32,
    pub timeout_ms: i32,
    pub enabled: bool,
    pub preprocessing: Option<String>,
    pub value_map_json: Option<String>,
    pub last_raw_value: Option<String>,
    pub last_mapped_value: Option<String>,
    pub last_state: String,
    pub last_error: Option<String>,
    pub last_checked_at: Option<i64>,
    pub next_check_at: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

/// SNMP Executor 返回的启用目标元数据。RDaemon 只用它生成无凭据 worker 快照；该类型
/// 不包含任何数据库句柄、密文或明文凭据。
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct SnmpDeviceTargetRecord {
    pub device_id: String,
    pub device_name: String,
    pub host: String,
    pub version: String,
    pub port: i32,
    pub security_level: String,
    pub security_name: Option<String>,
    pub auth_protocol: Option<String>,
    pub priv_protocol: Option<String>,
    pub context_name: Option<String>,
    pub bulk_enabled: bool,
    pub max_repetitions: i32,
    pub poll_interval_seconds: i32,
    pub timeout_ms: i32,
    pub retry_count: i32,
    pub trap_enabled: bool,
    pub alert_enabled: bool,
}

impl SnmpMonitorItemRecord {
    pub fn into_view(self) -> SnmpMonitorItemView {
        SnmpMonitorItemView {
            id: self.id,
            device_id: self.device_id,
            name: self.name,
            key: self.item_key,
            snmp_oid: self.snmp_oid,
            value_type: self.value_type,
            delay_seconds: self.delay_seconds,
            timeout_ms: self.timeout_ms,
            enabled: self.enabled,
            preprocessing: self.preprocessing.unwrap_or_default(),
            value_map_json: self.value_map_json.unwrap_or_default(),
            last_raw_value: self.last_raw_value.unwrap_or_default(),
            last_mapped_value: self.last_mapped_value.unwrap_or_default(),
            last_state: self.last_state,
            last_error: self.last_error.unwrap_or_default(),
            last_checked_at: self.last_checked_at,
            next_check_at: Some(self.next_check_at),
            created_at: Some(self.created_at),
            updated_at: Some(self.updated_at),
        }
    }
}
