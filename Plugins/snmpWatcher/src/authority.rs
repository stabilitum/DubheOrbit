//! `adms_snmp` 权威数据模块。
//!
//! SNMP Executor 是本模块的唯一调用方。RDaemon 通过受限 Unix IPC 使用这些操作，不能取得
//! 数据库连接串，也不能把主库投影作为轮询、触发、动作或通知状态的输入。

use std::collections::HashMap;

use adms_rdaemon::snmp_authority_contract::{
    ActionDispatchRecord, ActionRuleRecord, AlertRecord, DeviceSnmpConfigRecord,
    SnmpDeviceTargetRecord, SnmpMonitorItemRecord, SnmpOidLibraryRecord, SnmpRunnerConfigRecord,
    TriggerItemSample, TriggerOperator, TriggerRuleRecord, TriggerStateRecord,
};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

const ALERT_COLUMNS: &str = "id, event_time, level, source_type, source_name, event_type, content, \
    username, ip, related_resource, device_id, device_name, profile_id, oid_name, oid, \
    formatted_value, repeat_count, first_seen_at, last_seen_at, status, detail_text, \
    raw_payload_json, raw_oid_json";
const TRIGGER_RULE_COLUMNS: &str = "id, name, device_id, item_id, operator, threshold, \
    nodata_seconds, level, enabled, description, created_at, updated_at";
const ACTION_RULE_COLUMNS: &str =
    "id, name, rule_text, priority, enabled, description, created_at, updated_at";
const DISPATCH_COLUMNS: &str = "id, alert_id, rule_id, rule_name, action_kind, profile, target, \
    subject, body, status, detail, scheduled_at, expires_at, attempt_count, max_attempts, \
    next_attempt_at, delivery_id, sent_at, dead_lettered_at, created_at, updated_at";

const RUNNER_CONFIG_COLUMNS: &str = "polling_enabled, interval_seconds, timeout_ms, retries, \
    trap_enabled, trap_listen_host, trap_listen_port, max_samples, version, target_host, \
    target_port, oids_json, updated_at";
const OID_LIBRARY_COLUMNS: &str = "id, name, description, source, oid_count, oids_json, metadata_json::text AS metadata_json, metadata_version, source_format, source_fingerprint, warnings_json::text AS warnings_json, created_at, updated_at";
const MONITOR_ITEM_COLUMNS: &str = "id, device_id, name, item_key, snmp_oid, value_type, \
    delay_seconds, timeout_ms, enabled, preprocessing, value_map_json, last_raw_value, \
    last_mapped_value, last_state, last_error, last_checked_at, next_check_at, created_at, updated_at";
const MAX_VALUE_MAP_JSON_BYTES: usize = 511;
const MAX_VALUE_MAP_ENTRIES: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerConfigWrite {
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
    pub updated_by_user_id: String,
    pub updated_by_username: String,
    pub now_epoch_millis: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OidLibraryWrite {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub source: String,
    pub oid_count: i32,
    pub oids_json: String,
    #[serde(default = "empty_metadata_json")]
    pub metadata_json: String,
    #[serde(default = "default_metadata_version")]
    pub metadata_version: String,
    #[serde(default = "default_source_format")]
    pub source_format: String,
    #[serde(default)]
    pub source_fingerprint: String,
    #[serde(default = "empty_metadata_json")]
    pub warnings_json: String,
    pub now_epoch_millis: i64,
}

fn empty_metadata_json() -> String {
    "[]".to_string()
}
fn default_metadata_version() -> String {
    "1".to_string()
}
fn default_source_format() -> String {
    "text".to_string()
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MonitorItemWrite {
    pub id: String,
    pub name: String,
    pub item_key: String,
    pub snmp_oid: String,
    pub value_type: String,
    pub delay_seconds: i32,
    pub timeout_ms: i32,
    pub enabled: bool,
    pub preprocessing: Option<String>,
    pub value_map_json: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceMonitoringWrite {
    pub initialize_only: bool,
    pub expected_revision: Option<i64>,
    pub tenant_id: Uuid,
    #[serde(default)]
    pub actor_id: Option<String>,
    pub device_id: String,
    pub device_name: String,
    pub host: String,
    pub enabled: bool,
    pub oid_library_id: Option<String>,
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
    pub items: Vec<MonitorItemWrite>,
    pub now_epoch_millis: i64,
}

impl RunnerConfigWrite {
    pub fn is_valid(&self) -> bool {
        (5..=86_400).contains(&self.interval_seconds)
            && (100..=60_000).contains(&self.timeout_ms)
            && (0..=10).contains(&self.retries)
            && valid_bounded_text(&self.trap_listen_host, 255)
            && (1..=65_535).contains(&self.trap_listen_port)
            && (1..=1_000_000).contains(&self.max_samples)
            && matches!(self.version.as_str(), "v1" | "v2c" | "v3")
            && valid_optional_text(&self.target_host, 255)
            && (1..=65_535).contains(&self.target_port)
            && valid_oid_map_json(&self.oids_json, None)
            && valid_token(&self.updated_by_user_id, 64)
            && valid_bounded_text(&self.updated_by_username, 128)
            && self.now_epoch_millis >= 0
    }
}

impl OidLibraryWrite {
    pub fn is_valid(&self) -> bool {
        valid_token(&self.id, 64)
            && valid_bounded_text(&self.name, 255)
            && self
                .description
                .as_deref()
                .is_none_or(|value| valid_optional_multiline(value, 1000))
            && valid_bounded_text(&self.source, 64)
            && (0..=1000).contains(&self.oid_count)
            && valid_oid_map_json(&self.oids_json, Some(self.oid_count as usize))
            && valid_json_array(&self.metadata_json)
            && valid_bounded_text(&self.metadata_version, 16)
            && valid_bounded_text(&self.source_format, 16)
            && valid_optional_text(&self.source_fingerprint, 128)
            && valid_json_array(&self.warnings_json)
            && self.now_epoch_millis >= 0
    }
}

impl DeviceMonitoringWrite {
    pub fn is_valid(&self) -> bool {
        self.actor_id
            .as_deref()
            .is_none_or(|value| valid_token(value, 64))
            && valid_token(&self.device_id, 64)
            && valid_bounded_text(&self.device_name, 255)
            && valid_bounded_text(&self.host, 253)
            && self
                .oid_library_id
                .as_deref()
                .is_none_or(|value| valid_token(value, 64))
            && matches!(self.version.as_str(), "v1" | "v2c" | "v3")
            && (1..=65_535).contains(&self.port)
            && matches!(
                self.security_level.as_str(),
                "noAuthNoPriv" | "authNoPriv" | "authPriv"
            )
            && self
                .security_name
                .as_deref()
                .is_none_or(|value| valid_bounded_text(value, 255))
            && self
                .auth_protocol
                .as_deref()
                .is_none_or(|value| valid_token(value, 32))
            && self
                .priv_protocol
                .as_deref()
                .is_none_or(|value| valid_token(value, 32))
            && self
                .context_name
                .as_deref()
                .is_none_or(|value| valid_bounded_text(value, 255))
            && (1..=1000).contains(&self.max_repetitions)
            && (5..=86_400).contains(&self.poll_interval_seconds)
            && (100..=60_000).contains(&self.timeout_ms)
            && (0..=10).contains(&self.retry_count)
            && self.items.len() <= 512
            && self.items.iter().all(MonitorItemWrite::is_valid)
            && self.now_epoch_millis >= 0
    }
}

impl MonitorItemWrite {
    fn is_valid(&self) -> bool {
        valid_token(&self.id, 64)
            && valid_bounded_text(&self.name, 255)
            && valid_bounded_text(&self.item_key, 255)
            && valid_bounded_text(&self.snmp_oid, 512)
            && matches!(
                self.value_type.as_str(),
                "unsigned" | "numeric" | "float" | "text"
            )
            && (0..=86_400).contains(&self.delay_seconds)
            && (100..=60_000).contains(&self.timeout_ms)
            && self
                .preprocessing
                .as_deref()
                .is_none_or(|value| valid_optional_text(value, 128))
            && self
                .value_map_json
                .as_deref()
                .is_none_or(valid_value_map_json)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TriggerRuleWrite {
    pub expected_revision: Option<i64>,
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
    pub now_epoch_millis: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionRuleWrite {
    pub edit_existing: bool,
    pub id: String,
    pub name: String,
    pub rule_text: String,
    pub priority: i32,
    pub enabled: bool,
    pub description: Option<String>,
    pub now_epoch_millis: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionDispatchWrite {
    pub id: String,
    pub alert_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub action_kind: String,
    pub target: Option<String>,
    pub status: String,
    pub detail: Option<String>,
    pub scheduled_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub now_epoch_millis: i64,
}

impl TriggerRuleWrite {
    pub fn is_valid(&self) -> bool {
        valid_token(&self.id, 64)
            && valid_bounded_text(&self.name, 255)
            && self
                .device_id
                .as_deref()
                .is_none_or(|value| valid_token(value, 64))
            && self
                .item_id
                .as_deref()
                .is_none_or(|value| valid_token(value, 64))
            && matches!(
                self.operator.as_str(),
                "gt" | "ge" | "lt" | "le" | "eq" | "ne" | "change" | "nodata"
            )
            && match self.operator.as_str() {
                "change" | "nodata" => self.threshold.is_none(),
                _ => self
                    .threshold
                    .as_deref()
                    .is_some_and(|value| valid_bounded_text(value, 255)),
            }
            && (60..=7200).contains(&self.nodata_seconds)
            && matches!(self.level.as_str(), "WARN" | "ERROR")
            && self
                .description
                .as_deref()
                .is_none_or(|value| valid_optional_text(value, 1000))
            && self.now_epoch_millis >= 0
    }
}

impl ActionRuleWrite {
    pub fn is_valid(&self) -> bool {
        valid_token(&self.id, 64)
            && valid_bounded_text(&self.name, 255)
            && !self.rule_text.trim().is_empty()
            && self.rule_text.len() <= 4000
            && !self
                .rule_text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            && (0..=10000).contains(&self.priority)
            && self
                .description
                .as_deref()
                .is_none_or(|value| valid_optional_text(value, 1000))
            && self.now_epoch_millis >= 0
    }
}

impl ActionDispatchWrite {
    pub fn is_valid(&self) -> bool {
        let kind_and_state_valid = match self.action_kind.as_str() {
            "email" | "webhook" | "sms" => {
                self.status == "pending"
                    && self
                        .target
                        .as_deref()
                        .is_some_and(|value| valid_bounded_text(value, 512))
                    && self.scheduled_at.is_none()
                    && self.expires_at.is_none()
            }
            "escalate" => {
                self.status == "scheduled"
                    && self
                        .target
                        .as_deref()
                        .is_some_and(|value| valid_bounded_text(value, 512))
                    && self
                        .scheduled_at
                        .is_some_and(|value| value >= self.now_epoch_millis)
                    && self.expires_at.is_none()
            }
            "silence" => {
                self.status == "silenced"
                    && self.target.is_none()
                    && self.scheduled_at.is_none()
                    && self
                        .expires_at
                        .is_none_or(|value| value > self.now_epoch_millis)
            }
            _ => false,
        };
        valid_token(&self.id, 64)
            && valid_token(&self.alert_id, 64)
            && valid_token(&self.rule_id, 64)
            && valid_bounded_text(&self.rule_name, 255)
            && self
                .detail
                .as_deref()
                .is_none_or(|value| valid_optional_text(value, 1000))
            && self.now_epoch_millis >= 0
            && kind_and_state_valid
    }
}

fn valid_token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn valid_bounded_text(value: &str, max: usize) -> bool {
    !value.is_empty() && valid_optional_text(value, max)
}

fn valid_optional_text(value: &str, max: usize) -> bool {
    value.len() <= max && !value.contains('\0') && !value.chars().any(char::is_control)
}

fn valid_optional_multiline(value: &str, max: usize) -> bool {
    value.len() <= max
        && !value.chars().any(|character| {
            (character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
                || matches!(character, '<' | '>')
        })
}

fn valid_value_map_json(value: &str) -> bool {
    if value.is_empty()
        || value.len() > MAX_VALUE_MAP_JSON_BYTES
        || value.contains('\0')
        || value.chars().any(char::is_control)
    {
        return false;
    }
    let Ok(serde_json::Value::Object(entries)) = serde_json::from_str(value) else {
        return false;
    };
    entries.len() <= MAX_VALUE_MAP_ENTRIES
        && entries.iter().all(|(key, mapped)| {
            !key.is_empty()
                && key.len() <= 128
                && !key.chars().any(char::is_control)
                && mapped.as_str().is_some_and(|mapped| {
                    mapped.len() <= 255 && !mapped.chars().any(char::is_control)
                })
        })
}

fn valid_oid_map_json(value: &str, expected_count: Option<usize>) -> bool {
    if value.is_empty() || value.len() > 262_144 {
        return false;
    }
    let Ok(oids) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(value) else {
        return false;
    };
    if oids.len() > 1000 || expected_count.is_some_and(|count| count != oids.len()) {
        return false;
    }
    oids.iter().all(|(key, value)| {
        !key.is_empty()
            && key.len() <= 128
            && key
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
            && value.as_str().is_some_and(valid_oid)
    })
}

fn valid_json_array(value: &str) -> bool {
    if value.is_empty() || value.len() > 2 * 1024 * 1024 || value.contains('\0') {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(value)
        .ok()
        .is_some_and(|parsed| parsed.is_array())
}

fn valid_oid(value: &str) -> bool {
    if value.is_empty() || value.len() > 512 {
        return false;
    }
    let body = value.strip_prefix('.').unwrap_or(value);
    !body.is_empty()
        && body
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

pub async fn get_runner_config(pool: &PgPool) -> anyhow::Result<Option<SnmpRunnerConfigRecord>> {
    let sql = format!(
        "SELECT {RUNNER_CONFIG_COLUMNS} FROM snmp_runner_config WHERE config_id = 'default'"
    );
    Ok(sqlx::query_as(&sql).fetch_optional(pool).await?)
}

pub async fn upsert_runner_config(
    pool: &PgPool,
    config: RunnerConfigWrite,
) -> anyhow::Result<SnmpRunnerConfigRecord> {
    sqlx::query(
        "SELECT api.upsert_snmp_runner_config(\
         $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
    )
    .bind(config.polling_enabled)
    .bind(config.interval_seconds)
    .bind(config.timeout_ms)
    .bind(config.retries)
    .bind(config.trap_enabled)
    .bind(config.trap_listen_host)
    .bind(config.trap_listen_port)
    .bind(config.max_samples)
    .bind(config.version)
    .bind(config.target_host)
    .bind(config.target_port)
    .bind(config.oids_json)
    .bind(config.updated_by_user_id)
    .bind(config.updated_by_username)
    .bind(config.now_epoch_millis)
    .execute(pool)
    .await?;
    get_runner_config(pool)
        .await?
        .context("SNMP runner 配置写入后不可见")
}

pub async fn list_oid_libraries(pool: &PgPool) -> anyhow::Result<Vec<SnmpOidLibraryRecord>> {
    let sql = format!(
        "SELECT {OID_LIBRARY_COLUMNS} FROM snmp_oid_library ORDER BY updated_at DESC, name"
    );
    Ok(sqlx::query_as(&sql).fetch_all(pool).await?)
}

pub async fn get_oid_library(
    pool: &PgPool,
    id: &str,
) -> anyhow::Result<Option<SnmpOidLibraryRecord>> {
    let sql = format!("SELECT {OID_LIBRARY_COLUMNS} FROM snmp_oid_library WHERE id = $1");
    Ok(sqlx::query_as(&sql).bind(id).fetch_optional(pool).await?)
}

pub async fn create_oid_library(
    pool: &PgPool,
    library: OidLibraryWrite,
) -> anyhow::Result<SnmpOidLibraryRecord> {
    let id = library.id.clone();
    sqlx::query(
        "SELECT api.create_snmp_oid_library_v2($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(library.id)
    .bind(library.name)
    .bind(library.description)
    .bind(library.source)
    .bind(library.oid_count)
    .bind(library.oids_json)
    .bind(library.metadata_json)
    .bind(library.metadata_version)
    .bind(library.source_format)
    .bind(library.source_fingerprint)
    .bind(library.warnings_json)
    .bind(library.now_epoch_millis)
    .execute(pool)
    .await?;
    get_oid_library(pool, &id)
        .await?
        .context("SNMP OID 库写入后不可见")
}

pub async fn get_device_config<'e>(
    pool: impl sqlx::Executor<'e, Database = Postgres>,
    device_id: &str,
) -> anyhow::Result<Option<DeviceSnmpConfigRecord>> {
    Ok(sqlx::query_as(
        r#"
SELECT d.device_id, d.enabled, d.oid_library_id, library.name AS oid_library_name,
       library.oids_json AS oid_library_json, d.version, d.port, d.security_level,
       d.security_name, d.auth_protocol, d.priv_protocol, d.context_name, d.bulk_enabled,
       d.max_repetitions, d.poll_interval_seconds, d.timeout_ms, d.retry_count,
       d.trap_enabled, d.alert_enabled, d.status,
       CASE d.status WHEN 'ok' THEN '#67C23A' WHEN 'error' THEN '#F56C6C' ELSE '#909399' END AS status_color,
       d.last_message, d.last_polled_at, d.last_success_at, d.last_error_at,
       latest_alert.level AS last_alert_level, latest_alert.content AS last_alert_content,
       d.created_at, d.updated_at
FROM snmp_device_config AS d
LEFT JOIN snmp_oid_library AS library ON library.id = d.oid_library_id
LEFT JOIN LATERAL (
  SELECT level, content FROM snmp_alert
  WHERE device_id = d.device_id ORDER BY last_seen_at DESC, id DESC LIMIT 1
) AS latest_alert ON TRUE
WHERE d.device_id = $1
"#,
    )
    .bind(device_id)
    .fetch_optional(pool)
    .await?)
}

pub async fn list_monitor_items<'e>(
    pool: impl sqlx::Executor<'e, Database = Postgres>,
    device_id: &str,
) -> anyhow::Result<Vec<SnmpMonitorItemRecord>> {
    let sql = format!(
        "SELECT {MONITOR_ITEM_COLUMNS} FROM snmp_monitor_item \
         WHERE device_id = $1 ORDER BY item_key"
    );
    Ok(sqlx::query_as(&sql).bind(device_id).fetch_all(pool).await?)
}

/// 后台可达性检查只取这个租户已启用监控的状态、时间和周期。
pub async fn owned_observation(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: &str,
) -> anyhow::Result<Option<(String, Option<i64>, i32)>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('adms.tenant_id',$1,true)")
        .bind(tenant_id.to_string())
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query_as(
        "SELECT d.status,d.last_polled_at,d.poll_interval_seconds FROM data.snmp_device_config d
         JOIN data.snmp_device_origin o ON o.device_id=d.device_id
         WHERE o.tenant_id=$1 AND d.device_id=$2 AND d.enabled",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row)
}

/// 读取同一快照中的配置和采集项；后台生成全局采集快照的入口不对租户开放。
pub async fn owned_monitoring(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: &str,
) -> anyhow::Result<(Option<DeviceSnmpConfigRecord>, Vec<SnmpMonitorItemRecord>)> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('adms.tenant_id',$1,true)")
        .bind(tenant_id.to_string())
        .execute(&mut *tx)
        .await?;
    let owned: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM data.snmp_device_origin WHERE device_id=$1 AND tenant_id=$2)",
    )
    .bind(device_id)
    .bind(tenant_id)
    .fetch_one(&mut *tx)
    .await?;
    let result = if owned {
        (
            get_device_config(&mut *tx, device_id).await?,
            list_monitor_items(&mut *tx, device_id).await?,
        )
    } else {
        (None, Vec::new())
    };
    tx.commit().await?;
    Ok(result)
}

pub async fn list_enabled_device_targets(
    pool: &PgPool,
) -> anyhow::Result<Vec<SnmpDeviceTargetRecord>> {
    Ok(sqlx::query_as(
        r#"
SELECT device_id, device_name, host, version, port, security_level, security_name,
       auth_protocol, priv_protocol, context_name, bulk_enabled, max_repetitions,
       poll_interval_seconds, timeout_ms, retry_count, trap_enabled, alert_enabled
FROM snmp_device_config
WHERE enabled = TRUE AND host <> ''
ORDER BY device_id
"#,
    )
    .fetch_all(pool)
    .await?)
}

#[derive(Debug)]
pub struct MonitoringConflict;

impl std::fmt::Display for MonitoringConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("监控配置已变更")
    }
}

impl std::error::Error for MonitoringConflict {}

pub async fn save_device_monitoring(
    pool: &PgPool,
    config: DeviceMonitoringWrite,
    community_ciphertext: Option<String>,
    auth_ciphertext: Option<String>,
    priv_ciphertext: Option<String>,
) -> anyhow::Result<bool> {
    let mut transaction = tenant_tx(pool, config.tenant_id).await?;
    sqlx::query("SELECT api.bind_snmp_device_origin($1)")
        .bind(&config.device_id)
        .execute(&mut *transaction)
        .await?;
    // 设备独占锁覆盖首次初始化和手动修改；迟到的向导重试只能读回已有结果。
    let previous: Option<i64> =
        sqlx::query_scalar("SELECT updated_at FROM snmp_device_config WHERE device_id=$1")
            .bind(&config.device_id)
            .fetch_optional(&mut *transaction)
            .await?;
    if config.initialize_only && previous.is_some() {
        transaction.commit().await?;
        return Ok(true);
    }
    if config
        .expected_revision
        .is_some_and(|r| r != previous.unwrap_or(0))
    {
        return Err(MonitoringConflict.into());
    }
    let revision = config
        .now_epoch_millis
        .max(previous.unwrap_or(0).saturating_add(1));
    sqlx::query("SELECT set_config('adms.actor_id',$1,TRUE)")
        .bind(config.actor_id.as_deref().unwrap_or_default())
        .execute(&mut *transaction)
        .await?;
    let credentials_stored =
        sqlx::query_scalar::<_, bool>("SELECT api.upsert_snmp_credentials($1, $2, $3, $4, $5, $6)")
            .bind(&config.device_id)
            .bind(&config.version)
            .bind(community_ciphertext)
            .bind(auth_ciphertext)
            .bind(priv_ciphertext)
            .bind(config.now_epoch_millis)
            .fetch_one(&mut *transaction)
            .await?;
    // 关闭监控的设备不需要采集凭据；启用时仍由权威库检查新值或既有密文。
    if !credentials_stored && config.enabled {
        return Ok(false);
    }

    sqlx::query(
        "SELECT api.upsert_snmp_device_config(\
         $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
         $16, $17, $18, $19, $20)",
    )
    .bind(&config.device_id)
    .bind(&config.device_name)
    .bind(&config.host)
    .bind(config.enabled)
    .bind(&config.oid_library_id)
    .bind(&config.version)
    .bind(config.port)
    .bind(&config.security_level)
    .bind(&config.security_name)
    .bind(&config.auth_protocol)
    .bind(&config.priv_protocol)
    .bind(&config.context_name)
    .bind(config.bulk_enabled)
    .bind(config.max_repetitions)
    .bind(config.poll_interval_seconds)
    .bind(config.timeout_ms)
    .bind(config.retry_count)
    .bind(config.trap_enabled)
    .bind(config.alert_enabled)
    .bind(revision)
    .execute(&mut *transaction)
    .await?;

    let ids: Vec<String> = config.items.iter().map(|item| item.id.clone()).collect();
    let names: Vec<String> = config.items.iter().map(|item| item.name.clone()).collect();
    let item_keys: Vec<String> = config
        .items
        .iter()
        .map(|item| item.item_key.clone())
        .collect();
    let oids: Vec<String> = config
        .items
        .iter()
        .map(|item| item.snmp_oid.clone())
        .collect();
    let value_types: Vec<String> = config
        .items
        .iter()
        .map(|item| item.value_type.clone())
        .collect();
    let delay_seconds: Vec<i32> = config.items.iter().map(|item| item.delay_seconds).collect();
    let timeout_ms: Vec<i32> = config.items.iter().map(|item| item.timeout_ms).collect();
    let enabled: Vec<bool> = config.items.iter().map(|item| item.enabled).collect();
    let preprocessing: Vec<Option<String>> = config
        .items
        .iter()
        .map(|item| item.preprocessing.clone())
        .collect();
    let value_maps: Vec<Option<String>> = config
        .items
        .iter()
        .map(|item| item.value_map_json.clone())
        .collect();
    sqlx::query(
        "SELECT api.replace_snmp_monitor_items(\
         $1, $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::int[], \
         $8::int[], $9::boolean[], $10::text[], $11::text[], $12)",
    )
    .bind(&config.device_id)
    .bind(ids)
    .bind(names)
    .bind(item_keys)
    .bind(oids)
    .bind(value_types)
    .bind(delay_seconds)
    .bind(timeout_ms)
    .bind(enabled)
    .bind(preprocessing)
    .bind(value_maps)
    .bind(config.now_epoch_millis)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(true)
}

pub async fn delete_device_authority(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: &str,
    now_epoch_millis: i64,
) -> anyhow::Result<bool> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let result = sqlx::query_scalar("SELECT api.delete_snmp_device_authority($1, $2)")
        .bind(device_id)
        .bind(now_epoch_millis)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn list_trigger_rules(
    pool: &PgPool,
    tenant_id: Uuid,
) -> anyhow::Result<Vec<TriggerRuleRecord>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let sql = format!(
        "SELECT {TRIGGER_RULE_COLUMNS} FROM snmp_trigger_rule ORDER BY created_at DESC, id DESC"
    );
    let result = sqlx::query_as(&sql).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn diagnosis_nodata_rules(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: &str,
    rule_id: Option<&str>,
) -> anyhow::Result<Vec<adms_rdaemon::snmp_authority_contract::DiagnosisNodataRule>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let rules =
        sqlx::query_as("SELECT id,name,seconds,revision FROM api.diagnosis_nodata_rules($1,$2)")
            .bind(device_id)
            .bind(rule_id)
            .fetch_all(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(rules)
}

pub async fn get_trigger_rule(
    pool: &PgPool,
    tenant_id: Uuid,
    id: &str,
) -> anyhow::Result<Option<TriggerRuleRecord>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let sql = format!("SELECT {TRIGGER_RULE_COLUMNS} FROM snmp_trigger_rule WHERE id = $1");
    let result = sqlx::query_as(&sql)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn set_snmp_trigger_rule_status(
    pool: &PgPool,
    tenant_id: Uuid,
    id: &str,
    enabled: bool,
    revision: i64,
) -> anyhow::Result<Option<TriggerRuleRecord>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let sql = format!(
        "SELECT {TRIGGER_RULE_COLUMNS} FROM api.set_snmp_trigger_rule_status($1,$2,(extract(epoch from clock_timestamp()) * 1000)::bigint,$3) WHERE id IS NOT NULL"
    );
    let result = sqlx::query_as(&sql)
        .bind(id)
        .bind(enabled)
        .bind(revision)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn seal_nodata_result(
    pool: &PgPool,
    tenant_id: Uuid,
    report_id: Uuid,
    ticket_id: Uuid,
) -> anyhow::Result<adms_rdaemon::snmp_authority_contract::NodataSettlement> {
    use adms_rdaemon::snmp_authority_contract::NodataSettlement;
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let revision: Option<i64> = sqlx::query_scalar("SELECT api.seal_nodata_result($1,$2)")
        .bind(report_id)
        .bind(ticket_id)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(revision.map_or(NodataSettlement::Sealed, NodataSettlement::Applied))
}

pub async fn apply_diagnosis_nodata(
    pool: &PgPool,
    change: adms_rdaemon::snmp_authority_contract::DiagnosisNodataChange,
) -> anyhow::Result<Option<i64>> {
    let mut tx = tenant_tx(pool, change.tenant_id).await?;
    let result =
        sqlx::query_scalar("SELECT api.apply_diagnosis_nodata($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)")
            .bind(change.report_id)
            .bind(change.ticket_id)
            .bind(change.device_id)
            .bind(change.rule_id)
            .bind(change.revision)
            .bind(change.old_seconds)
            .bind(change.new_seconds)
            .bind(change.executor_id)
            .bind(change.reviewer_id)
            .bind(change.deadline_ms)
            .bind(change.dispatch_until_ms)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn upsert_trigger_rule(
    pool: &PgPool,
    tenant_id: Uuid,
    rule: TriggerRuleWrite,
) -> anyhow::Result<Option<TriggerRuleRecord>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let sql = format!(
        "SELECT {TRIGGER_RULE_COLUMNS} FROM api.upsert_snmp_trigger_rule(\
         $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) WHERE id IS NOT NULL"
    );
    let result = sqlx::query_as(&sql)
        .bind(rule.id)
        .bind(rule.name)
        .bind(rule.device_id)
        .bind(rule.item_id)
        .bind(rule.operator)
        .bind(rule.threshold)
        .bind(rule.nodata_seconds)
        .bind(rule.level)
        .bind(rule.enabled)
        .bind(rule.description)
        .bind(rule.now_epoch_millis)
        .bind(rule.expected_revision)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn delete_trigger_rule(
    pool: &PgPool,
    tenant_id: Uuid,
    id: &str,
    revision: i64,
) -> anyhow::Result<bool> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let result = sqlx::query_scalar("SELECT api.delete_snmp_trigger_rule($1,$2)")
        .bind(id)
        .bind(revision)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

/// 归属取自签名的控制请求，仅在本事务有效，连接归还池后不可复用。
async fn tenant_tx(pool: &PgPool, tenant_id: Uuid) -> anyhow::Result<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('adms.tenant_id', $1, true)")
        .bind(tenant_id.to_string())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

pub async fn list_action_rules(
    pool: &PgPool,
    tenant_id: Uuid,
) -> anyhow::Result<Vec<ActionRuleRecord>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let sql = format!(
        "SELECT {ACTION_RULE_COLUMNS} FROM snmp_action_rule ORDER BY priority, created_at DESC, id DESC"
    );
    let result = sqlx::query_as(&sql).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn get_action_rule(
    pool: &PgPool,
    tenant_id: Uuid,
    id: &str,
) -> anyhow::Result<Option<ActionRuleRecord>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let sql = format!("SELECT {ACTION_RULE_COLUMNS} FROM snmp_action_rule WHERE id = $1");
    let result = sqlx::query_as(&sql)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn set_snmp_action_rule_status(
    pool: &PgPool,
    tenant_id: Uuid,
    id: &str,
    enabled: bool,
) -> anyhow::Result<bool> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let result = sqlx::query_scalar("SELECT api.set_snmp_action_rule_status($1,$2,(extract(epoch from clock_timestamp()) * 1000)::bigint)").bind(id).bind(enabled).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn upsert_action_rule(
    pool: &PgPool,
    tenant_id: Uuid,
    rule: ActionRuleWrite,
) -> anyhow::Result<Option<ActionRuleRecord>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let function = if rule.edit_existing {
        "api.edit_snmp_action_rule"
    } else {
        "api.upsert_snmp_action_rule"
    };
    let sql = format!(
        "SELECT {ACTION_RULE_COLUMNS} FROM {function}(\
         $1, $2, $3, $4, $5, $6, $7)"
    );
    let result = sqlx::query_as(&sql)
        .bind(rule.id)
        .bind(rule.name)
        .bind(rule.rule_text)
        .bind(rule.priority)
        .bind(rule.enabled)
        .bind(rule.description)
        .bind(rule.now_epoch_millis)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn delete_action_rule(pool: &PgPool, tenant_id: Uuid, id: &str) -> anyhow::Result<bool> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let result = sqlx::query_scalar("SELECT api.delete_snmp_action_rule($1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn list_action_dispatches(
    pool: &PgPool,
    tenant_id: Uuid,
    alert_id: &str,
) -> anyhow::Result<Vec<ActionDispatchRecord>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let sql = format!(
        "SELECT {DISPATCH_COLUMNS} FROM snmp_action_dispatch \
         WHERE alert_id = $1 ORDER BY created_at DESC, id DESC"
    );
    let result = sqlx::query_as(&sql)
        .bind(alert_id)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn insert_action_dispatch(
    pool: &PgPool,
    tenant_id: Uuid,
    item: ActionDispatchWrite,
) -> anyhow::Result<ActionDispatchRecord> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let sql = format!(
        "SELECT {DISPATCH_COLUMNS} FROM api.insert_snmp_action_dispatch(\
         $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
    );
    let result = sqlx::query_as(&sql)
        .bind(item.id)
        .bind(item.alert_id)
        .bind(item.rule_id)
        .bind(item.rule_name)
        .bind(item.action_kind)
        .bind(item.target)
        .bind(item.status)
        .bind(item.detail)
        .bind(item.scheduled_at)
        .bind(item.expires_at)
        .bind(item.now_epoch_millis)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn promote_due_escalations(
    pool: &PgPool,
    tenant_id: Uuid,
    now: i64,
    limit: i64,
) -> anyhow::Result<Vec<ActionDispatchRecord>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let sql = format!("SELECT {DISPATCH_COLUMNS} FROM api.promote_due_snmp_escalations($1, $2)");
    let result = sqlx::query_as(&sql)
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn claim_due_notifications(
    pool: &PgPool,
    tenant_id: Uuid,
    delivery_permitted: bool,
    now: i64,
    limit: i64,
    lease_until: i64,
) -> anyhow::Result<Vec<ActionDispatchRecord>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    sqlx::query("SELECT set_config('adms.notification_permitted', $1, true)")
        .bind(if delivery_permitted { "true" } else { "false" })
        .execute(&mut *tx)
        .await?;
    let sql =
        format!("SELECT {DISPATCH_COLUMNS} FROM api.claim_due_snmp_notifications($1, $2, $3)");
    let result = sqlx::query_as(&sql)
        .bind(now)
        .bind(limit)
        .bind(lease_until)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn mark_notification_sent(
    pool: &PgPool,
    tenant_id: Uuid,
    id: &str,
    attempt_count: i32,
    delivery_id: &str,
    now: i64,
) -> anyhow::Result<bool> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let result = sqlx::query_scalar("SELECT api.mark_snmp_notification_sent($1, $2, $3, $4)")
        .bind(id)
        .bind(attempt_count)
        .bind(delivery_id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub(crate) struct NotificationFailure<'a> {
    pub id: &'a str,
    pub attempt_count: i32,
    pub detail: &'a str,
    pub retryable: bool,
    pub retry_at: i64,
    pub now: i64,
}

pub(crate) async fn mark_notification_failure(
    pool: &PgPool,
    tenant_id: Uuid,
    failure: NotificationFailure<'_>,
) -> anyhow::Result<bool> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let result =
        sqlx::query_scalar("SELECT api.mark_snmp_notification_failure($1, $2, $3, $4, $5, $6)")
            .bind(failure.id)
            .bind(failure.attempt_count)
            .bind(failure.detail)
            .bind(failure.retryable)
            .bind(failure.retry_at)
            .bind(failure.now)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn replay_dead_letter(
    pool: &PgPool,
    tenant_id: Uuid,
    alert_id: &str,
    id: &str,
    now: i64,
) -> anyhow::Result<bool> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let result = sqlx::query_scalar("SELECT api.replay_snmp_notification_dead_letter($1, $2, $3)")
        .bind(alert_id)
        .bind(id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn evaluate_alerts(
    pool: &PgPool,
    tenant_id: Uuid,
    device_ids: &[String],
    now: i64,
) -> anyhow::Result<Vec<AlertRecord>> {
    let rules: HashMap<String, TriggerRuleRecord> = list_trigger_rules(pool, tenant_id)
        .await?
        .into_iter()
        .filter(|rule| rule.enabled)
        .map(|rule| (rule.id.clone(), rule))
        .collect();
    let samples = list_evaluation_inputs(pool, tenant_id, device_ids).await?;
    let mut events = Vec::new();
    for sample in samples {
        let Some(rule) = rules.get(&sample.rule_id) else {
            continue;
        };
        if let Some(event) = evaluate_pair(pool, tenant_id, rule, &sample, now).await? {
            events.push(event);
        }
    }
    Ok(events)
}

async fn list_evaluation_inputs(
    pool: &PgPool,
    tenant_id: Uuid,
    device_ids: &[String],
) -> anyhow::Result<Vec<TriggerItemSample>> {
    let mut tx = tenant_tx(pool, tenant_id).await?;
    let result = sqlx::query_as(
        r#"
SELECT r.id AS rule_id, i.id AS item_id, i.device_id, d.device_name,
       i.name AS item_name, i.item_key, i.snmp_oid,
       s.mapped_value, s.raw_value, s.state AS sample_state,
       s.checked_at AS sample_checked_at
FROM snmp_trigger_rule r
JOIN snmp_monitor_item i ON i.enabled = TRUE
 AND (r.item_id IS NULL OR i.id = r.item_id)
 AND (r.device_id IS NULL OR i.device_id = r.device_id)
JOIN snmp_device_origin o ON o.device_id=i.device_id AND o.tenant_id=r.tenant_id
JOIN snmp_device_config d ON d.device_id = i.device_id
 AND d.enabled = TRUE AND d.alert_enabled = TRUE
LEFT JOIN data.snmp_latest s ON s.device_id=i.device_id AND s.item_id=i.id AND s.item_key=i.item_key
WHERE r.enabled AND i.device_id = ANY($1::text[])
"#,
    )
    .bind(device_ids)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result)
}

async fn evaluate_pair(
    pool: &PgPool,
    tenant_id: Uuid,
    rule: &TriggerRuleRecord,
    sample: &TriggerItemSample,
    now: i64,
) -> anyhow::Result<Option<AlertRecord>> {
    let mut transaction = tenant_tx(pool, tenant_id).await?;
    let evaluation_key = format!(
        "{tenant_id}:{}:{}:{}",
        rule.id, sample.device_id, sample.item_id
    );
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))")
        .bind(evaluation_key)
        .execute(&mut *transaction)
        .await?;
    let current: bool = sqlx::query_scalar("SELECT api.lock_snmp_trigger_revision($1, $2, $3, $4)")
        .bind(&rule.id)
        .bind(rule.updated_at)
        .bind(&sample.device_id)
        .bind(&sample.item_id)
        .fetch_one(&mut *transaction)
        .await?;
    if !current {
        transaction.commit().await?;
        return Ok(None);
    }
    let prior = sqlx::query_as::<_, TriggerStateRecord>(
        "SELECT state, last_value, changed_at, alert_id FROM snmp_trigger_state \
         WHERE rule_id = $1 AND item_id = $2 AND device_id = $3",
    )
    .bind(&rule.id)
    .bind(&sample.item_id)
    .bind(&sample.device_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let prior_state = prior
        .as_ref()
        .map(|state| state.state.as_str())
        .unwrap_or("ok");
    let prior_value = prior.as_ref().and_then(|state| state.last_value.as_deref());
    let prior_changed_at = prior.as_ref().map(|state| state.changed_at).unwrap_or(now);
    let prior_alert_id = prior.as_ref().and_then(|state| state.alert_id.as_deref());
    let operator = TriggerOperator::from_token(&rule.operator).context("非法触发操作符")?;
    let observed = effective_value(sample);
    let problem = evaluate_condition(operator, rule, sample, prior_value, now);

    let event = if problem {
        let content = build_content(rule, sample, observed);
        let mut alert = None;
        if prior_state == "problem"
            && let Some(alert_id) = prior_alert_id
        {
            let sql = format!("SELECT {ALERT_COLUMNS} FROM api.bump_snmp_alert($1, $2, $3, $4)");
            alert = sqlx::query_as(&sql)
                .bind(alert_id)
                .bind(now)
                .bind(&content)
                .bind(observed)
                .fetch_optional(&mut *transaction)
                .await?;
        }
        let alert = match alert {
            Some(alert) => alert,
            None => create_alert(&mut transaction, rule, sample, now, &content, observed).await?,
        };
        upsert_state(
            &mut transaction,
            rule,
            sample,
            "problem",
            observed,
            now,
            now,
            Some(&alert.id),
        )
        .await?;
        Some(alert)
    } else if prior_state == "problem" {
        let mut resolved = None;
        if let Some(alert_id) = prior_alert_id {
            let sql = format!("SELECT {ALERT_COLUMNS} FROM api.resolve_snmp_alert($1, $2)");
            resolved = sqlx::query_as(&sql)
                .bind(alert_id)
                .bind(now)
                .fetch_optional(&mut *transaction)
                .await?;
        }
        upsert_state(
            &mut transaction,
            rule,
            sample,
            "ok",
            observed,
            now,
            now,
            None,
        )
        .await?;
        resolved
    } else {
        if observed != prior_value {
            upsert_state(
                &mut transaction,
                rule,
                sample,
                "ok",
                observed,
                now,
                prior_changed_at,
                None,
            )
            .await?;
        }
        None
    };
    transaction.commit().await?;
    Ok(event)
}

fn effective_value(sample: &TriggerItemSample) -> Option<&str> {
    match sample.mapped_value.as_deref() {
        Some(value) if !value.is_empty() => Some(value),
        _ => sample
            .raw_value
            .as_deref()
            .filter(|value| !value.is_empty()),
    }
}

fn evaluate_condition(
    operator: TriggerOperator,
    rule: &TriggerRuleRecord,
    sample: &TriggerItemSample,
    prior_value: Option<&str>,
    now: i64,
) -> bool {
    if operator == TriggerOperator::Nodata {
        let window_ms = i64::from(rule.nodata_seconds).saturating_mul(1000);
        return match sample.sample_checked_at {
            Some(checked_at) => now.saturating_sub(checked_at) > window_ms,
            None => true,
        };
    }
    if sample.sample_state.as_deref() == Some("error") {
        return false;
    }
    let Some(observed) = effective_value(sample) else {
        return false;
    };
    match operator {
        TriggerOperator::Change => matches!(prior_value, Some(previous) if previous != observed),
        TriggerOperator::Eq => rule.threshold.as_deref() == Some(observed),
        TriggerOperator::Ne => rule.threshold.as_deref() != Some(observed),
        TriggerOperator::Gt | TriggerOperator::Ge | TriggerOperator::Lt | TriggerOperator::Le => {
            compare_numeric(operator, observed, rule.threshold.as_deref())
        }
        TriggerOperator::Nodata => unreachable!("nodata 已在前置分支处理"),
    }
}

fn compare_numeric(operator: TriggerOperator, observed: &str, threshold: Option<&str>) -> bool {
    let (Ok(lhs), Some(Ok(rhs))) = (
        observed.trim().parse::<f64>(),
        threshold.map(|value| value.trim().parse::<f64>()),
    ) else {
        return false;
    };
    match operator {
        TriggerOperator::Gt => lhs > rhs,
        TriggerOperator::Ge => lhs >= rhs,
        TriggerOperator::Lt => lhs < rhs,
        TriggerOperator::Le => lhs <= rhs,
        _ => false,
    }
}

fn build_content(
    rule: &TriggerRuleRecord,
    sample: &TriggerItemSample,
    observed: Option<&str>,
) -> String {
    let device = sample.device_name.as_deref().unwrap_or(&sample.device_id);
    let value = observed.unwrap_or("<no data>");
    let content = match TriggerOperator::from_token(&rule.operator) {
        Some(TriggerOperator::Nodata) => format!(
            "[{}] {} / {} 无数据超过 {}s（触发规则：{}）",
            rule.level, device, sample.item_name, rule.nodata_seconds, rule.name
        ),
        Some(TriggerOperator::Change) => format!(
            "[{}] {} / {} 取值变化为 {}（触发规则：{}）",
            rule.level, device, sample.item_name, value, rule.name
        ),
        _ => format!(
            "[{}] {} / {} 当前值 {} {} 阈值 {}（触发规则：{}）",
            rule.level,
            device,
            sample.item_name,
            value,
            rule.operator,
            rule.threshold.as_deref().unwrap_or("-"),
            rule.name
        ),
    };
    truncate_utf8(&content, 4000)
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_string()
}

async fn create_alert(
    transaction: &mut Transaction<'_, Postgres>,
    rule: &TriggerRuleRecord,
    sample: &TriggerItemSample,
    now: i64,
    content: &str,
    observed: Option<&str>,
) -> anyhow::Result<AlertRecord> {
    let id = format!("alert-{}", Uuid::new_v4());
    let source_name = sample.device_name.as_deref().unwrap_or(&sample.device_id);
    let sql = format!(
        "SELECT {ALERT_COLUMNS} FROM api.create_snmp_alert(\
         $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"
    );
    Ok(sqlx::query_as(&sql)
        .bind(id)
        .bind(now)
        .bind(&rule.level)
        .bind(source_name)
        .bind(&rule.name)
        .bind(content)
        .bind(&sample.item_key)
        .bind(&sample.device_id)
        .bind(sample.device_name.as_deref())
        .bind(&sample.item_name)
        .bind(&sample.snmp_oid)
        .bind(observed)
        .fetch_one(&mut **transaction)
        .await?)
}

#[allow(clippy::too_many_arguments)]
async fn upsert_state(
    transaction: &mut Transaction<'_, Postgres>,
    rule: &TriggerRuleRecord,
    sample: &TriggerItemSample,
    state: &str,
    observed: Option<&str>,
    checked_at: i64,
    changed_at: i64,
    alert_id: Option<&str>,
) -> anyhow::Result<()> {
    sqlx::query("SELECT api.upsert_snmp_trigger_state($1, $2, $3, $4, $5, $6, $7, $8)")
        .bind(&rule.id)
        .bind(&sample.device_id)
        .bind(&sample.item_id)
        .bind(state)
        .bind(observed)
        .bind(checked_at)
        .bind(changed_at)
        .bind(alert_id)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_000_000;

    #[tokio::test]
    #[ignore = "仅在 Linux CI 独立临时 PostgreSQL 中执行"]
    async fn monitoring_persistence() {
        let url = std::env::var("SNMP_TEST_DATABASE_URL").expect("临时数据库地址");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("SET ROLE snmp_test_app")
                        .execute(&mut *connection)
                        .await?;
                    sqlx::query("SET search_path = data, audit, api, pg_catalog")
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .expect("连接临时数据库");
        for version in ["v1", "v2c", "v3"] {
            let mut config = device_monitoring();
            config.device_id = format!("disabled-{version}");
            config.version = version.to_string();
            config.enabled = false;
            config.oid_library_id = None;
            config.items.clear();
            let id = config.device_id.clone();
            assert!(
                save_device_monitoring(&pool, config, None, None, None)
                    .await
                    .unwrap()
            );
            assert!(
                !get_device_config(&pool, &id)
                    .await
                    .unwrap()
                    .unwrap()
                    .enabled
            );
            assert!(list_monitor_items(&pool, &id).await.unwrap().is_empty());
        }
        let mut config = device_monitoring();
        config.device_id = "requires-community".to_string();
        config.version = "v2c".to_string();
        config.oid_library_id = None;
        assert!(
            !save_device_monitoring(&pool, config, None, None, None)
                .await
                .unwrap()
        );
        assert!(
            get_device_config(&pool, "requires-community")
                .await
                .unwrap()
                .is_none()
        );

        let mut config = device_monitoring();
        config.device_id = "with-community".to_string();
        config.version = "v2c".to_string();
        config.oid_library_id = None;
        assert!(
            save_device_monitoring(
                &pool,
                config,
                Some("test-ciphertext".to_string()),
                None,
                None,
            )
            .await
            .unwrap()
        );
        let tenant = device_monitoring().tenant_id;
        assert!(
            owned_observation(&pool, tenant, "with-community")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            owned_observation(&pool, Uuid::from_u128(2), "with-community")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            owned_observation(&pool, tenant, "disabled-v2c")
                .await
                .unwrap()
                .is_none()
        );
        let mut config = device_monitoring();
        config.device_id = "with-community".to_string();
        config.version = "v2c".to_string();
        config.oid_library_id = None;
        config.enabled = false;
        assert!(
            save_device_monitoring(&pool, config, None, None, None)
                .await
                .unwrap()
        );
        let mut config = device_monitoring();
        config.device_id = "with-community".to_string();
        config.version = "v2c".to_string();
        config.oid_library_id = None;
        assert!(
            save_device_monitoring(&pool, config, None, None, None)
                .await
                .unwrap()
        );
        assert_eq!(
            list_monitor_items(&pool, "with-community")
                .await
                .unwrap()
                .len(),
            1
        );
        // 无论哪一个并发保存先取得设备锁，明确停采都不能被初始化重试覆盖。
        let mut manual = device_monitoring();
        manual.device_id = "preset-race".into();
        manual.oid_library_id = None;
        manual.enabled = false;
        manual.items.clear();
        let mut preset = device_monitoring();
        preset.device_id = manual.device_id.clone();
        preset.oid_library_id = None;
        preset.initialize_only = true;
        preset.version = "v2c".into();
        preset.items[0].id = "preset-race-item".into();
        let (edited, initialized) = tokio::join!(
            save_device_monitoring(&pool, manual, None, None, None),
            save_device_monitoring(&pool, preset, Some("fixture".into()), None, None)
        );
        assert!(edited.unwrap() && initialized.unwrap());
        let (saved, items) = owned_monitoring(&pool, Uuid::from_u128(1), "preset-race")
            .await
            .unwrap();
        let previous = saved.unwrap();
        assert!(!previous.enabled && items.is_empty());
        let edit = |port| {
            let mut cfg = device_monitoring();
            cfg.device_id = "preset-race".into();
            cfg.expected_revision = Some(previous.updated_at);
            cfg.now_epoch_millis = previous.updated_at;
            cfg.enabled = false;
            cfg.port = port;
            cfg.oid_library_id = None;
            cfg.items[0].id = "edited-item".into();
            cfg
        };
        assert!(
            save_device_monitoring(&pool, edit(1161), None, None, None)
                .await
                .unwrap()
        );
        let stale = save_device_monitoring(&pool, edit(2161), None, None, None)
            .await
            .unwrap_err();
        assert!(stale.is::<MonitoringConflict>());
        let (saved, items) = owned_monitoring(&pool, Uuid::from_u128(1), "preset-race")
            .await
            .unwrap();
        let saved = saved.unwrap();
        assert!(saved.updated_at > previous.updated_at);
        assert_eq!(saved.port, 1161);
        assert_eq!(items[0].id, "edited-item");
        trigger_evaluation_is_scoped(&pool).await;
    }

    async fn trigger_evaluation_is_scoped(pool: &PgPool) {
        let tenant_a = Uuid::new_v4();
        let tenant_b = Uuid::new_v4();
        for realm in [tenant_a, tenant_b] {
            upsert_trigger_rule(
                pool,
                realm,
                TriggerRuleWrite {
                    expected_revision: None,
                    id: "wildcard".into(),
                    name: "跨设备采样验收".into(),
                    device_id: None,
                    item_id: None,
                    operator: "eq".into(),
                    threshold: Some("down".into()),
                    nodata_seconds: 60,
                    level: "WARN".into(),
                    enabled: true,
                    description: None,
                    now_epoch_millis: NOW,
                },
            )
            .await
            .unwrap()
            .expect("规则应已创建");
        }
        let mut cfg = device_monitoring();
        cfg.tenant_id = tenant_a;
        cfg.device_id = "trigger-a".into();
        cfg.oid_library_id = None;
        cfg.version = "v2c".into();
        cfg.items[0].id = "reused-item".into();
        assert!(
            save_device_monitoring(pool, cfg, Some("cipher-a".into()), None, None)
                .await
                .unwrap()
        );
        let append = "SELECT api.append_snmp_sample($1,'reused-item',$2,'if.status',NULL,'down','ok',NULL,$3,$3)";
        assert!(
            sqlx::query_scalar::<_, bool>(append)
                .bind("sa")
                .bind("trigger-a")
                .bind(NOW)
                .fetch_one(pool)
                .await
                .unwrap()
        );
        let events = evaluate_alerts(pool, tenant_a, &["trigger-a".into()], NOW)
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].device_id.as_deref(), Some("trigger-a"));
        let mut old = device_monitoring();
        old.tenant_id = tenant_a;
        old.version = "v2c".into();
        old.oid_library_id = None;
        old.device_id = "trigger-a".into();
        old.items.clear();
        assert!(
            save_device_monitoring(pool, old, None, None, None)
                .await
                .unwrap()
        );
        let mut new = device_monitoring();
        new.tenant_id = tenant_b;
        new.version = "v2c".into();
        new.oid_library_id = None;
        new.device_id = "trigger-b".into();
        new.items[0].id = "reused-item".into();
        assert!(
            save_device_monitoring(pool, new, Some("cipher-b".into()), None, None)
                .await
                .unwrap()
        );
        // 即使调用方将其他租户的设备编号混进作业，执行器也不能读取其样本、重配或退役设备。
        let (record, items) = owned_monitoring(pool, tenant_a, "trigger-b").await.unwrap();
        assert!(record.is_none() && items.is_empty());
        assert!(
            owned_monitoring(pool, tenant_b, "trigger-b")
                .await
                .unwrap()
                .0
                .is_some()
        );
        let mut foreign = device_monitoring();
        foreign.tenant_id = tenant_b;
        foreign.device_id = "trigger-a".into();
        assert!(
            save_device_monitoring(pool, foreign, None, None, None)
                .await
                .is_err()
        );
        assert!(
            delete_device_authority(pool, tenant_b, "trigger-a", NOW)
                .await
                .is_err()
        );
        assert!(
            list_evaluation_inputs(pool, tenant_a, &["trigger-b".into()])
                .await
                .unwrap()
                .is_empty()
        );
        let ids = ["trigger-b".into()];
        assert!(
            evaluate_alerts(pool, tenant_b, &ids, NOW)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            sqlx::query_scalar::<_, bool>(append)
                .bind("sb")
                .bind("trigger-b")
                .bind(NOW)
                .fetch_one(pool)
                .await
                .unwrap()
        );
        let other = evaluate_alerts(pool, tenant_b, &ids, NOW).await.unwrap();
        assert_eq!(other.len(), 1);
        assert_eq!(other[0].device_id.as_deref(), Some("trigger-b"));
        assert_ne!(events[0].id, other[0].id);
        assert!(
            set_snmp_trigger_rule_status(pool, tenant_a, "wildcard", false, NOW - 1)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !delete_trigger_rule(pool, tenant_a, "wildcard", NOW - 1)
                .await
                .unwrap()
        );
        assert!(
            get_trigger_rule(pool, tenant_a, "wildcard")
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
        let updated = set_snmp_trigger_rule_status(pool, tenant_a, "wildcard", false, NOW)
            .await
            .unwrap()
            .unwrap();
        assert!(!updated.enabled && updated.updated_at > NOW);
        assert!(
            delete_trigger_rule(pool, tenant_a, "wildcard", updated.updated_at)
                .await
                .unwrap()
        );
        assert!(
            get_trigger_rule(pool, tenant_b, "wildcard")
                .await
                .unwrap()
                .is_some()
        );
        let repeated = evaluate_alerts(pool, tenant_b, &ids, NOW + 1)
            .await
            .unwrap();
        assert_eq!(repeated.len(), 1);
        assert_eq!(repeated[0].id, other[0].id);
        assert_eq!(repeated[0].repeat_count, 2);

        let rule = get_trigger_rule(pool, tenant_b, "wildcard")
            .await
            .unwrap()
            .unwrap();
        let snapshot = list_evaluation_inputs(pool, tenant_b, &ids).await.unwrap();
        assert_eq!(snapshot.len(), 1);
        assert!(
            delete_device_authority(pool, tenant_b, "trigger-b", NOW + 2)
                .await
                .unwrap()
        );
        assert!(
            evaluate_pair(pool, tenant_b, &rule, &snapshot[0], NOW + 3)
                .await
                .unwrap()
                .is_none()
        );
        let mut tx = tenant_tx(pool, tenant_b).await.unwrap();
        let stale: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM snmp_trigger_state WHERE device_id='trigger-b')",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert!(!stale);
        tx.commit().await.unwrap();
    }

    fn runner_config() -> RunnerConfigWrite {
        RunnerConfigWrite {
            polling_enabled: true,
            interval_seconds: 60,
            timeout_ms: 3_000,
            retries: 1,
            trap_enabled: true,
            trap_listen_host: "0.0.0.0".to_string(),
            trap_listen_port: 9_162,
            max_samples: 5_000,
            version: "v2c".to_string(),
            target_host: "192.0.2.10".to_string(),
            target_port: 161,
            oids_json: r#"{"sysName":"1.3.6.1.2.1.1.5.0"}"#.to_string(),
            updated_by_user_id: "user-1".to_string(),
            updated_by_username: "管理员".to_string(),
            now_epoch_millis: NOW,
        }
    }

    fn monitor_item() -> MonitorItemWrite {
        MonitorItemWrite {
            id: "snmpitem-1".to_string(),
            name: "接口状态".to_string(),
            item_key: "if.status".to_string(),
            snmp_oid: "1.3.6.1.2.1.2.2.1.8.1".to_string(),
            value_type: "unsigned".to_string(),
            delay_seconds: 60,
            timeout_ms: 3_000,
            enabled: true,
            preprocessing: Some("trim".to_string()),
            value_map_json: Some(r#"{"1":"up","2":"down"}"#.to_string()),
        }
    }

    fn device_monitoring() -> DeviceMonitoringWrite {
        DeviceMonitoringWrite {
            initialize_only: false,
            expected_revision: None,
            tenant_id: Uuid::from_u128(1),
            actor_id: None,
            device_id: "device-1".to_string(),
            device_name: "核心交换机".to_string(),
            host: "192.0.2.20".to_string(),
            enabled: true,
            oid_library_id: Some("oidlib-1".to_string()),
            version: "v3".to_string(),
            port: 161,
            security_level: "authPriv".to_string(),
            security_name: Some("snmp-user".to_string()),
            auth_protocol: Some("SHA".to_string()),
            priv_protocol: Some("AES".to_string()),
            context_name: None,
            bulk_enabled: true,
            max_repetitions: 10,
            poll_interval_seconds: 60,
            timeout_ms: 3_000,
            retry_count: 1,
            trap_enabled: true,
            alert_enabled: true,
            items: vec![monitor_item()],
            now_epoch_millis: NOW,
        }
    }

    #[test]
    fn authority_accepts_valid_runner_library_and_monitoring_contracts() {
        assert!(runner_config().is_valid());
        assert!(device_monitoring().is_valid());

        let library = OidLibraryWrite {
            id: "oidlib-1".to_string(),
            name: "交换机基础库".to_string(),
            description: Some("受控导入\n人工复核".to_string()),
            source: "厂商 导入".to_string(),
            oid_count: 1,
            oids_json: r#"{"sysName":"1.3.6.1.2.1.1.5.0"}"#.to_string(),
            metadata_json: "[]".to_string(),
            metadata_version: "1".to_string(),
            source_format: "text".to_string(),
            source_fingerprint: "".to_string(),
            warnings_json: "[]".to_string(),
            now_epoch_millis: NOW,
        };
        assert!(library.is_valid());

        let mut invalid_description = library;
        invalid_description.description = Some("<script>".to_string());
        assert!(!invalid_description.is_valid());
    }

    #[test]
    fn authority_rejects_invalid_hosts_ids_limits_controls_and_json() {
        let mut runner = runner_config();
        runner.oids_json = "not-json".to_string();
        assert!(!runner.is_valid());

        let mut monitoring = device_monitoring();
        monitoring.host = "bad\nhost".to_string();
        assert!(!monitoring.is_valid());

        let mut monitoring = device_monitoring();
        monitoring.oid_library_id = Some(".oidlib".to_string());
        assert!(!monitoring.is_valid());

        let mut monitoring = device_monitoring();
        monitoring.items[0].id = ".item".to_string();
        assert!(!monitoring.is_valid());

        let mut monitoring = device_monitoring();
        monitoring.items = (0..=512)
            .map(|index| {
                let mut item = monitor_item();
                item.id = format!("snmpitem-{index}");
                item.item_key = format!("item.{index}");
                item
            })
            .collect();
        assert!(!monitoring.is_valid());

        let mut monitoring = device_monitoring();
        monitoring.items[0].name = "bad\tname".to_string();
        assert!(!monitoring.is_valid());

        let mut monitoring = device_monitoring();
        monitoring.items[0].value_map_json = Some("[not-json]".to_string());
        assert!(!monitoring.is_valid());

        let mut monitoring = device_monitoring();
        monitoring.items[0].value_map_json = Some(format!("\"{}\"", "x".repeat(509)));
        assert!(!monitoring.is_valid());

        let mut monitoring = device_monitoring();
        monitoring.items[0].value_map_json = Some(format!(
            r#"{{"1":"{}","2":"{}"}}"#,
            "x".repeat(248),
            "y".repeat(248)
        ));
        assert_eq!(
            monitoring.items[0].value_map_json.as_ref().unwrap().len(),
            511
        );
        assert!(monitoring.is_valid());

        let mut monitoring = device_monitoring();
        monitoring.items[0].value_map_json = Some(format!(
            r#"{{"1":"{}","2":"{}"}}"#,
            "x".repeat(248),
            "y".repeat(249)
        ));
        assert_eq!(
            monitoring.items[0].value_map_json.as_ref().unwrap().len(),
            512
        );
        assert!(!monitoring.is_valid());

        let mut monitoring = device_monitoring();
        monitoring.items[0].value_map_json = Some(format!(r#"{{"1":"{}"}}"#, "x".repeat(256)));
        assert!(!monitoring.is_valid());
    }

    #[test]
    fn oid_library_requires_typed_oid_values_and_matching_count() {
        let valid = |oid_count, oids_json: &str| OidLibraryWrite {
            id: "oidlib-1".to_string(),
            name: "基础库".to_string(),
            description: None,
            source: "手工录入".to_string(),
            oid_count,
            oids_json: oids_json.to_string(),
            metadata_json: "[]".to_string(),
            metadata_version: "1".to_string(),
            source_format: "text".to_string(),
            source_fingerprint: "".to_string(),
            warnings_json: "[]".to_string(),
            now_epoch_millis: NOW,
        };
        assert!(valid(1, r#"{"sysName":".1.3.6.1.2.1.1.5.0"}"#).is_valid());
        assert!(!valid(2, r#"{"sysName":"1.3.6.1.2.1.1.5.0"}"#).is_valid());
        assert!(!valid(1, r#"{"sysName":42}"#).is_valid());
        assert!(!valid(1, r#"{"bad key":"1.3.6.1"}"#).is_valid());
        assert!(!valid(1, r#"{"sysName":"iso.org.dod"}"#).is_valid());
    }

    fn rule(operator: &str, threshold: Option<&str>) -> TriggerRuleRecord {
        TriggerRuleRecord {
            id: "rule-1".to_string(),
            name: "CPU 过高".to_string(),
            device_id: None,
            item_id: None,
            operator: operator.to_string(),
            threshold: threshold.map(str::to_string),
            nodata_seconds: 300,
            level: "WARN".to_string(),
            enabled: true,
            description: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    fn sample(value: Option<&str>) -> TriggerItemSample {
        TriggerItemSample {
            rule_id: "rule-1".to_string(),
            item_id: "item-1".to_string(),
            device_id: "dev-1".to_string(),
            device_name: Some("核心交换机".to_string()),
            item_name: "CPU 使用率".to_string(),
            item_key: "cpu".to_string(),
            snmp_oid: "1.3.6.1.4.1.2021.11.9.0".to_string(),
            mapped_value: value.map(str::to_string),
            raw_value: value.map(str::to_string),
            sample_state: Some("ok".to_string()),
            sample_checked_at: Some(NOW),
        }
    }

    fn is_problem(
        rule: &TriggerRuleRecord,
        sample: &TriggerItemSample,
        prior: Option<&str>,
    ) -> bool {
        let operator = TriggerOperator::from_token(&rule.operator).expect("已知操作符");
        evaluate_condition(operator, rule, sample, prior, NOW)
    }

    #[test]
    fn numeric_and_text_operators_observe_type_contracts() {
        assert!(is_problem(
            &rule("gt", Some("90")),
            &sample(Some("91")),
            None
        ));
        assert!(!is_problem(
            &rule("gt", Some("90")),
            &sample(Some("up")),
            None
        ));
        assert!(is_problem(
            &rule("eq", Some("down")),
            &sample(Some("down")),
            None
        ));
        assert!(is_problem(
            &rule("ne", Some("up")),
            &sample(Some("down")),
            None
        ));
    }

    #[test]
    fn change_requires_baseline_and_collection_error_is_fail_closed() {
        let change = rule("change", None);
        assert!(!is_problem(&change, &sample(Some("up")), None));
        assert!(is_problem(&change, &sample(Some("down")), Some("up")));
        let mut errored = sample(Some("down"));
        errored.sample_state = Some("error".to_string());
        assert!(!is_problem(&change, &errored, Some("up")));
    }

    #[test]
    fn nodata_uses_strict_window_and_missing_sample_fires() {
        let nodata = rule("nodata", None);
        let mut at_boundary = sample(Some("42"));
        at_boundary.sample_checked_at = Some(NOW - 300_000);
        assert!(!is_problem(&nodata, &at_boundary, None));
        at_boundary.sample_checked_at = Some(NOW - 300_001);
        assert!(is_problem(&nodata, &at_boundary, None));
        at_boundary.sample_checked_at = None;
        assert!(is_problem(&nodata, &at_boundary, None));
    }

    #[test]
    fn mapped_value_wins_and_content_is_utf8_bounded() {
        let mut input = sample(Some("2"));
        input.mapped_value = Some("down".to_string());
        assert_eq!(effective_value(&input), Some("down"));
        let mut long_rule = rule("eq", Some("down"));
        long_rule.name = "超".repeat(3000);
        let content = build_content(&long_rule, &input, effective_value(&input));
        assert!(content.len() <= 4000);
        assert!(content.contains("核心交换机"));
    }
}
