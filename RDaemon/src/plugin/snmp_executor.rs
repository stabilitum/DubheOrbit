//! SNMP 独立执行面 Unix IPC 客户端。
//!
//! 接口使用单行 JSON 请求/响应；调用方不接触 `adms_snmp` 连接串。所有交换都有固定超时，
//! 非 Unix 环境明确返回未实现，避免静默回退到主库或本机 TCP。

use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::domain::alerts::AlertRecord;
use crate::domain::snmp::{
    DeviceSnmpConfigRecord, SnmpDeviceTargetRecord, SnmpMonitorItemRecord, SnmpOidLibraryRecord,
    SnmpRunnerConfigRecord,
};
use crate::domain::snmp_action::{ActionDispatchRecord, ActionRuleRecord, NewActionDispatchValues};
use crate::domain::snmp_trigger::TriggerRuleRecord;
use crate::error::AppError;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// SNMP 执行面调用凭据。该模块以结构体方法组织，但密钥属进程级单例，故在启动期由
/// `AppState` 注入一次。**未注入时所有控制请求都无法签名**，执行面 fail-closed 拒绝。
static SNMP_EXECUTOR_HMAC_SECRET: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// 注入 SNMP 执行面调用密钥。重复注入返回错误，避免运行期被静默改签。
pub fn set_hmac_secret(secret: &str) -> Result<(), AppError> {
    if secret.is_empty() {
        return Err(AppError::Config(
            "SNMP executor HMAC secret must not be empty".to_string(),
        ));
    }
    SNMP_EXECUTOR_HMAC_SECRET
        .set(secret.to_string())
        .map_err(|_| AppError::Config("SNMP executor HMAC secret injected twice".to_string()))
}

fn hmac_secret() -> Result<&'static str, AppError> {
    SNMP_EXECUTOR_HMAC_SECRET
        .get()
        .map(String::as_str)
        .ok_or_else(|| AppError::Config("SNMP executor HMAC secret missing".to_string()))
}

/// 生成带签名的 SNMP 请求；没有启动期凭据时拒绝发送。
fn sign_request<T: Serialize>(request: &T) -> Result<Vec<u8>, AppError> {
    crate::ipc_signing::sign_canonical_envelope(hmac_secret()?, request)
        .map_err(AppError::internal_from)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialLease {
    pub lease_id: String,
}

#[derive(Debug, Clone)]
pub struct SnmpProbeResult {
    pub status: String,
    pub latency_ms: i64,
    pub sample_data: Value,
}

pub struct SnmpTriggerRuleWrite<'a> {
    pub expected_revision: Option<i64>,
    pub id: &'a str,
    pub name: &'a str,
    pub device_id: Option<&'a str>,
    pub item_id: Option<&'a str>,
    pub operator: &'a str,
    pub threshold: Option<&'a str>,
    pub nodata_seconds: i32,
    pub level: &'a str,
    pub enabled: bool,
    pub description: Option<&'a str>,
    pub now_epoch_millis: i64,
}

pub struct SnmpActionRuleWrite<'a> {
    pub edit_existing: bool,
    pub id: &'a str,
    pub name: &'a str,
    pub rule_text: &'a str,
    pub priority: i32,
    pub enabled: bool,
    pub description: Option<&'a str>,
    pub now_epoch_millis: i64,
}

pub struct SnmpRunnerConfigWrite<'a> {
    pub polling_enabled: bool,
    pub interval_seconds: i32,
    pub timeout_ms: i32,
    pub retries: i32,
    pub trap_enabled: bool,
    pub trap_listen_host: &'a str,
    pub trap_listen_port: i32,
    pub max_samples: i32,
    pub version: &'a str,
    pub target_host: &'a str,
    pub target_port: i32,
    pub oids_json: &'a str,
    pub updated_by_user_id: &'a str,
    pub updated_by_username: &'a str,
    pub now_epoch_millis: i64,
}

pub struct SnmpOidLibraryWrite<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub source: &'a str,
    pub oid_count: i32,
    pub oids_json: &'a str,
    pub metadata_json: &'a str,
    pub metadata_version: &'a str,
    pub source_format: &'a str,
    pub source_fingerprint: &'a str,
    pub warnings_json: &'a str,
    pub now_epoch_millis: i64,
}

pub struct SnmpMonitorItemWrite<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub item_key: &'a str,
    pub snmp_oid: &'a str,
    pub value_type: &'a str,
    pub delay_seconds: i32,
    pub timeout_ms: i32,
    pub enabled: bool,
    pub preprocessing: Option<&'a str>,
    pub value_map_json: Option<&'a str>,
}

pub struct SnmpDeviceMonitoringWrite<'a> {
    pub initialize_only: bool,
    pub expected_revision: Option<i64>,
    pub tenant_id: uuid::Uuid,
    pub device_id: &'a str,
    pub device_name: &'a str,
    pub host: &'a str,
    pub enabled: bool,
    pub oid_library_id: Option<&'a str>,
    pub version: &'a str,
    pub port: i32,
    pub security_level: &'a str,
    pub security_name: Option<&'a str>,
    pub auth_protocol: Option<&'a str>,
    pub priv_protocol: Option<&'a str>,
    pub context_name: Option<&'a str>,
    pub bulk_enabled: bool,
    pub max_repetitions: i32,
    pub poll_interval_seconds: i32,
    pub timeout_ms: i32,
    pub retry_count: i32,
    pub trap_enabled: bool,
    pub alert_enabled: bool,
    pub items: &'a [SnmpMonitorItemWrite<'a>],
    pub now_epoch_millis: i64,
}

#[derive(Clone)]
pub struct SnmpExecutorClient {
    socket_path: String,
    timeout: Duration,
}

impl SnmpExecutorClient {
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    pub async fn health(&self) -> bool {
        self.exchange(&serde_json::json!({"action": "health"}))
            .await
            .ok()
            .and_then(|value| value.get("ok").and_then(Value::as_bool))
            .unwrap_or(false)
    }

    pub async fn get_runner_config(&self) -> Result<Option<SnmpRunnerConfigRecord>, AppError> {
        self.authority(&serde_json::json!({"action": "get_runner_config"}))
            .await
    }

    pub async fn upsert_runner_config(
        &self,
        config: &SnmpRunnerConfigWrite<'_>,
    ) -> Result<SnmpRunnerConfigRecord, AppError> {
        let config_json = serde_json::to_string(&serde_json::json!({
            "pollingEnabled": config.polling_enabled,
            "intervalSeconds": config.interval_seconds,
            "timeoutMs": config.timeout_ms,
            "retries": config.retries,
            "trapEnabled": config.trap_enabled,
            "trapListenHost": config.trap_listen_host,
            "trapListenPort": config.trap_listen_port,
            "maxSamples": config.max_samples,
            "version": config.version,
            "targetHost": config.target_host,
            "targetPort": config.target_port,
            "oidsJson": config.oids_json,
            "updatedByUserId": config.updated_by_user_id,
            "updatedByUsername": config.updated_by_username,
            "nowEpochMillis": config.now_epoch_millis,
        }))
        .map_err(AppError::internal_from)?;
        self.authority(&serde_json::json!({
            "action": "upsert_runner_config",
            "config_json": config_json,
        }))
        .await
    }

    pub async fn list_oid_libraries(&self) -> Result<Vec<SnmpOidLibraryRecord>, AppError> {
        self.authority(&serde_json::json!({"action": "list_oid_libraries"}))
            .await
    }

    pub async fn create_oid_library(
        &self,
        library: &SnmpOidLibraryWrite<'_>,
    ) -> Result<SnmpOidLibraryRecord, AppError> {
        let library_json = serde_json::to_string(&serde_json::json!({
            "id": library.id,
            "name": library.name,
            "description": library.description,
            "source": library.source,
            "oidCount": library.oid_count,
            "oidsJson": library.oids_json,
            "metadataJson": library.metadata_json,
            "metadataVersion": library.metadata_version,
            "sourceFormat": library.source_format,
            "sourceFingerprint": library.source_fingerprint,
            "warningsJson": library.warnings_json,
            "nowEpochMillis": library.now_epoch_millis,
        }))
        .map_err(AppError::internal_from)?;
        self.authority(&serde_json::json!({
            "action": "create_oid_library",
            "library_json": library_json,
        }))
        .await
    }

    pub async fn owned_monitoring(
        &self,
        tenant_id: uuid::Uuid,
        device_id: &str,
    ) -> Result<(Option<DeviceSnmpConfigRecord>, Vec<SnmpMonitorItemRecord>), AppError> {
        self.authority(&serde_json::json!({"action":"get_owned_monitoring","tenant_id":tenant_id,"device_id":device_id})).await
    }

    pub async fn owned_observation(
        &self,
        tenant_id: uuid::Uuid,
        device_id: &str,
    ) -> Result<Option<(String, Option<i64>, i32)>, AppError> {
        self.authority(&serde_json::json!({
            "action": "get_owned_observation",
            "tenant_id": tenant_id,
            "device_id": device_id,
        }))
        .await
    }

    pub async fn list_monitor_items(
        &self,
        device_id: &str,
    ) -> Result<Vec<SnmpMonitorItemRecord>, AppError> {
        self.authority(&serde_json::json!({
            "action": "list_monitor_items",
            "device_id": device_id,
        }))
        .await
    }

    pub async fn list_enabled_device_targets(
        &self,
    ) -> Result<Vec<SnmpDeviceTargetRecord>, AppError> {
        self.authority(&serde_json::json!({"action": "list_enabled_device_targets"}))
            .await
    }

    pub async fn save_device_monitoring(
        &self,
        config: &SnmpDeviceMonitoringWrite<'_>,
        community: Option<&str>,
        auth_passphrase: Option<&str>,
        priv_passphrase: Option<&str>,
        actor_id: &str,
    ) -> Result<bool, AppError> {
        let items = config
            .items
            .iter()
            .map(|item| {
                serde_json::json!({
                    "id": item.id,
                    "name": item.name,
                    "itemKey": item.item_key,
                    "snmpOid": item.snmp_oid,
                    "valueType": item.value_type,
                    "delaySeconds": item.delay_seconds,
                    "timeoutMs": item.timeout_ms,
                    "enabled": item.enabled,
                    "preprocessing": item.preprocessing,
                    "valueMapJson": item.value_map_json,
                })
            })
            .collect::<Vec<_>>();
        let monitoring_json = serde_json::to_string(&serde_json::json!({
            "actorId": actor_id,
            "tenantId": config.tenant_id,
            "initializeOnly": config.initialize_only,
            "expectedRevision": config.expected_revision,
            "deviceId": config.device_id,
            "deviceName": config.device_name,
            "host": config.host,
            "enabled": config.enabled,
            "oidLibraryId": config.oid_library_id,
            "version": config.version,
            "port": config.port,
            "securityLevel": config.security_level,
            "securityName": config.security_name,
            "authProtocol": config.auth_protocol,
            "privProtocol": config.priv_protocol,
            "contextName": config.context_name,
            "bulkEnabled": config.bulk_enabled,
            "maxRepetitions": config.max_repetitions,
            "pollIntervalSeconds": config.poll_interval_seconds,
            "timeoutMs": config.timeout_ms,
            "retryCount": config.retry_count,
            "trapEnabled": config.trap_enabled,
            "alertEnabled": config.alert_enabled,
            "items": items,
            "nowEpochMillis": config.now_epoch_millis,
        }))
        .map_err(AppError::internal_from)?;
        self.authority(&serde_json::json!({
            "action": "save_device_monitoring",
            "monitoring_json": monitoring_json,
            "community": community,
            "auth_passphrase": auth_passphrase,
            "priv_passphrase": priv_passphrase,
        }))
        .await
    }

    pub async fn delete_device_authority(
        &self,
        tenant_id: uuid::Uuid,
        device_id: &str,
        now_epoch_millis: i64,
    ) -> Result<bool, AppError> {
        self.authority(&serde_json::json!({
            "tenant_id": tenant_id, "action": "delete_device_authority",
            "device_id": device_id,
            "now_epoch_millis": now_epoch_millis,
        }))
        .await
    }

    pub async fn publish_snapshot<T: Serialize>(
        &self,
        revision: &str,
        snapshot: &T,
        created_by: Option<&str>,
    ) -> Result<(), AppError> {
        let snapshot_json = serde_json::to_string(snapshot).map_err(AppError::internal_from)?;
        let response = self
            .exchange(&serde_json::json!({
                "action": "publish_snapshot",
                "revision": revision,
                "snapshot_json": snapshot_json,
                "created_by": created_by,
            }))
            .await?;
        if response.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(())
        } else {
            Err(AppError::Config(
                "SNMP executor rejected snapshot".to_string(),
            ))
        }
    }

    pub async fn activate_snapshot(&self, revision: &str) -> Result<(), AppError> {
        let response = self
            .exchange(&serde_json::json!({
                "action": "activate_snapshot",
                "revision": revision,
            }))
            .await?;
        if response.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(())
        } else {
            Err(AppError::Config(
                "SNMP executor rejected activation".to_string(),
            ))
        }
    }

    /// 提交不含凭据明文的类型化 worker 快照。Executor 从自身数据库解析设备凭据并校验
    /// 候选；worker reload 时再通过受限 Unix socket 获取一次性内存快照。
    pub async fn stage_worker_snapshot(
        &self,
        revision: &str,
        snapshot: &Value,
    ) -> Result<(), AppError> {
        let snapshot_json = serde_json::to_string(snapshot).map_err(AppError::internal_from)?;
        let response = self
            .exchange(&serde_json::json!({
                "action": "stage_worker_snapshot",
                "revision": revision,
                "snapshot_json": snapshot_json,
            }))
            .await?;
        if response.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(())
        } else {
            Err(AppError::Config(
                "SNMP executor rejected worker configuration".to_string(),
            ))
        }
    }

    /// 放弃尚未激活的候选，并让 Worker 后续读取重新指向当前活动 revision。revision 必须
    /// 与 Executor 当前选中的候选一致，避免较早的失败请求覆盖较新的并发下发。
    pub async fn discard_worker_snapshot(&self, revision: &str) -> Result<(), AppError> {
        let response = self
            .exchange(&serde_json::json!({
                "action": "discard_worker_snapshot",
                "revision": revision,
            }))
            .await?;
        if response.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(())
        } else {
            Err(AppError::Config(
                "SNMP executor rejected candidate discard".to_string(),
            ))
        }
    }

    pub async fn issue_lease(
        &self,
        device_id: &str,
        credential_ref: &str,
        revision: &str,
        ttl_seconds: i64,
    ) -> Result<CredentialLease, AppError> {
        let response = self
            .exchange(&serde_json::json!({
                "action": "issue_lease",
                "device_id": device_id,
                "credential_ref": credential_ref,
                "revision": revision,
                "ttl_seconds": ttl_seconds,
            }))
            .await?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(AppError::Config(
                "SNMP executor rejected credential lease".to_string(),
            ));
        }
        Ok(CredentialLease {
            lease_id: required_text(&response, "leaseId")?,
        })
    }

    pub async fn active_leases(&self) -> Result<Vec<CredentialLease>, AppError> {
        let response = self
            .exchange(&serde_json::json!({"action": "list_active_leases"}))
            .await?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(AppError::Config(
                "SNMP executor rejected lease listing".to_string(),
            ));
        }
        serde_json::from_value(
            response
                .get("leases")
                .cloned()
                .unwrap_or(Value::Array(Vec::new())),
        )
        .map_err(|_| AppError::Config("SNMP executor lease list invalid".to_string()))
    }

    /// 从 Executor 活动快照请求一次已登记 GET。该接口有意排除目标地址和凭据材料。
    pub async fn probe(
        &self,
        device_id: &str,
        oid: &str,
        timeout_ms: i32,
    ) -> Result<SnmpProbeResult, AppError> {
        let response = self
            .exchange_with_timeout(
                &serde_json::json!({
                    "action": "probe",
                    "device_id": device_id,
                    "oid": oid,
                    "timeout_ms": timeout_ms,
                }),
                Duration::from_millis(timeout_ms as u64 + 1_500),
            )
            .await?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(match response.get("error").and_then(Value::as_str) {
                Some("probe_rate_limited") | Some("probe_busy") => AppError::TooManyRequests(1),
                Some("invalid_probe") => AppError::BadRequest("invalid SNMP probe".to_string()),
                Some("probe_target_not_allowed") | Some("probe_oid_not_allowed") => {
                    AppError::Forbidden("SNMP probe target is not allowlisted".to_string())
                }
                Some("lease_not_active") => {
                    AppError::Conflict("SNMP credential lease is not active".to_string())
                }
                _ => AppError::Config("SNMP executor rejected probe".to_string()),
            });
        }
        Ok(SnmpProbeResult {
            status: required_text(&response, "status")?,
            latency_ms: response
                .get("latencyMs")
                .and_then(Value::as_i64)
                .ok_or_else(|| AppError::Config("SNMP probe response invalid".to_string()))?,
            sample_data: response
                .get("sampleData")
                .cloned()
                .ok_or_else(|| AppError::Config("SNMP probe response invalid".to_string()))?,
        })
    }

    pub async fn renew_lease(&self, lease_id: &str, ttl_seconds: i64) -> Result<i64, AppError> {
        let response = self
            .exchange(&serde_json::json!({
                "action": "renew_lease",
                "lease_id": lease_id,
                "ttl_seconds": ttl_seconds,
            }))
            .await?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(AppError::Config(
                "SNMP executor rejected lease renewal".to_string(),
            ));
        }
        response
            .get("expiresAt")
            .and_then(Value::as_i64)
            .ok_or_else(|| AppError::Config("SNMP executor lease response invalid".to_string()))
    }

    pub async fn append_sample(&self, sample: &Value) -> Result<bool, AppError> {
        self.append("append_sample", sample).await
    }

    pub async fn append_trap(&self, trap: &Value) -> Result<bool, AppError> {
        self.append("append_trap", trap).await
    }

    async fn append(&self, action: &str, payload: &Value) -> Result<bool, AppError> {
        let field = if action == "append_sample" {
            "sample_json"
        } else {
            "trap_json"
        };
        let request = serde_json::json!({"action": action, field: serde_json::to_string(payload).map_err(AppError::internal_from)?});
        let response = self.exchange(&request).await?;
        authority_data(response, "SNMP executor rejected sample")
    }

    pub async fn evaluate_alerts(
        &self,
        tenant_id: uuid::Uuid,
        device_ids: &[String],
        now_epoch_millis: i64,
    ) -> Result<Vec<AlertRecord>, AppError> {
        self.authority(&serde_json::json!({
            "tenant_id": tenant_id, "action": "evaluate_alerts", "device_ids": device_ids,
            "now_epoch_millis": now_epoch_millis,
        }))
        .await
    }

    pub async fn list_trigger_rules(
        &self,
        tenant_id: uuid::Uuid,
    ) -> Result<Vec<TriggerRuleRecord>, AppError> {
        self.authority(&serde_json::json!({"tenant_id": tenant_id, "action": "list_trigger_rules"}))
            .await
    }

    pub async fn diagnosis_nodata_rules(
        &self,
        tenant_id: uuid::Uuid,
        device_id: &str,
        rule_id: Option<&str>,
    ) -> Result<Vec<crate::domain::snmp_trigger::DiagnosisNodataRule>, AppError> {
        self.authority(&serde_json::json!({"action":"diagnosis_nodata_rules","tenant_id":tenant_id,"device_id":device_id,"rule_id":rule_id})).await
    }

    pub async fn get_trigger_rule(
        &self,
        tenant_id: uuid::Uuid,
        id: &str,
    ) -> Result<Option<TriggerRuleRecord>, AppError> {
        self.authority(
            &serde_json::json!({"tenant_id": tenant_id, "action": "get_trigger_rule", "id": id}),
        )
        .await
    }

    pub async fn set_snmp_trigger_rule_status(
        &self,
        tenant_id: uuid::Uuid,
        id: &str,
        enabled: bool,
        revision: i64,
    ) -> Result<Option<TriggerRuleRecord>, AppError> {
        self.authority(&serde_json::json!({"tenant_id": tenant_id, "revision": revision, "action":"set_snmp_trigger_rule_status", "id":id, "enabled":enabled})).await
    }

    pub async fn seal_nodata_result(
        &self,
        tenant_id: uuid::Uuid,
        report_id: uuid::Uuid,
        ticket_id: uuid::Uuid,
    ) -> Result<crate::domain::snmp_trigger::NodataSettlement, AppError> {
        self.authority(&serde_json::json!({"action":"seal_nodata_result","tenant_id":tenant_id,"report_id":report_id,"ticket_id":ticket_id})).await
    }

    pub async fn apply_diagnosis_nodata(
        &self,
        change: &crate::domain::snmp_trigger::DiagnosisNodataChange,
    ) -> Result<Option<i64>, AppError> {
        self.authority(&serde_json::json!({"action":"apply_diagnosis_nodata", "change":change}))
            .await
    }

    pub async fn upsert_trigger_rule(
        &self,
        tenant_id: uuid::Uuid,
        rule: &SnmpTriggerRuleWrite<'_>,
    ) -> Result<Option<TriggerRuleRecord>, AppError> {
        let rule_json = serde_json::to_string(&serde_json::json!({
            "id": rule.id,
            "name": rule.name,
            "expectedRevision": rule.expected_revision,
            "deviceId": rule.device_id,
            "itemId": rule.item_id,
            "operator": rule.operator,
            "threshold": rule.threshold,
            "nodataSeconds": rule.nodata_seconds,
            "level": rule.level,
            "enabled": rule.enabled,
            "description": rule.description,
            "nowEpochMillis": rule.now_epoch_millis,
        }))
        .map_err(AppError::internal_from)?;
        self.authority(&serde_json::json!({
            "tenant_id": tenant_id, "action": "upsert_trigger_rule",
            "rule_json": rule_json,
        }))
        .await
    }

    pub async fn delete_trigger_rule(
        &self,
        tenant_id: uuid::Uuid,
        id: &str,
        revision: i64,
    ) -> Result<bool, AppError> {
        self.authority(
            &serde_json::json!({"tenant_id": tenant_id, "revision": revision, "action": "delete_trigger_rule", "id": id}),
        )
        .await
    }

    pub async fn list_action_rules(
        &self,
        tenant_id: uuid::Uuid,
    ) -> Result<Vec<ActionRuleRecord>, AppError> {
        self.authority(&serde_json::json!({"tenant_id": tenant_id, "action": "list_action_rules"}))
            .await
    }

    pub async fn get_action_rule(
        &self,
        tenant_id: uuid::Uuid,
        id: &str,
    ) -> Result<Option<ActionRuleRecord>, AppError> {
        self.authority(
            &serde_json::json!({"tenant_id": tenant_id, "action": "get_action_rule", "id": id}),
        )
        .await
    }

    pub async fn set_snmp_action_rule_status(
        &self,
        tenant_id: uuid::Uuid,
        id: &str,
        enabled: bool,
    ) -> Result<bool, AppError> {
        self.authority(&serde_json::json!({"tenant_id": tenant_id, "action":"set_snmp_action_rule_status", "id":id, "enabled":enabled})).await
    }

    pub async fn upsert_action_rule(
        &self,
        tenant_id: uuid::Uuid,
        rule: &SnmpActionRuleWrite<'_>,
    ) -> Result<Option<ActionRuleRecord>, AppError> {
        let rule_json = serde_json::to_string(&serde_json::json!({
            "id": rule.id,
            "name": rule.name,
            "ruleText": rule.rule_text,
            "editExisting": rule.edit_existing,
            "priority": rule.priority,
            "enabled": rule.enabled,
            "description": rule.description,
            "nowEpochMillis": rule.now_epoch_millis,
        }))
        .map_err(AppError::internal_from)?;
        self.authority(&serde_json::json!({
            "tenant_id": tenant_id, "action": "upsert_action_rule",
            "rule_json": rule_json,
        }))
        .await
    }

    pub async fn delete_action_rule(
        &self,
        tenant_id: uuid::Uuid,
        id: &str,
    ) -> Result<bool, AppError> {
        self.authority(
            &serde_json::json!({"tenant_id": tenant_id, "action": "delete_action_rule", "id": id}),
        )
        .await
    }

    pub async fn list_action_dispatches(
        &self,
        tenant_id: uuid::Uuid,
        alert_id: &str,
    ) -> Result<Vec<ActionDispatchRecord>, AppError> {
        self.authority(&serde_json::json!({
            "action": "list_action_dispatches",
            "tenant_id": tenant_id,
            "alert_id": alert_id,
        }))
        .await
    }

    pub async fn insert_action_dispatch(
        &self,
        tenant_id: uuid::Uuid,
        values: &NewActionDispatchValues<'_>,
    ) -> Result<ActionDispatchRecord, AppError> {
        let dispatch_json = serde_json::to_string(&serde_json::json!({
            "id": values.id,
            "alertId": values.alert_id,
            "ruleId": values.rule_id,
            "ruleName": values.rule_name,
            "actionKind": values.action_kind.as_str(),
            "target": values.target,
            "status": values.status.as_str(),
            "detail": values.detail,
            "scheduledAt": values.scheduled_at,
            "expiresAt": values.expires_at,
            "nowEpochMillis": values.now_epoch_millis,
        }))
        .map_err(AppError::internal_from)?;
        self.authority(&serde_json::json!({
            "action": "insert_action_dispatch",
            "tenant_id": tenant_id,
            "dispatch_json": dispatch_json,
        }))
        .await
    }

    pub async fn promote_due_escalations(
        &self,
        tenant_id: uuid::Uuid,
        now_epoch_millis: i64,
        limit: i64,
    ) -> Result<Vec<ActionDispatchRecord>, AppError> {
        self.authority(&serde_json::json!({
            "action": "promote_due_escalations",
            "tenant_id": tenant_id,
            "now_epoch_millis": now_epoch_millis,
            "limit": limit,
        }))
        .await
    }

    pub async fn claim_due_notifications(
        &self,
        tenant_id: uuid::Uuid,
        delivery_permitted: bool,
        now_epoch_millis: i64,
        limit: i64,
        lease_until: i64,
    ) -> Result<Vec<ActionDispatchRecord>, AppError> {
        self.authority(&serde_json::json!({
            "action": "claim_due_notifications",
            "delivery_permitted": delivery_permitted,
            "tenant_id": tenant_id,
            "now_epoch_millis": now_epoch_millis,
            "limit": limit,
            "lease_until": lease_until,
        }))
        .await
    }

    pub async fn mark_notification_sent(
        &self,
        tenant_id: uuid::Uuid,
        id: &str,
        attempt_count: i32,
        delivery_id: &str,
        now_epoch_millis: i64,
    ) -> Result<bool, AppError> {
        self.authority(&serde_json::json!({
            "action": "mark_notification_sent",
            "tenant_id": tenant_id,
            "id": id,
            "attempt_count": attempt_count,
            "delivery_id": delivery_id,
            "now_epoch_millis": now_epoch_millis,
        }))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn mark_notification_failure(
        &self,
        tenant_id: uuid::Uuid,
        id: &str,
        attempt_count: i32,
        detail: &str,
        retryable: bool,
        retry_at: i64,
        now_epoch_millis: i64,
    ) -> Result<bool, AppError> {
        self.authority(&serde_json::json!({
            "action": "mark_notification_failure",
            "tenant_id": tenant_id,
            "id": id,
            "attempt_count": attempt_count,
            "detail": detail,
            "retryable": retryable,
            "retry_at": retry_at,
            "now_epoch_millis": now_epoch_millis,
        }))
        .await
    }

    pub async fn replay_notification_dead_letter(
        &self,
        tenant_id: uuid::Uuid,
        alert_id: &str,
        id: &str,
        now_epoch_millis: i64,
    ) -> Result<bool, AppError> {
        self.authority(&serde_json::json!({
            "action": "replay_notification_dead_letter",
            "alert_id": alert_id,
            "tenant_id": tenant_id,
            "id": id,
            "now_epoch_millis": now_epoch_millis,
        }))
        .await
    }

    async fn authority<T: DeserializeOwned>(&self, request: &Value) -> Result<T, AppError> {
        let response = self.exchange(request).await?;
        authority_data(response, "SNMP authority rejected operation")
    }

    #[cfg(unix)]
    async fn exchange<T: Serialize>(&self, request: &T) -> Result<Value, AppError> {
        self.exchange_with_timeout(request, self.timeout).await
    }

    #[cfg(unix)]
    async fn exchange_with_timeout<T: Serialize>(
        &self,
        request: &T,
        timeout: Duration,
    ) -> Result<Value, AppError> {
        use tokio::io::AsyncWriteExt;
        use tokio::net::UnixStream;

        // FIX-12：所有控制请求一律签名发送。签名在**连接前**完成，故密钥缺失或编码失败
        // 不会占用执行面的连接与超时预算。
        let encoded = sign_request(request)?;
        let socket_path = self.socket_path.clone();
        let exchange = async move {
            let mut stream = UnixStream::connect(&socket_path).await.map_err(|error| {
                AppError::Config(format!("SNMP executor socket connect failed: {error}"))
            })?;
            stream.write_all(&encoded).await.map_err(|error| {
                AppError::Config(format!("SNMP executor socket write failed: {error}"))
            })?;
            let response = crate::plugin::socket::read_control_line(stream, MAX_RESPONSE_BYTES)
                .await
                .map_err(|_| AppError::Config("SNMP 执行面响应帧无效".to_string()))?;
            serde_json::from_slice(&response)
                .map_err(|_| AppError::Config("SNMP executor response invalid".to_string()))
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| AppError::Config("SNMP executor exchange timed out".to_string()))?
    }

    #[cfg(not(unix))]
    async fn exchange<T: Serialize>(&self, _request: &T) -> Result<Value, AppError> {
        Err(AppError::NotImplemented(
            "SNMP executor IPC requires a unix host",
        ))
    }

    #[cfg(not(unix))]
    async fn exchange_with_timeout<T: Serialize>(
        &self,
        _request: &T,
        _timeout: Duration,
    ) -> Result<Value, AppError> {
        Err(AppError::NotImplemented(
            "SNMP executor IPC requires a unix host",
        ))
    }
}

fn required_text(response: &Value, field: &str) -> Result<String, AppError> {
    response
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| AppError::Config("SNMP executor response missing field".to_string()))
}

fn authority_data<T: DeserializeOwned>(response: Value, message: &str) -> Result<T, AppError> {
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        if response.get("error").and_then(Value::as_str) == Some("snmp_monitoring_conflict") {
            return Err(AppError::Conflict(
                "监控配置已变更，请重新打开后编辑".into(),
            ));
        }
        if response.get("error").and_then(Value::as_str) == Some("snmp_community_required") {
            return Err(AppError::BadRequest(
                "启用 SNMP v1/v2c 监控需要填写 community".to_string(),
            ));
        }
        return Err(AppError::Config(message.to_string()));
    }
    serde_json::from_value(response.get("data").cloned().unwrap_or(Value::Null))
        .map_err(|_| AppError::Config("SNMP authority response invalid".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn missing_community_is_bad_request_but_infrastructure_errors_remain_server_errors() {
        let missing = json!({"ok": false, "error": "snmp_community_required"});
        assert!(matches!(
            authority_data::<bool>(missing, "authority rejected"),
            Err(AppError::BadRequest(_))
        ));
        let unavailable = json!({"ok": false, "error": "authority_unavailable"});
        assert!(matches!(
            authority_data::<bool>(unavailable, "authority rejected"),
            Err(AppError::Config(_))
        ));
        assert!(authority_data::<bool>(json!({"ok": true, "data": true}), "unused").unwrap());
    }
}
