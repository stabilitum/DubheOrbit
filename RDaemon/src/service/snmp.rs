use axum::http::HeaderMap;
use serde_json::Value;
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::domain::iam::AuthorizedPrincipal;
use crate::domain::snmp::{
    DeviceMonitoringConfigView, DeviceSnmpConfigRecord, SaveDeviceMonitoringRequest,
    SnmpConfigSaveRequest, SnmpConfigView, SnmpMonitorItemRecord, SnmpOidLibraryImportRequest,
    SnmpOidLibraryRecord, SnmpOidLibraryView, SnmpProbeRequest, SnmpPushResultView,
    SnmpRunnerConfigRecord, SnmpRunnerTestView, SnmpRuntimeStatusView, SnmpTestResultView,
};
use crate::error::AppError;
use crate::plugin::snmp_executor::{
    SnmpDeviceMonitoringWrite, SnmpExecutorClient, SnmpMonitorItemWrite, SnmpOidLibraryWrite,
    SnmpRunnerConfigWrite,
};
use crate::plugin::snmp_worker::SnmpWorkerClient;
use crate::security::input::{
    normalize_identifier, normalize_optional_multiline, normalize_required_single_line,
};
use crate::state::AppState;
use crate::time::now_epoch_millis;

const MAX_NAME_BYTES: usize = 255;
const MAX_DESCRIPTION_BYTES: usize = 1000;
const MAX_SOURCE_BYTES: usize = 64;
const MAX_OID_KEY_BYTES: usize = 128;
const MAX_OID_VALUE_BYTES: usize = 512;
const MAX_OID_ENTRIES: usize = 1000;
const MAX_HOST_BYTES: usize = 255;
const MIN_PORT: i32 = 1;
const MAX_PORT: i32 = 65_535;
const MIN_INTERVAL_SECONDS: i32 = 5;
const MAX_INTERVAL_SECONDS: i32 = 86_400;
const MIN_TIMEOUT_MS: i32 = 100;
const MAX_TIMEOUT_MS: i32 = 60_000;
const MAX_PROBE_TIMEOUT_MS: i32 = 5_000;
const MAX_RETRIES: i32 = 10;
const MIN_MAX_SAMPLES: i32 = 1;
const MAX_MAX_SAMPLES: i32 = 1_000_000;
const SNMP_VERSIONS: [&str; 3] = ["v1", "v2c", "v3"];
const SECURITY_LEVELS: [&str; 3] = ["noAuthNoPriv", "authNoPriv", "authPriv"];
const AUTH_PROTOCOLS: [&str; 4] = ["none", "MD5", "SHA", "SHA1"];
const PRIV_PROTOCOLS: [&str; 4] = ["none", "DES", "AES", "AES128"];
const ITEM_VALUE_TYPES: [&str; 4] = ["unsigned", "numeric", "float", "text"];
const MAX_ID_BYTES: usize = 64;
const MAX_ITEM_NAME_BYTES: usize = 255;
const MAX_ITEM_KEY_BYTES: usize = 255;
const MAX_OID_BYTES: usize = 512;
const MAX_COMMUNITY_BYTES: usize = 255;
const MAX_SECURITY_NAME_BYTES: usize = 255;
const MAX_CONTEXT_NAME_BYTES: usize = 255;
const MAX_PASSPHRASE_BYTES: usize = 1024;
const MAX_PREPROCESSING_BYTES: usize = 128;
const MAX_VALUE_MAP_BYTES: usize = 511;
const MAX_VALUE_MAP_ENTRIES: usize = 64;
const MAX_MONITOR_ITEMS: usize = 512;
const MAX_MAX_REPETITIONS: i32 = 1000;

// Worker 编译期容量与 `Plugins/snmpWatcher/src/config/config.h` 保持一致。worker 将快照解析到
// 固定数组，超过上限的条目会被截断且无法可靠报告，因此控制面必须在提交前拒绝溢出；
// `sw_target_t` 内嵌 `items[MAX_ITEMS]`，`sw_config_t` 内嵌 `targets[MAX_TARGETS]`，两者容量
// 相乘（当前约 16 MiB；若匹配控制面的每设备 512 项将约 249 MiB）。
// `capacity_limits_mirror_the_worker_header` 负责锁定该契约。
const WORKER_MAX_TARGETS: usize = 64;
const WORKER_MAX_ITEMS: usize = 128;
const WORKER_MAX_OIDS: usize = 128;

/// Upper bound on cursor pages drained per collector tick. A worker that always reports `hasMore`
/// (bug or a sustained flood) must not pin the collector task; the remainder waits for next tick.
const MAX_SAMPLE_PAGES_PER_TICK: usize = 32;
/// Lease lifetime is intentionally short. The background collector renews only leases belonging to
/// the active execution snapshot; when the control plane or executor is unavailable the worker
/// observes expiry and stops the affected target rather than continuing with stale credentials.
const CREDENTIAL_LEASE_TTL_SECONDS: i64 = 300;

// Trap-item `snmpOid` forms, mirroring Zabbix. `snmptrap[<regex>]` matches the raw trap record;
// `snmptrap.fallback` receives traps from the device that no pattern claimed. RDaemon 负责格式校验，
// SNMP Executor 负责权威路由。
const TRAP_PATTERN_PREFIX: &str = "snmptrap[";
const TRAP_FALLBACK_KEY: &str = "snmptrap.fallback";

#[derive(Clone)]
pub struct SnmpService {
    state: AppState,
}

impl SnmpService {
    pub fn new(state: AppState) -> Self {
        Self { state }
    }

    // ---- Global runner config ----------------------------------------------------------------

    /// Returns the persisted global runner config plus the worker runtime status. When no config
    /// row exists yet, the `conf.yml` plugin defaults are surfaced so the settings page renders a
    /// coherent baseline before the first save.
    pub async fn config(&self) -> Result<SnmpConfigView, AppError> {
        let record = self.executor_client().get_runner_config().await?;
        let runtime_status = self.runtime_status().await;
        Ok(match record {
            Some(record) => self.config_view_from_record(record, runtime_status),
            None => self.config_view_from_defaults(runtime_status),
        })
    }

    /// 持久化全局 runner 非敏感配置。本操作不直接下发；前端随后调用 `push` 生成候选快照并
    /// 触发 reload。
    pub async fn save_config(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: SnmpConfigSaveRequest,
    ) -> Result<SnmpConfigView, AppError> {
        // 二次授权：权限门禁之外再消费一次性 op-token（scope `snmp.config.write`）。
        // 与 API catalog 的 op_token 标记一致；缺失或无效一律拒绝，绝不放行。
        let op_token = crate::security::input::normalize_required_single_line(
            request.op_token.as_deref().unwrap_or_default(),
            "op token",
            512,
        )?;
        crate::service::auth::AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::SNMP_CONFIG_WRITE,
            )
            .await?;
        let input = validate_config_request(request)?;

        let oids_json = serde_json::to_string(&input.oids).map_err(AppError::internal_from)?;
        let now = now_epoch_millis();
        self.executor_client()
            .upsert_runner_config(&SnmpRunnerConfigWrite {
                polling_enabled: input.polling_enabled,
                interval_seconds: input.interval_seconds,
                timeout_ms: input.timeout_ms,
                retries: input.retries,
                trap_enabled: input.trap_enabled,
                trap_listen_host: &input.trap_listen_host,
                trap_listen_port: input.trap_listen_port,
                max_samples: input.max_samples,
                version: &input.version,
                target_host: &input.target_host,
                target_port: input.target_port,
                oids_json: &oids_json,
                updated_by_user_id: &principal.user_id,
                updated_by_username: &principal.username,
                now_epoch_millis: now,
            })
            .await?;

        self.config().await
    }

    // ---- OID libraries -----------------------------------------------------------------------

    pub async fn oid_library_list(&self) -> Result<Vec<SnmpOidLibraryView>, AppError> {
        Ok(self
            .executor_client()
            .list_oid_libraries()
            .await?
            .into_iter()
            .map(SnmpOidLibraryRecord::into_view)
            .collect())
    }

    pub async fn import_oid_library(
        &self,
        headers: &HeaderMap,
        // PLAN-03 A4 后不再直接读取该值（审计改由 outbox+relay 承担）；
        // 二次授权仍通过 op_token 完成，参数保留以维持签名与调用方不变。
        _principal: &AuthorizedPrincipal,
        request: SnmpOidLibraryImportRequest,
    ) -> Result<SnmpOidLibraryView, AppError> {
        // 二次授权：scope `snmp.config.write`（与 /snmp/config 共享同一授权目的）。
        let op_token = crate::security::input::normalize_required_single_line(
            request.op_token.as_deref().unwrap_or_default(),
            "op token",
            512,
        )?;
        crate::service::auth::AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::SNMP_CONFIG_WRITE,
            )
            .await?;
        let name = normalize_required_single_line(&request.name, "library name", MAX_NAME_BYTES)?;
        let description = if request.description.trim().is_empty() {
            None
        } else {
            Some(normalize_optional_multiline(
                &request.description,
                "library description",
                MAX_DESCRIPTION_BYTES,
            )?)
        };
        let source = if request.source.trim().is_empty() {
            "manual".to_string()
        } else {
            normalize_required_single_line(&request.source, "library source", MAX_SOURCE_BYTES)?
        };
        let mut oids = request.oids.clone();
        if oids.is_empty() && !request.entries.is_empty() {
            oids = request
                .entries
                .iter()
                .filter_map(|entry| {
                    entry
                        .poll_plan
                        .as_ref()
                        .map(|plan| (entry.key.clone(), plan.oid.clone()))
                })
                .collect();
        }
        let oids = validate_oids(&oids)?;
        if oids.is_empty() {
            return Err(AppError::BadRequest("invalid OID library".to_string()));
        }

        let oids_json = serde_json::to_string(&oids).map_err(AppError::internal_from)?;
        let metadata_json =
            serde_json::to_string(&request.entries).map_err(AppError::internal_from)?;
        let warnings_json =
            serde_json::to_string(&request.warnings).map_err(AppError::internal_from)?;
        let source_format = request
            .source_format
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(|value| normalize_required_single_line(value, "source format", 16))
            .transpose()?
            .unwrap_or_else(|| "text".to_string());
        let generated_fingerprint = {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(metadata_json.as_bytes());
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let source_fingerprint = request
            .source_fingerprint
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(|value| normalize_required_single_line(value, "source fingerprint", 128))
            .transpose()?
            .unwrap_or(generated_fingerprint);
        let oid_count = i32::try_from(oids.len()).map_err(AppError::internal_from)?;
        let library_id = format!("oidlib-{}", Uuid::new_v4());
        let now = now_epoch_millis();

        let record = self
            .executor_client()
            .create_oid_library(&SnmpOidLibraryWrite {
                id: &library_id,
                name: &name,
                description: description.as_deref(),
                source: &source,
                oid_count,
                oids_json: &oids_json,
                metadata_json: &metadata_json,
                metadata_version: "1",
                source_format: &source_format,
                source_fingerprint: &source_fingerprint,
                warnings_json: &warnings_json,
                now_epoch_millis: now,
            })
            .await?;
        Ok(record.into_view())
    }

    // ---- Device monitoring config ------------------------------------------------------------

    async fn monitoring_access(
        &self,
        id: &str,
        write: bool,
    ) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, AppError> {
        let mut tx = self.state.data_access.database().begin().await?;
        let allowed: bool = sqlx::query_scalar("SELECT api.lock_assigned_device_monitoring($1,$2)")
            .bind(id)
            .bind(write)
            .fetch_one(&mut *tx)
            .await?;
        if !allowed {
            return Err(AppError::NotFound("设备不存在或未授权".into()));
        }
        Ok(tx)
    }

    pub async fn device_monitoring(
        &self,
        principal: &AuthorizedPrincipal,
        device_id: &str,
    ) -> Result<DeviceMonitoringConfigView, AppError> {
        let id = normalize_identifier(device_id, "device id", MAX_ID_BYTES)?;
        let tenant = principal
            .tenant_id
            .ok_or_else(|| AppError::Forbidden("需要租户身份".into()))?;
        let tx = self.monitoring_access(&id, false).await?;
        let (record, items) = self.executor_client().owned_monitoring(tenant, &id).await?;
        tx.commit().await?;
        let items = items
            .into_iter()
            .map(SnmpMonitorItemRecord::into_view)
            .collect();
        Ok(match record {
            Some(record) => monitoring_view_from_record(record, items),
            None => default_monitoring_view(&id, items),
        })
    }

    /// Persists one device's monitoring config and monitor items atomically. Passphrase handling:
    /// blank keeps the stored ciphertext, a new value is re-encrypted, so secrets are never echoed
    /// back to the client and are never lost on an unrelated edit.
    pub async fn save_device_monitoring(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        device_id: &str,
        request: SaveDeviceMonitoringRequest,
    ) -> Result<DeviceMonitoringConfigView, AppError> {
        // 二次授权：scope `assets.device.monitoring.update`。
        let op_token = crate::security::input::normalize_required_single_line(
            request.op_token.as_deref().unwrap_or_default(),
            "op token",
            512,
        )?;
        crate::service::auth::AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::ASSETS_DEVICE_MONITORING_UPDATE,
            )
            .await?;
        let device_id = normalize_identifier(device_id, "device id", MAX_ID_BYTES)?;
        let tenant = principal
            .tenant_id
            .ok_or_else(|| AppError::Forbidden("需要租户身份".into()))?;
        let initialize_only = request.inherit_platform.is_some();
        let expected_revision = request.expected_revision;
        if expected_revision.is_some_and(|r| r < 0 || initialize_only) {
            return Err(AppError::BadRequest("无效的监控配置版本".into()));
        }
        let policy = if initialize_only || request.enabled {
            Some(
                crate::service::system::SystemService::new(self.state.clone())
                    .get_connection_target_policy()
                    .await?
                    .policy,
            )
        } else {
            None
        };
        let mut tx = self.monitoring_access(&device_id, true).await?;
        let mut request = request;
        crate::modules::platforms::inherit_monitoring(
            &self.state,
            &mut tx,
            &device_id,
            &mut request,
        )
        .await?;
        let input = validate_monitoring_request(request)?;
        if input.oid_library_id.is_some() {
            return Err(AppError::BadRequest("当前不能绑定未分配的 OID 库".into()));
        }

        let assets = crate::repository::assets::AssetsRepository::new(
            self.state.data_access.database().clone(),
        );
        let device = assets
            .find_device_in_tx(&mut tx, &device_id)
            .await?
            .ok_or_else(|| AppError::NotFound("device does not exist".to_string()))?;

        let mut target = crate::service::remote::GuacdTarget::from_device(&device);
        target.ssh_port = Some(input.port);
        let checked = if input.enabled {
            crate::service::remote::validate_connection_target(
                &target,
                "snmp",
                policy.as_ref().ok_or(AppError::Internal)?,
            )
            .await?
        } else {
            target
        };
        let host = checked
            .ip
            .as_deref()
            .or(checked.address.as_deref())
            .ok_or(AppError::Internal)?;
        let now = now_epoch_millis();
        let item_values: Vec<SnmpMonitorItemWrite<'_>> = input
            .items
            .iter()
            .map(|item| SnmpMonitorItemWrite {
                id: &item.id,
                name: &item.name,
                item_key: &item.key,
                snmp_oid: &item.snmp_oid,
                value_type: &item.value_type,
                delay_seconds: item.delay_seconds,
                timeout_ms: item.timeout_ms,
                enabled: item.enabled,
                preprocessing: item.preprocessing.as_deref(),
                value_map_json: item.value_map_json.as_deref(),
            })
            .collect();
        self.executor_client()
            .save_device_monitoring(
                &SnmpDeviceMonitoringWrite {
                    initialize_only,
                    expected_revision,
                    tenant_id: tenant,
                    device_id: &device_id,
                    device_name: &device.name,
                    host,
                    enabled: input.enabled,
                    oid_library_id: input.oid_library_id.as_deref(),
                    version: &input.version,
                    port: input.port,
                    security_level: &input.security_level,
                    security_name: input.security_name.as_deref(),
                    auth_protocol: input.auth_protocol.as_deref(),
                    priv_protocol: input.priv_protocol.as_deref(),
                    context_name: input.context_name.as_deref(),
                    bulk_enabled: input.bulk_enabled,
                    max_repetitions: input.max_repetitions,
                    poll_interval_seconds: input.poll_interval_seconds,
                    timeout_ms: input.timeout_ms,
                    retry_count: input.retry_count,
                    trap_enabled: input.trap_enabled,
                    alert_enabled: input.alert_enabled,
                    items: &item_values,
                    now_epoch_millis: now,
                },
                input.community.as_deref(),
                input.auth_passphrase.as_deref(),
                input.priv_passphrase.as_deref(),
                &principal.user_id,
            )
            .await?;

        let (config, records) = self
            .executor_client()
            .owned_monitoring(tenant, &device_id)
            .await?;
        let config = config.ok_or(AppError::Internal)?;
        tx.commit().await?;

        debug_assert_eq!(device.id, device_id);
        let items = records
            .into_iter()
            .map(SnmpMonitorItemRecord::into_view)
            .collect();
        Ok(monitoring_view_from_record(config, items))
    }

    // ---- Helpers -----------------------------------------------------------------------------

    /// Builds a worker control client bound to the configured Unix socket path.
    fn worker_client(&self) -> SnmpWorkerClient {
        SnmpWorkerClient::new(
            self.state
                .config
                .plugins
                .snmp_watcher
                .api
                .socket_path
                .clone(),
        )
    }

    /// SNMP 执行面的数据库控制接口。RDaemon 只经该 Unix socket 发布不可变快照，绝不使用
    /// `adms_snmp` 的连接串或直接 SQL。
    fn executor_client(&self) -> SnmpExecutorClient {
        SnmpExecutorClient::new(
            self.state
                .config
                .plugins
                .snmp_watcher
                .api
                .executor_socket_path
                .clone(),
        )
    }

    /// 从 worker 控制 socket 拉取增量样本并提交给 SNMP 权威。轮询样本按幂等键保存；Trap
    /// 先持久化，再路由到权威库拥有的 Trap Item。该路径不写主库。
    ///
    /// 后台采集任务可重复调用；`(item_id, checked_at)` 唯一键会折叠重复拉取的样本。
    ///
    /// `cursor` 是已提交的最大样本序号，首次调用为 0。worker 只返回其后的样本；本方法在
    /// 返回前有界排空分页，避免单次响应装不下时静默丢失中间样本。调用方把返回的 cursor
    /// 传给下一次 tick；重启后从 0 重读会由唯一键去重，因此不额外持久化 cursor。
    pub async fn collect_samples(
        &self,
        cursor: u64,
        limit: u32,
    ) -> Result<SampleCollection, AppError> {
        let client = self.worker_client();
        let executor = self.executor_client();
        let mut collection = SampleCollection {
            inserted: 0,
            cursor,
        };

        // 有界分页防止持续返回 `hasMore` 的异常 worker 永久占用任务；余量留给下一次 tick。
        for _ in 0..MAX_SAMPLE_PAGES_PER_TICK {
            let body = client.samples_since(collection.cursor, limit).await?;
            let page = parse_samples_page(&body)?;
            for sample in &page.samples {
                let inserted =
                    if sample.get("source").and_then(serde_json::Value::as_str) == Some("trap") {
                        executor.append_trap(sample).await?
                    } else {
                        executor.append_sample(sample).await?
                    };
                if inserted {
                    collection.inserted += 1;
                }
            }
            // 只推进 worker 实际编号的样本；旧数组响应没有 cursor，下一次 tick 会重读尾部。
            if page.next_cursor > collection.cursor {
                collection.cursor = page.next_cursor;
            }
            if !page.has_more || page.samples.is_empty() {
                break;
            }
        }
        Ok(collection)
    }

    /// Renews only leases attached to the active SNMP execution snapshot. The executor keeps the
    /// validation state in memory, while this control-plane tick persists the renewal audit state.
    /// A failed renewal is returned to the caller so the background task logs it; the worker then
    /// fails closed when its current lease expires or the executor cannot be reached.
    pub async fn renew_active_credential_leases(&self) -> Result<usize, AppError> {
        let executor = self.executor_client();
        let leases = executor.active_leases().await?;
        for lease in &leases {
            executor
                .renew_lease(&lease.lease_id, CREDENTIAL_LEASE_TTL_SECONDS)
                .await?;
        }
        Ok(leases.len())
    }

    /// Reports the worker runtime status by querying its control socket. When the worker is
    /// unreachable (stopped, or non-Unix host), returns a not-running snapshot honestly rather
    /// than failing the whole config read.
    async fn runtime_status(&self) -> SnmpRuntimeStatusView {
        let snmp = &self.state.config.plugins.snmp_watcher;
        let fallback = |message: &str| SnmpRuntimeStatusView {
            running: false,
            polling_enabled: snmp.polling.enabled,
            trap_enabled: snmp.trap.enabled,
            target_host: snmp.defaults.target_host.clone(),
            target_port: i32::from(snmp.defaults.port),
            target_count: 0,
            item_count: 0,
            sample_count: 0,
            last_poll_at: None,
            last_poll_status: "unknown".to_string(),
            last_poll_message: message.to_string(),
            desired_revision: String::new(),
            active_revision: String::new(),
            lease_degraded_targets: 0,
        };

        match self.worker_client().status().await {
            Ok(body) => {
                parse_worker_status(&body).unwrap_or_else(|| fallback("worker status unparseable"))
            }
            Err(_) => fallback("worker unreachable"),
        }
    }

    /// Probes the SNMP-Watcher worker over its control socket (`GET /health` + `GET /status`),
    /// returning a latency-stamped test result. This is the real "runner test" — it verifies the
    /// daemon-to-plugin socket link, independent of any device connectivity.
    pub async fn runner_test(&self) -> SnmpRunnerTestView {
        let started = std::time::Instant::now();
        let worker = self.worker_client();
        let executor = self.executor_client();
        let (healthy, executor_healthy, sample_data) =
            tokio::join!(worker.health(), executor.health(), self.runtime_status());
        SnmpRunnerTestView {
            status: if healthy && executor_healthy && sample_data.running {
                "ok"
            } else {
                "unreachable"
            },
            latency_ms: started.elapsed().as_millis() as u64,
            sample_data,
        }
    }

    /// 经 SNMP Executor 执行一次有界 GET。公开请求仅包含不透明设备 ID 和已登记 OID，
    /// 地址与凭据不会跨越该接口边界。
    pub async fn probe(&self, request: SnmpProbeRequest) -> Result<SnmpTestResultView, AppError> {
        let device_id = normalize_identifier(&request.device_id, "device id", MAX_ID_BYTES)?;
        let oid = normalize_probe_oid(&request.oid)?;
        if !(MIN_TIMEOUT_MS..=MAX_PROBE_TIMEOUT_MS).contains(&request.timeout_ms) {
            return Err(AppError::BadRequest(
                "SNMP probe timeout out of range".to_string(),
            ));
        }
        let result = self
            .executor_client()
            .probe(&device_id, &oid, request.timeout_ms)
            .await?;
        Ok(SnmpTestResultView {
            status: result.status,
            latency_ms: result.latency_ms,
            sample_data: result.sample_data,
        })
    }

    /// 将持久化的全局配置与启用目标渲染为无凭据 JSON 快照，并经 SNMP executor Unix
    /// socket 提交。控制面不写执行面目录；executor 校验并保存候选后，worker 通过同一
    /// socket 获取一次性内存快照，再执行 reload。
    pub async fn push_config(&self) -> Result<SnmpPushResultView, AppError> {
        // 先到的旧快照必须在删除清理的最终快照之前完成，包括 worker 重载阶段。
        let mut transaction = self.state.data_access.database().begin().await?;
        crate::repository::lock::lock_resource(&mut transaction, "snmp", "publish-snapshot")
            .await?;
        let result = self.push_config_locked().await?;
        transaction.commit().await?;
        Ok(result)
    }

    async fn push_config_locked(&self) -> Result<SnmpPushResultView, AppError> {
        let snmp = &self.state.config.plugins.snmp_watcher;
        let record = self
            .executor_client()
            .get_runner_config()
            .await?
            .ok_or_else(|| AppError::BadRequest("no SNMP runner config saved yet".to_string()))?;
        let oids = record.oids();

        // 组装设备级 target：每个启用且有监控项的设备成为一个 worker target，使每项值映射、
        // 自定义 OID 和每设备 SNMPv3 凭据端到端生效；全局配置只承载非敏感 runner 默认值。
        // 每次下发都生成不可复用的 revision，避免重复 push 覆盖当前活动快照并将其取消激活。
        let desired_revision = Uuid::new_v4().to_string();
        let mut targets = self.build_device_targets().await?;

        // 在写入前拒绝超出 worker 容量的快照，避免部分设备被静默丢弃却返回“下发成功”。
        validate_push_capacity(&targets, &oids)?;

        self.issue_target_leases(&mut targets, &desired_revision)
            .await?;
        // 先将不含凭据明文的控制摘要写入执行面。执行面不可达时拒绝继续，避免控制面已更新
        // 而运行时仍沿用旧配置。
        let snapshot = serde_json::json!({
            "desiredRevision": desired_revision,
            "oidVersion": oid_map_version(&oids),
            "oidCount": oids.len(),
            "targetCount": targets.len(),
            "targetIds": targets.iter().map(|target| target.device_id.as_str()).collect::<Vec<_>>(),
        });
        self.executor_client()
            .publish_snapshot(&desired_revision, &snapshot, None)
            .await?;
        let oid_version = oid_map_version(&oids);
        let oid_count = oids.len();
        let snapshot = worker_snapshot(
            &record,
            &desired_revision,
            &snmp.api.socket_path,
            &snmp.api.executor_socket_path,
            &targets,
            &oids,
        );
        self.executor_client()
            .stage_worker_snapshot(&desired_revision, &snapshot)
            .await?;

        // 只有 Worker 明确回报已加载目标 revision 才激活。若 reload 响应丢失，读取状态作
        // 二次确认；无法确认时放弃候选并恢复 Executor 指向旧活动 revision。
        let now = now_epoch_millis();
        let worker = self.worker_client();
        let loaded_revision = match worker.reload().await {
            Ok(body) => worker_revision_from_body(&body),
            Err(_) => worker
                .status()
                .await
                .ok()
                .and_then(|body| worker_revision_from_body(&body)),
        };
        match loaded_revision.as_deref() {
            Some(revision) if revision == desired_revision => {
                self.executor_client()
                    .activate_snapshot(&desired_revision)
                    .await?;
                Ok(SnmpPushResultView {
                    status: "reloaded".to_string(),
                    message: "配置已写入，Worker 已重载且快照已激活".to_string(),
                    reloaded_at: now,
                    oid_version,
                    oid_count,
                    desired_revision,
                })
            }
            _ => {
                self.executor_client()
                    .discard_worker_snapshot(&desired_revision)
                    .await?;
                Ok(SnmpPushResultView {
                    status: "written".to_string(),
                    message: "Worker 未确认目标修订，候选配置已撤回".to_string(),
                    reloaded_at: now,
                    oid_version,
                    oid_count,
                    desired_revision,
                })
            }
        }
    }

    /// 从已启用设备组装执行面快照 target。此 DTO 不从 RDaemon 数据库选择凭据，也绝不携带
    /// 凭据；Executor 在 worker 请求快照时从其私有加密存储补齐。`authorityItems` 包含所有
    /// 已启用项，`items` 仅包含 Worker 可轮询项，确保 Trap-only 设备仍进入权威快照。
    ///
    /// 副作用：只读取控制面 SNMP 元数据和监控项；凭据查询与明文化均属于 Executor。
    /// 复杂度：设备数为 d、监控项总数为 i 时为 O(d + i)，每台设备一次监控项查询。
    async fn build_device_targets(&self) -> Result<Vec<RenderedTarget>, AppError> {
        let executor = self.executor_client();
        let device_records = executor.list_enabled_device_targets().await?;
        let mut targets = Vec::with_capacity(device_records.len());
        for record in device_records {
            let items = executor.list_monitor_items(&record.device_id).await?;
            let authority_items: Vec<RenderedItem> = items
                .into_iter()
                .filter(|item| item.enabled)
                .map(|item| RenderedItem {
                    item_id: item.id,
                    name: item.name,
                    key: item.item_key,
                    snmp_oid: item.snmp_oid,
                    value_type: item.value_type,
                    delay_seconds: item.delay_seconds,
                    timeout_ms: item.timeout_ms,
                    preprocessing: item.preprocessing.unwrap_or_default(),
                    value_map_json: item.value_map_json.unwrap_or_default(),
                })
                .collect();
            if authority_items.is_empty() {
                continue;
            }
            let rendered_items = authority_items
                .iter()
                .filter(|item| is_pollable_item_oid(&item.snmp_oid))
                .cloned()
                .collect();
            targets.push(RenderedTarget {
                device_id: record.device_id,
                device_name: record.device_name,
                host: record.host,
                port: record.port,
                version: record.version,
                security_level: record.security_level,
                security_name: record.security_name.unwrap_or_default(),
                auth_protocol: record.auth_protocol.unwrap_or_default(),
                priv_protocol: record.priv_protocol.unwrap_or_default(),
                context_name: record.context_name.unwrap_or_default(),
                bulk_enabled: record.bulk_enabled,
                max_repetitions: record.max_repetitions,
                poll_interval_seconds: record.poll_interval_seconds,
                timeout_ms: record.timeout_ms,
                retry_count: record.retry_count,
                trap_enabled: record.trap_enabled,
                alert_enabled: record.alert_enabled,
                credential_lease_id: String::new(),
                items: rendered_items,
                authority_items,
            });
        }
        Ok(targets)
    }

    async fn issue_target_leases(
        &self,
        targets: &mut [RenderedTarget],
        revision: &str,
    ) -> Result<(), AppError> {
        let executor = self.executor_client();
        for target in targets {
            let credential_ref = format!("snmp-device:{}", target.device_id);
            let lease = executor
                .issue_lease(
                    &target.device_id,
                    &credential_ref,
                    revision,
                    CREDENTIAL_LEASE_TTL_SECONDS,
                )
                .await?;
            target.credential_lease_id = lease.lease_id;
        }
        Ok(())
    }

    fn config_view_from_record(
        &self,
        record: SnmpRunnerConfigRecord,
        runtime_status: SnmpRuntimeStatusView,
    ) -> SnmpConfigView {
        let oids = record.oids();
        SnmpConfigView {
            polling_enabled: record.polling_enabled,
            interval_seconds: record.interval_seconds,
            timeout_ms: record.timeout_ms,
            retries: record.retries,
            trap_enabled: record.trap_enabled,
            trap_listen_host: record.trap_listen_host,
            trap_listen_port: record.trap_listen_port,
            max_samples: record.max_samples,
            version: record.version,
            target_host: record.target_host,
            target_port: record.target_port,
            oids,
            runtime_status,
            updated_at: record.updated_at,
        }
    }

    fn config_view_from_defaults(&self, runtime_status: SnmpRuntimeStatusView) -> SnmpConfigView {
        let snmp = &self.state.config.plugins.snmp_watcher;
        SnmpConfigView {
            polling_enabled: snmp.polling.enabled,
            interval_seconds: i32::try_from(snmp.polling.interval_seconds).unwrap_or(60),
            timeout_ms: i32::try_from(snmp.polling.timeout_ms).unwrap_or(3000),
            retries: i32::try_from(snmp.polling.retries).unwrap_or(1),
            trap_enabled: snmp.trap.enabled,
            trap_listen_host: snmp.trap.listen_host.clone(),
            trap_listen_port: i32::from(snmp.trap.listen_port),
            max_samples: i32::try_from(snmp.storage.max_samples).unwrap_or(5000),
            version: snmp.defaults.version.clone(),
            target_host: snmp.defaults.target_host.clone(),
            target_port: i32::from(snmp.defaults.port),
            oids: BTreeMap::new(),
            runtime_status,
            updated_at: 0,
        }
    }
}

struct ValidatedConfig {
    polling_enabled: bool,
    interval_seconds: i32,
    timeout_ms: i32,
    retries: i32,
    trap_enabled: bool,
    trap_listen_host: String,
    trap_listen_port: i32,
    max_samples: i32,
    version: String,
    target_host: String,
    target_port: i32,
    oids: BTreeMap<String, String>,
}

fn validate_config_request(request: SnmpConfigSaveRequest) -> Result<ValidatedConfig, AppError> {
    if !SNMP_VERSIONS.contains(&request.version.as_str()) {
        return Err(AppError::BadRequest("invalid SNMP version".to_string()));
    }
    if request.interval_seconds < MIN_INTERVAL_SECONDS
        || request.interval_seconds > MAX_INTERVAL_SECONDS
    {
        return Err(AppError::BadRequest(
            "interval seconds out of range".to_string(),
        ));
    }
    if request.timeout_ms < MIN_TIMEOUT_MS || request.timeout_ms > MAX_TIMEOUT_MS {
        return Err(AppError::BadRequest("timeout out of range".to_string()));
    }
    if request.retries < 0 || request.retries > MAX_RETRIES {
        return Err(AppError::BadRequest("retries out of range".to_string()));
    }
    if request.max_samples < MIN_MAX_SAMPLES || request.max_samples > MAX_MAX_SAMPLES {
        return Err(AppError::BadRequest("max samples out of range".to_string()));
    }
    if request.target_port < MIN_PORT || request.target_port > MAX_PORT {
        return Err(AppError::BadRequest("target port out of range".to_string()));
    }
    if request.trap_listen_port < MIN_PORT || request.trap_listen_port > MAX_PORT {
        return Err(AppError::BadRequest(
            "trap listen port out of range".to_string(),
        ));
    }
    let trap_listen_host = normalize_required_single_line(
        &request.trap_listen_host,
        "trap listen host",
        MAX_HOST_BYTES,
    )?;
    // Target host may be blank (global template with no fixed target).
    let target_host = if request.target_host.trim().is_empty() {
        String::new()
    } else {
        normalize_required_single_line(&request.target_host, "target host", MAX_HOST_BYTES)?
    };
    let oids = validate_oids(&request.oids)?;

    Ok(ValidatedConfig {
        polling_enabled: request.polling_enabled,
        interval_seconds: request.interval_seconds,
        timeout_ms: request.timeout_ms,
        retries: request.retries,
        trap_enabled: request.trap_enabled,
        trap_listen_host,
        trap_listen_port: request.trap_listen_port,
        max_samples: request.max_samples,
        version: request.version,
        target_host,
        target_port: request.target_port,
        oids,
    })
}

/// 拒绝超出 Worker 固定配置数组容量的下发请求。
///
/// Worker 解析器会将 target、item 与 OID 追加到固定数组；超过
/// `SNMP_WATCHER_MAX_TARGETS`、`SNMP_WATCHER_MAX_ITEMS` 或
/// `SNMP_WATCHER_MAX_OIDS` 的内容无法可靠报告。控制面必须在提交前明确拒绝，避免仅轮询
/// 部分设备却显示下发成功。
///
/// 控制面数据库容量可以大于单个 Worker 的轮询容量；该限制只在下发时生效，复杂度为
/// target 与 item 总数的 O(t + i)。
fn validate_push_capacity(
    targets: &[RenderedTarget],
    oids: &BTreeMap<String, String>,
) -> Result<(), AppError> {
    if targets.len() > WORKER_MAX_TARGETS {
        return Err(AppError::BadRequest(format!(
            "too many enabled SNMP devices to push: {} exceeds the worker limit of {}",
            targets.len(),
            WORKER_MAX_TARGETS
        )));
    }
    if oids.len() > WORKER_MAX_OIDS {
        return Err(AppError::BadRequest(format!(
            "too many OID entries to push: {} exceeds the worker limit of {}",
            oids.len(),
            WORKER_MAX_OIDS
        )));
    }
    for target in targets {
        if target.items.len() > WORKER_MAX_ITEMS {
            return Err(AppError::BadRequest(format!(
                "device \"{}\" has {} enabled monitor items, exceeding the worker limit of {}",
                target.device_name,
                target.items.len(),
                WORKER_MAX_ITEMS
            )));
        }
    }
    Ok(())
}

/// Validates a named OID map: bounded entry count, safe keys, and dotted-numeric OID values.
fn validate_oids(oids: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>, AppError> {
    if oids.len() > MAX_OID_ENTRIES {
        return Err(AppError::BadRequest("too many OID entries".to_string()));
    }
    let mut validated = BTreeMap::new();
    for (key, value) in oids {
        let key = key.trim();
        let value = value.trim();
        if key.is_empty()
            || key.len() > MAX_OID_KEY_BYTES
            || !key
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
        {
            return Err(AppError::BadRequest("invalid OID key".to_string()));
        }
        if value.is_empty() || value.len() > MAX_OID_VALUE_BYTES || !is_valid_oid(value) {
            return Err(AppError::BadRequest("invalid OID value".to_string()));
        }
        validated.insert(key.to_string(), value.to_string());
    }
    Ok(validated)
}

/// Accepts a dotted-decimal OID, optionally with a single leading dot (e.g. `1.3.6.1.2.1.1.5.0`).
fn is_valid_oid(value: &str) -> bool {
    let body = value.strip_prefix('.').unwrap_or(value);
    !body.is_empty()
        && body
            .split('.')
            .all(|segment| !segment.is_empty() && segment.chars().all(|ch| ch.is_ascii_digit()))
}

fn normalize_probe_oid(value: &str) -> Result<String, AppError> {
    let value = value.trim();
    if value.to_ascii_lowercase().starts_with("walk[") {
        return Err(AppError::BadRequest(
            "SNMP probe only supports GET".to_string(),
        ));
    }
    let bare = value
        .strip_prefix("get[")
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(value);
    if bare.len() > MAX_OID_BYTES || !is_valid_oid(bare) {
        return Err(AppError::BadRequest("invalid SNMP probe OID".to_string()));
    }
    Ok(bare.strip_prefix('.').unwrap_or(bare).to_string())
}

/// Validates a monitor item's `snmpOid` field, which accepts more forms than a bare OID.
///
/// Beyond a dotted-numeric OID, an item may declare itself a trap sink:
/// - `snmptrap[<regex>]` — receives traps whose record matches the pattern
/// - `snmptrap.fallback` — receives the device's traps that no pattern claimed
///
/// 保存时编译 pattern 并拒绝无效正则，避免将其送到 SNMP Executor 后在权威路由时静默失配。
/// 该校验与 [`is_valid_oid`] 分离，后者只接受数字 OID。
fn is_valid_item_oid(value: &str) -> bool {
    if value == TRAP_FALLBACK_KEY {
        return true;
    }
    if let Some(rest) = value.strip_prefix(TRAP_PATTERN_PREFIX) {
        return match rest.strip_suffix(']') {
            // An empty pattern would match every trap, making per-item routing meaningless; use
            // snmptrap.fallback to express that intent explicitly.
            Some(pattern) => !pattern.is_empty() && regex::Regex::new(pattern).is_ok(),
            None => false,
        };
    }
    is_valid_oid(value)
}

/// True when an item's `snmpOid` describes something the worker should poll.
///
/// Trap sinks (`snmptrap[<regex>]`, `snmptrap.fallback`) are addressed by incoming traps, never by a
/// GET. Pushing one to the worker would make it attempt an SNMP GET of that literal string on every
/// cycle and record a failed sample each time.
fn is_pollable_item_oid(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && trimmed != TRAP_FALLBACK_KEY && !trimmed.starts_with(TRAP_PATTERN_PREFIX)
}

struct ValidatedMonitoring {
    enabled: bool,
    oid_library_id: Option<String>,
    version: String,
    community: Option<String>,
    port: i32,
    security_level: String,
    security_name: Option<String>,
    auth_protocol: Option<String>,
    auth_passphrase: Option<String>,
    priv_protocol: Option<String>,
    priv_passphrase: Option<String>,
    context_name: Option<String>,
    bulk_enabled: bool,
    max_repetitions: i32,
    poll_interval_seconds: i32,
    timeout_ms: i32,
    retry_count: i32,
    trap_enabled: bool,
    alert_enabled: bool,
    items: Vec<ValidatedMonitorItem>,
}

struct ValidatedMonitorItem {
    id: String,
    name: String,
    key: String,
    snmp_oid: String,
    value_type: String,
    delay_seconds: i32,
    timeout_ms: i32,
    enabled: bool,
    preprocessing: Option<String>,
    value_map_json: Option<String>,
}

pub(crate) fn check_preset(request: SaveDeviceMonitoringRequest) -> Result<(), AppError> {
    validate_monitoring_request(request).map(|_| ())
}

fn validate_monitoring_request(
    request: SaveDeviceMonitoringRequest,
) -> Result<ValidatedMonitoring, AppError> {
    if !SNMP_VERSIONS.contains(&request.version.as_str()) {
        return Err(AppError::BadRequest("invalid SNMP version".to_string()));
    }
    if request.port < MIN_PORT || request.port > MAX_PORT {
        return Err(AppError::BadRequest("port out of range".to_string()));
    }
    if request.poll_interval_seconds < MIN_INTERVAL_SECONDS
        || request.poll_interval_seconds > MAX_INTERVAL_SECONDS
    {
        return Err(AppError::BadRequest(
            "poll interval out of range".to_string(),
        ));
    }
    if request.timeout_ms < MIN_TIMEOUT_MS || request.timeout_ms > MAX_TIMEOUT_MS {
        return Err(AppError::BadRequest("timeout out of range".to_string()));
    }
    if request.retry_count < 0 || request.retry_count > MAX_RETRIES {
        return Err(AppError::BadRequest("retry count out of range".to_string()));
    }
    let max_repetitions = request.max_repetitions.unwrap_or(10);
    if !(1..=MAX_MAX_REPETITIONS).contains(&max_repetitions) {
        return Err(AppError::BadRequest(
            "max repetitions out of range".to_string(),
        ));
    }
    let security_level = match request.security_level.as_deref() {
        Some(value) if !value.trim().is_empty() => {
            validate_enum(value, &SECURITY_LEVELS, "security level")?
        }
        _ => "noAuthNoPriv".to_string(),
    };
    let auth_protocol = normalize_enum_optional(
        request.auth_protocol.as_deref(),
        &AUTH_PROTOCOLS,
        "auth protocol",
    )?;
    let priv_protocol = normalize_enum_optional(
        request.priv_protocol.as_deref(),
        &PRIV_PROTOCOLS,
        "priv protocol",
    )?;
    let community = match request.community.as_deref() {
        Some(value) if !value.trim().is_empty() => Some(normalize_required_single_line(
            value,
            "community",
            MAX_COMMUNITY_BYTES,
        )?),
        _ => None,
    };
    let oid_library_id = match request.oid_library_id.as_deref() {
        Some(value) if !value.trim().is_empty() => Some(normalize_authority_identifier(
            value,
            "oid library id",
            MAX_ID_BYTES,
        )?),
        _ => None,
    };
    let security_name = normalize_opt(
        request.security_name.as_deref(),
        "security name",
        MAX_SECURITY_NAME_BYTES,
    )?;
    let context_name = normalize_opt(
        request.context_name.as_deref(),
        "context name",
        MAX_CONTEXT_NAME_BYTES,
    )?;
    let auth_passphrase = validate_passphrase(request.auth_passphrase.as_deref())?;
    let priv_passphrase = validate_passphrase(request.priv_passphrase.as_deref())?;

    let raw_items = request.items.unwrap_or_default();
    if raw_items.len() > MAX_MONITOR_ITEMS {
        return Err(AppError::BadRequest("too many monitor items".to_string()));
    }
    let mut seen_keys = std::collections::HashSet::new();
    let mut items = Vec::with_capacity(raw_items.len());
    for item in raw_items {
        let name = normalize_required_single_line(&item.name, "item name", MAX_ITEM_NAME_BYTES)?;
        let key = normalize_required_single_line(&item.key, "item key", MAX_ITEM_KEY_BYTES)?;
        if !seen_keys.insert(key.clone()) {
            return Err(AppError::BadRequest(
                "duplicate monitor item key".to_string(),
            ));
        }
        let snmp_oid = normalize_required_single_line(&item.snmp_oid, "item oid", MAX_OID_BYTES)?;
        if !is_valid_item_oid(&snmp_oid) {
            return Err(AppError::BadRequest("invalid monitor item oid".to_string()));
        }
        let value_type = validate_enum(&item.value_type, &ITEM_VALUE_TYPES, "item value type")?;
        if item.delay_seconds < 0 || item.delay_seconds > MAX_INTERVAL_SECONDS {
            return Err(AppError::BadRequest("item delay out of range".to_string()));
        }
        if item.timeout_ms < MIN_TIMEOUT_MS || item.timeout_ms > MAX_TIMEOUT_MS {
            return Err(AppError::BadRequest(
                "item timeout out of range".to_string(),
            ));
        }
        let preprocessing = normalize_opt(
            item.preprocessing.as_deref(),
            "preprocessing",
            MAX_PREPROCESSING_BYTES,
        )?;
        if let Some(ref steps) = preprocessing {
            validate_preprocessing_steps(steps)?;
        }
        let value_map_json = match item.value_map_json.as_deref() {
            Some(value) if !value.trim().is_empty() => {
                validate_value_map_json(value)?;
                Some(value.to_string())
            }
            _ => None,
        };
        let id = match item.id.as_deref() {
            Some(value) if !value.trim().is_empty() => {
                normalize_authority_identifier(value, "item id", MAX_ID_BYTES)?
            }
            _ => format!("snmpitem-{}", Uuid::new_v4()),
        };
        items.push(ValidatedMonitorItem {
            id,
            name,
            key,
            snmp_oid,
            value_type,
            delay_seconds: item.delay_seconds,
            timeout_ms: item.timeout_ms,
            enabled: item.enabled,
            preprocessing,
            value_map_json,
        });
    }

    Ok(ValidatedMonitoring {
        enabled: request.enabled,
        oid_library_id,
        version: request.version,
        community,
        port: request.port,
        security_level,
        security_name,
        auth_protocol,
        auth_passphrase,
        priv_protocol,
        priv_passphrase,
        context_name,
        bulk_enabled: request.bulk_enabled.unwrap_or(false),
        max_repetitions,
        poll_interval_seconds: request.poll_interval_seconds,
        timeout_ms: request.timeout_ms,
        retry_count: request.retry_count,
        trap_enabled: request.trap_enabled,
        alert_enabled: request.alert_enabled,
        items,
    })
}

fn normalize_authority_identifier(
    value: &str,
    field: &'static str,
    max_bytes: usize,
) -> Result<String, AppError> {
    let normalized = normalize_identifier(value, field, max_bytes)?;
    if !normalized
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
    {
        return Err(AppError::BadRequest(format!("invalid {field}")));
    }
    Ok(normalized)
}

fn validate_value_map_json(value: &str) -> Result<(), AppError> {
    if value.len() > MAX_VALUE_MAP_BYTES || value.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "value map is too large or contains control characters".to_string(),
        ));
    }
    let serde_json::Value::Object(entries) = serde_json::from_str(value)
        .map_err(|_| AppError::BadRequest("value map must be a JSON object".to_string()))?
    else {
        return Err(AppError::BadRequest(
            "value map must be a JSON object".to_string(),
        ));
    };
    if entries.len() > MAX_VALUE_MAP_ENTRIES
        || entries.iter().any(|(key, mapped)| {
            key.is_empty()
                || key.len() > 128
                || key.chars().any(char::is_control)
                || mapped
                    .as_str()
                    .is_none_or(|mapped| mapped.len() > 255 || mapped.chars().any(char::is_control))
        })
    {
        return Err(AppError::BadRequest(
            "value map contains an invalid entry".to_string(),
        ));
    }
    Ok(())
}

/// A blank passphrase means "keep the stored value"; a non-blank one is validated for length.
fn validate_passphrase(value: Option<&str>) -> Result<Option<String>, AppError> {
    match value {
        Some(raw) if !raw.is_empty() => {
            if raw.len() > MAX_PASSPHRASE_BYTES || raw.chars().any(char::is_control) {
                return Err(AppError::BadRequest("invalid passphrase".to_string()));
            }
            Ok(Some(raw.to_string()))
        }
        _ => Ok(None),
    }
}

/// Recognized preprocessing step tokens. Must stay in lockstep with the worker's
/// `sw_preproc_token_is_known` (Plugins/snmpWatcher/src/preproc/preproc.c): the
/// daemon rejects unknown tokens here so the worker never receives a step it would
/// silently skip. See wiki Reference-SNMP for the contract.
const PREPROCESSING_STEPS: [&str; 4] = ["trim", "hex2mac", "hex2utf8", "bits2uint"];

/// Validates that `steps` is a ';'-separated list of known, non-empty tokens.
/// Tokens are matched case-insensitively after trimming, mirroring the worker's
/// canonicalization. Empty segments (e.g. trailing ';') are allowed and ignored.
fn validate_preprocessing_steps(steps: &str) -> Result<(), AppError> {
    for raw in steps.split(';') {
        let token = raw.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        if !PREPROCESSING_STEPS.contains(&token.as_str()) {
            return Err(AppError::BadRequest(format!(
                "unknown preprocessing step: {token}"
            )));
        }
    }
    Ok(())
}

fn normalize_opt(
    value: Option<&str>,
    field: &'static str,
    max_bytes: usize,
) -> Result<Option<String>, AppError> {
    match value {
        Some(raw) if !raw.trim().is_empty() => {
            Ok(Some(normalize_required_single_line(raw, field, max_bytes)?))
        }
        _ => Ok(None),
    }
}

fn normalize_enum_optional(
    value: Option<&str>,
    allowed: &[&str],
    field: &'static str,
) -> Result<Option<String>, AppError> {
    match value {
        Some(raw) if !raw.trim().is_empty() => {
            let validated = validate_enum(raw, allowed, field)?;
            // "none" collapses to no stored protocol.
            Ok(if validated == "none" {
                None
            } else {
                Some(validated)
            })
        }
        _ => Ok(None),
    }
}

fn validate_enum(value: &str, allowed: &[&str], field: &'static str) -> Result<String, AppError> {
    let trimmed = value.trim();
    if allowed.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(AppError::BadRequest(format!("invalid {field}")))
    }
}

/// Outcome of one collector tick: rows newly written to history, plus the cursor the next tick
/// should resume from.
pub struct SampleCollection {
    pub inserted: u64,
    pub cursor: u64,
}

/// One page of worker samples plus the cursor state needed to fetch the rest.
struct SamplesPage {
    samples: Vec<serde_json::Value>,
    /// Highest `seq` in this page; the cursor for the next request. Zero when the worker did not
    /// report one (legacy array response), in which case the caller must not advance its cursor.
    next_cursor: u64,
    /// The worker had more samples than this response could carry.
    has_more: bool,
}

/// Parses a worker samples response, accepting both the cursor envelope
/// (`{"samples":[…],"nextCursor":N,"hasMore":bool}`) and the legacy bare array.
///
/// The envelope exists so the worker can say "there is more" instead of quietly emitting a
/// truncated array. A malformed or truncated body is an error, never an empty page: reading it as
/// "no samples" would present permanent sample loss as a healthy tick.
fn parse_samples_page(body: &str) -> Result<SamplesPage, AppError> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|_| AppError::Config("worker samples payload is not valid JSON".to_string()))?;

    if let Some(samples) = value.as_array() {
        return Ok(SamplesPage {
            samples: samples.clone(),
            next_cursor: 0,
            has_more: false,
        });
    }

    let samples = value
        .get("samples")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| AppError::Config("worker samples payload has no samples array".to_string()))?
        .clone();
    Ok(SamplesPage {
        next_cursor: value
            .get("nextCursor")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        has_more: value
            .get("hasMore")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        samples,
    })
}

/// Parses the worker `GET /status` JSON into the runtime view. Returns None on malformed JSON.
fn parse_worker_status(body: &str) -> Option<SnmpRuntimeStatusView> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let last_poll_at = value
        .get("lastPollAt")
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.is_empty())
        .map(ToString::to_string);
    Some(SnmpRuntimeStatusView {
        running: value
            .get("running")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        polling_enabled: value
            .get("pollingEnabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        trap_enabled: value
            .get("trapEnabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        target_host: value
            .get("primaryHost")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        target_port: value
            .get("targetPort")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0) as i32,
        target_count: value
            .get("targets")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0),
        item_count: value
            .get("items")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0),
        sample_count: value
            .get("samples")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0),
        last_poll_at,
        last_poll_status: value
            .get("lastPollStatus")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        last_poll_message: value
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        desired_revision: value
            .get("desiredRevision")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        active_revision: value
            .get("activeRevision")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        lease_degraded_targets: value
            .get("leaseDegradedTargets")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0),
    })
}

/// 不含凭据的 SNMP 监控项快照，由 Executor 转换为 worker 运行时配置。
#[derive(Clone)]
struct RenderedItem {
    item_id: String,
    name: String,
    key: String,
    snmp_oid: String,
    value_type: String,
    delay_seconds: i32,
    timeout_ms: i32,
    preprocessing: String,
    value_map_json: String,
}

/// 不含凭据的设备 SNMP target；凭据只由 Executor 在物化运行时配置时补齐。
struct RenderedTarget {
    device_id: String,
    device_name: String,
    host: String,
    port: i32,
    version: String,
    security_level: String,
    security_name: String,
    auth_protocol: String,
    priv_protocol: String,
    context_name: String,
    bulk_enabled: bool,
    max_repetitions: i32,
    poll_interval_seconds: i32,
    timeout_ms: i32,
    retry_count: i32,
    trap_enabled: bool,
    alert_enabled: bool,
    credential_lease_id: String,
    items: Vec<RenderedItem>,
    authority_items: Vec<RenderedItem>,
}

fn worker_snapshot(
    record: &SnmpRunnerConfigRecord,
    desired_revision: &str,
    socket_path: &str,
    executor_socket_path: &str,
    targets: &[RenderedTarget],
    oids: &BTreeMap<String, String>,
) -> Value {
    let target_values = targets
        .iter()
        .map(|target| {
            let render_items = |source: &[RenderedItem]| {
                source
                    .iter()
                    .map(|item| {
                        let delay_seconds = if item.delay_seconds > 0 {
                            item.delay_seconds
                        } else {
                            target.poll_interval_seconds.max(1)
                        };
                        let timeout_ms = if item.timeout_ms > 0 {
                            item.timeout_ms
                        } else {
                            target.timeout_ms.max(1)
                        };
                        let mut value = serde_json::json!({
                            "enabled": true,
                            "itemId": item.item_id,
                            "name": item.name,
                            "key": item.key,
                            "snmpOid": item.snmp_oid,
                            "valueType": item.value_type,
                            "delaySeconds": delay_seconds,
                            "timeoutMs": timeout_ms,
                        });
                        if !item.preprocessing.is_empty() {
                            value["preprocessing"] = Value::String(item.preprocessing.clone());
                        }
                        if !item.value_map_json.is_empty() {
                            value["valueMapJson"] = Value::String(item.value_map_json.clone());
                        }
                        value
                    })
                    .collect::<Vec<_>>()
            };
            let items = render_items(&target.items);
            let authority_items = render_items(&target.authority_items);
            let mut value = serde_json::json!({
                "enabled": true,
                "deviceId": target.device_id,
                "deviceName": target.device_name,
                "credentialLeaseId": target.credential_lease_id,
                "host": target.host,
                "port": target.port,
                "version": target.version,
                "securityLevel": target.security_level,
                "bulkEnabled": target.bulk_enabled,
                "maxRepetitions": target.max_repetitions,
                "pollIntervalSeconds": target.poll_interval_seconds,
                "timeoutMs": target.timeout_ms,
                "retryCount": target.retry_count,
                "trapEnabled": target.trap_enabled,
                "alertEnabled": target.alert_enabled,
                "items": items,
                "authorityItems": authority_items,
            });
            for (name, field) in [
                ("securityName", &target.security_name),
                ("authProtocol", &target.auth_protocol),
                ("privProtocol", &target.priv_protocol),
                ("contextName", &target.context_name),
            ] {
                if !field.is_empty() {
                    value[name] = Value::String(field.clone());
                }
            }
            value
        })
        .collect::<Vec<_>>();
    let oid_values = oids
        .iter()
        .map(|(name, oid)| {
            (
                name.clone(),
                serde_json::json!({
                    "oid": oid,
                    "mode": "get",
                    "valueType": "text",
                    "preprocessing": "",
                    "valueMapJson": ""
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    serde_json::json!({
        "snmpWatcher": {
            "runtime": "linux",
            "entry": "bin/snmp-watcher-runner",
            "daemonAdapter": "spring-bean",
            "desiredRevision": desired_revision,
            "polling": {
                "enabled": record.polling_enabled,
                "intervalSeconds": record.interval_seconds,
                "timeoutMs": record.timeout_ms,
                "retries": record.retries,
            },
            "trap": {
                "enabled": record.trap_enabled,
            },
            "storage": {"maxSamples": record.max_samples},
            "api": {
                "socketPath": socket_path,
                "executorSocketPath": executor_socket_path,
            },
            "defaults": {
                "version": record.version,
                "port": record.target_port,
                "targetHost": record.target_host,
            },
            "targets": target_values,
        },
        "oidProfiles": {
            "meta": {"version": oid_map_version(oids), "count": oids.len()},
            "profiles": {"default": oid_values},
        },
    })
}

fn worker_revision_from_body(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()?
        .get("desiredRevision")?
        .as_str()
        .filter(|revision| !revision.is_empty() && revision.len() <= 64)
        .map(str::to_string)
}

/// 计算 OID 映射的稳定内容版本（etag），用于检测 Worker 已加载快照与 Executor 权威配置之间的漂移。
/// 映射使用按名称排序的 `BTreeMap`，逐项写入 SHA-256 后取前 16 位十六进制字符；空映射使用
/// 固定标记，保证“空”本身也是稳定版本。
fn oid_map_version(oids: &BTreeMap<String, String>) -> String {
    use sha2::{Digest, Sha256};
    if oids.is_empty() {
        return "empty".to_string();
    }
    let mut hasher = Sha256::new();
    for (name, oid) in oids {
        hasher.update(name.as_bytes());
        hasher.update([0u8]);
        hasher.update(oid.as_bytes());
        hasher.update(*b"\n");
    }
    let digest = hasher.finalize();
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// 从控制面记录构建设备监控视图；所有执行面托管凭据按接口合同返回空值。
fn monitoring_view_from_record(
    record: DeviceSnmpConfigRecord,
    items: Vec<crate::domain::snmp::SnmpMonitorItemView>,
) -> DeviceMonitoringConfigView {
    DeviceMonitoringConfigView {
        device_id: record.device_id,
        enabled: record.enabled,
        oid_library_id: record.oid_library_id.unwrap_or_default(),
        oid_library_name: record.oid_library_name.unwrap_or_default(),
        oid_library_json: record.oid_library_json.unwrap_or_default(),
        version: record.version,
        // community 归执行面托管，控制面接口不得回显。
        community: String::new(),
        port: record.port,
        security_level: record.security_level,
        security_name: record.security_name.unwrap_or_default(),
        auth_protocol: record.auth_protocol.unwrap_or_else(|| "none".to_string()),
        auth_passphrase: String::new(),
        priv_protocol: record.priv_protocol.unwrap_or_else(|| "none".to_string()),
        priv_passphrase: String::new(),
        context_name: record.context_name.unwrap_or_default(),
        bulk_enabled: record.bulk_enabled,
        max_repetitions: record.max_repetitions,
        poll_interval_seconds: record.poll_interval_seconds,
        timeout_ms: record.timeout_ms,
        retry_count: record.retry_count,
        trap_enabled: record.trap_enabled,
        alert_enabled: record.alert_enabled,
        status: record.status,
        status_color: record.status_color,
        last_message: record.last_message.unwrap_or_default(),
        last_polled_at: record.last_polled_at,
        last_success_at: record.last_success_at,
        last_error_at: record.last_error_at,
        last_alert_level: record.last_alert_level.unwrap_or_default(),
        last_alert_content: record.last_alert_content.unwrap_or_default(),
        items,
        created_at: record.created_at,
        updated_at: record.updated_at,
    }
}

/// Baseline monitoring view for a device that has no persisted config row yet.
fn default_monitoring_view(
    device_id: &str,
    items: Vec<crate::domain::snmp::SnmpMonitorItemView>,
) -> DeviceMonitoringConfigView {
    DeviceMonitoringConfigView {
        device_id: device_id.to_string(),
        enabled: false,
        oid_library_id: String::new(),
        oid_library_name: String::new(),
        oid_library_json: String::new(),
        version: "v2c".to_string(),
        community: String::new(),
        port: 161,
        security_level: "noAuthNoPriv".to_string(),
        security_name: String::new(),
        auth_protocol: "none".to_string(),
        auth_passphrase: String::new(),
        priv_protocol: "none".to_string(),
        priv_passphrase: String::new(),
        context_name: String::new(),
        bulk_enabled: true,
        max_repetitions: 10,
        poll_interval_seconds: 60,
        timeout_ms: 3000,
        retry_count: 1,
        trap_enabled: true,
        alert_enabled: true,
        status: "unknown".to_string(),
        status_color: "#909399".to_string(),
        last_message: String::new(),
        last_polled_at: None,
        last_success_at: None,
        last_error_at: None,
        last_alert_level: String::new(),
        last_alert_content: String::new(),
        items,
        created_at: 0,
        updated_at: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::snmp::SaveSnmpMonitorItemRequest;

    #[test]
    fn validates_dotted_oid() {
        assert!(is_valid_oid("1.3.6.1.2.1.1.5.0"));
        assert!(is_valid_oid(".1.3.6.1"));
        assert!(!is_valid_oid("1..3"));
        assert!(!is_valid_oid("abc"));
        assert!(!is_valid_oid(""));
    }

    #[test]
    fn probe_oid_is_get_only_and_canonical() {
        assert_eq!(normalize_probe_oid("get[.1.3.6.1]").unwrap(), "1.3.6.1");
        assert_eq!(normalize_probe_oid(".1.3.6.1").unwrap(), "1.3.6.1");
        assert!(normalize_probe_oid("walk[1.3.6.1]").is_err());
        assert!(normalize_probe_oid("1..3").is_err());
    }

    #[test]
    fn validates_preprocessing_steps() {
        // Known single and chained tokens pass, case/space tolerant.
        assert!(validate_preprocessing_steps("trim").is_ok());
        assert!(validate_preprocessing_steps("trim;hex2mac").is_ok());
        assert!(validate_preprocessing_steps(" TRIM ; Hex2Utf8 ").is_ok());
        assert!(validate_preprocessing_steps("bits2uint").is_ok());
        // Empty segments are ignored.
        assert!(validate_preprocessing_steps(";;trim;;").is_ok());
        assert!(validate_preprocessing_steps("").is_ok());
        // Unknown tokens are rejected so the worker never silently skips a step.
        assert!(validate_preprocessing_steps("bogus").is_err());
        assert!(validate_preprocessing_steps("trim;drop-table").is_err());
        assert!(validate_preprocessing_steps("regex:foo").is_err());
    }

    #[test]
    fn rejects_invalid_oid_key_and_value() {
        let mut bad_key = BTreeMap::new();
        bad_key.insert("bad key!".to_string(), "1.3.6".to_string());
        assert!(validate_oids(&bad_key).is_err());

        let mut bad_value = BTreeMap::new();
        bad_value.insert("cpu".to_string(), "not-an-oid".to_string());
        assert!(validate_oids(&bad_value).is_err());

        let mut good = BTreeMap::new();
        good.insert("cpu".to_string(), "1.3.6.1.4.1.2021.11.9.0".to_string());
        assert_eq!(validate_oids(&good).unwrap().len(), 1);
    }

    // ---- Worker capacity contract ---------------------------------------------------------
    //
    // The C worker parses plugin.yml into fixed-size arrays and silently drops anything past the
    // end (`config.c` guards with `count < SNMP_WATCHER_MAX_*` and no else branch). If the daemon
    // accepts more than the worker can hold, the operator sees a successful save while part of the
    // configuration never reaches the poller. Expected values are parsed from the worker's own
    // header so a bump on either side must be mirrored.

    const WORKER_CONFIG_HEADER: &str =
        include_str!("../../../Plugins/snmpWatcher/src/config/config.h");

    /// Reads a `#define <name> <integer>` value out of the worker's config header.
    fn worker_capacity(name: &str) -> usize {
        WORKER_CONFIG_HEADER
            .lines()
            .find_map(|line| {
                let rest = line.trim().strip_prefix("#define")?.trim();
                let rest = rest.strip_prefix(name)?;
                rest.split_whitespace().next()?.parse::<usize>().ok()
            })
            .unwrap_or_else(|| panic!("worker header does not define {name}"))
    }

    #[test]
    fn capacity_limits_mirror_the_worker_header() {
        // The daemon's push-time limits must track the worker's compile-time array sizes. Raising
        // the worker side is not a free lunch: sw_target_t embeds items[MAX_ITEMS] and sw_config_t
        // embeds targets[MAX_TARGETS], so capacity costs multiply (currently ~16 MiB; matching the
        // daemon's 512-items-per-device storage limit would need ~249 MiB). Hence the daemon
        // rejects oversized pushes instead of the worker growing to fit.
        assert_eq!(
            WORKER_MAX_TARGETS,
            worker_capacity("SNMP_WATCHER_MAX_TARGETS")
        );
        assert_eq!(WORKER_MAX_ITEMS, worker_capacity("SNMP_WATCHER_MAX_ITEMS"));
        assert_eq!(WORKER_MAX_OIDS, worker_capacity("SNMP_WATCHER_MAX_OIDS"));
    }

    #[test]
    fn accepts_a_push_within_worker_capacity() {
        let targets = vec![sample_target()];
        let oids = BTreeMap::from([("cpu".to_string(), "1.3.6.1".to_string())]);
        validate_push_capacity(&targets, &oids).expect("within capacity");
    }

    #[test]
    fn rejects_a_push_with_more_targets_than_the_worker_holds() {
        let targets = (0..=WORKER_MAX_TARGETS)
            .map(|_| sample_target())
            .collect::<Vec<_>>();
        let error = validate_push_capacity(&targets, &BTreeMap::new())
            .expect_err("must reject more targets than the worker can hold");
        let message = error.to_string();
        assert!(
            message.contains(&WORKER_MAX_TARGETS.to_string()),
            "error must name the limit, got: {message}"
        );
    }

    #[test]
    fn rejects_a_push_with_more_items_on_one_device_than_the_worker_holds() {
        let mut target = sample_target();
        target.device_name = "switch-a".to_string();
        // sample_target ships one item; top it up past the worker's per-target array size.
        while target.items.len() <= WORKER_MAX_ITEMS {
            let extra = sample_target().items.pop().expect("sample item");
            target.items.push(extra);
        }
        let error = validate_push_capacity(&[target], &BTreeMap::new())
            .expect_err("must reject more items than the worker can hold");
        let message = error.to_string();
        assert!(
            message.contains("switch-a") && message.contains(&WORKER_MAX_ITEMS.to_string()),
            "error must name the device and the limit, got: {message}"
        );
    }

    #[test]
    fn rejects_a_push_with_more_oids_than_the_worker_holds() {
        let oids = (0..=WORKER_MAX_OIDS)
            .map(|index| (format!("oid-{index}"), "1.3.6.1".to_string()))
            .collect::<BTreeMap<_, _>>();
        let error = validate_push_capacity(&[], &oids)
            .expect_err("must reject more OID entries than the worker can hold");
        assert!(error.to_string().contains(&WORKER_MAX_OIDS.to_string()));
    }

    fn monitoring_request() -> SaveDeviceMonitoringRequest {
        SaveDeviceMonitoringRequest {
            expected_revision: None,
            inherit_platform: None,
            enabled: true,
            oid_library_id: None,
            version: "v2c".to_string(),
            community: Some("public".to_string()),
            port: 161,
            security_level: None,
            security_name: None,
            auth_protocol: None,
            auth_passphrase: None,
            priv_protocol: None,
            priv_passphrase: None,
            context_name: None,
            bulk_enabled: Some(true),
            max_repetitions: Some(10),
            poll_interval_seconds: 60,
            timeout_ms: 3000,
            retry_count: 1,
            trap_enabled: true,
            alert_enabled: true,
            items: None,
            // 该助手只用于校验函数（validate_monitoring_request），不经过 op-token 消费。
            op_token: None,
        }
    }

    fn monitor_item(key: &str) -> SaveSnmpMonitorItemRequest {
        SaveSnmpMonitorItemRequest {
            id: None,
            name: "CPU".to_string(),
            key: key.to_string(),
            snmp_oid: "1.3.6.1.4.1.2021.11.9.0".to_string(),
            value_type: "numeric".to_string(),
            delay_seconds: 60,
            timeout_ms: 3000,
            enabled: true,
            preprocessing: None,
            value_map_json: None,
        }
    }

    #[test]
    fn monitoring_request_mints_item_id_and_accepts_valid() {
        let mut request = monitoring_request();
        request.items = Some(vec![monitor_item("cpu")]);
        let validated = validate_monitoring_request(request).expect("valid");
        assert_eq!(validated.items.len(), 1);
        assert!(validated.items[0].id.starts_with("snmpitem-"));
        assert_eq!(validated.security_level, "noAuthNoPriv");
    }

    #[test]
    fn trap_items_are_not_pushed_as_pollable_items() {
        // Trap items exist to receive traps, not to be polled. Pushing one to the worker makes it
        // attempt an SNMP GET of a literal "snmptrap[...]" string every cycle, producing a failed
        // sample each time.
        assert!(!is_pollable_item_oid(r"snmptrap[linkDown]"));
        assert!(!is_pollable_item_oid("snmptrap.fallback"));
        // Real polling forms must still reach the worker.
        assert!(is_pollable_item_oid("1.3.6.1.4.1.2021.11.9.0"));
        assert!(is_pollable_item_oid("get[1.3.6.1.2.1.1.3.0]"));
        assert!(is_pollable_item_oid("walk[1.3.6.1.2.1.2.2]"));
    }

    #[test]
    fn monitoring_request_accepts_trap_items() {
        // Trap Item 用于声明权威 Executor 的 Trap 路由；控制面必须允许保存这些形式。
        for oid in [r"snmptrap[linkDown]", "snmptrap.fallback"] {
            let mut request = monitoring_request();
            let mut item = monitor_item("link_down");
            item.snmp_oid = oid.to_string();
            request.items = Some(vec![item]);
            let validated = validate_monitoring_request(request)
                .unwrap_or_else(|error| panic!("{oid} must be accepted, got: {error}"));
            assert_eq!(validated.items[0].snmp_oid, oid);
        }
    }

    #[test]
    fn monitoring_request_still_rejects_malformed_oids() {
        // Widening for traps must not turn the OID field into a free-text box.
        for oid in ["abc", "1..3", "snmptrap[unclosed", "snmptrap[]"] {
            let mut request = monitoring_request();
            let mut item = monitor_item("bad");
            item.snmp_oid = oid.to_string();
            request.items = Some(vec![item]);
            assert!(
                validate_monitoring_request(request).is_err(),
                "{oid} must be rejected"
            );
        }
    }

    #[test]
    fn monitoring_request_rejects_duplicate_item_keys() {
        let mut request = monitoring_request();
        request.items = Some(vec![monitor_item("cpu"), monitor_item("cpu")]);
        assert!(validate_monitoring_request(request).is_err());
    }

    #[test]
    fn monitoring_request_enforces_worker_value_map_contract() {
        let validate = |value: String| {
            let mut request = monitoring_request();
            let mut item = monitor_item("mapped");
            item.value_map_json = Some(value);
            request.items = Some(vec![item]);
            validate_monitoring_request(request)
        };

        assert!(validate(r#"{"1":"up","2":"down"}"#.to_string()).is_ok());
        assert!(validate(r#"["up","down"]"#.to_string()).is_err());
        assert!(validate(r#"{"1":1}"#.to_string()).is_err());
        assert!(validate(format!(r#"{{"1":"{}"}}"#, "x".repeat(504))).is_err());
    }

    #[test]
    fn monitoring_request_rejects_unsafe_authority_ids() {
        let mut bad_library = monitoring_request();
        bad_library.oid_library_id = Some(".oidlib".to_string());
        assert!(validate_monitoring_request(bad_library).is_err());

        let mut bad_item = monitoring_request();
        let mut item = monitor_item("cpu");
        item.id = Some(".item".to_string());
        bad_item.items = Some(vec![item]);
        assert!(validate_monitoring_request(bad_item).is_err());
    }

    #[test]
    fn monitoring_request_rejects_bad_version_and_port() {
        let mut bad_version = monitoring_request();
        bad_version.version = "v9".to_string();
        assert!(validate_monitoring_request(bad_version).is_err());

        let mut bad_port = monitoring_request();
        bad_port.port = 0;
        assert!(validate_monitoring_request(bad_port).is_err());
    }

    #[test]
    fn monitoring_request_collapses_none_protocol() {
        let mut request = monitoring_request();
        request.auth_protocol = Some("none".to_string());
        request.priv_protocol = Some("AES".to_string());
        let validated = validate_monitoring_request(request).expect("valid");
        assert_eq!(validated.auth_protocol, None);
        assert_eq!(validated.priv_protocol.as_deref(), Some("AES"));
    }

    #[test]
    fn monitoring_request_rejects_unknown_json_fields() {
        let request = serde_json::json!({
            "enabled": true,
            "version": "v2c",
            "community": "public",
            "port": 161,
            "pollIntervalSeconds": 60,
            "timeoutMs": 3000,
            "retryCount": 1,
            "trapEnabled": true,
            "alertEnabled": true,
            "unexpected": true
        });
        assert!(serde_json::from_value::<SaveDeviceMonitoringRequest>(request).is_err());
    }

    fn runner_config_record() -> SnmpRunnerConfigRecord {
        SnmpRunnerConfigRecord {
            polling_enabled: true,
            interval_seconds: 60,
            timeout_ms: 3000,
            retries: 2,
            trap_enabled: true,
            trap_listen_host: "0.0.0.0".to_string(),
            trap_listen_port: 9162,
            max_samples: 5000,
            version: "v2c".to_string(),
            target_host: String::new(),
            target_port: 161,
            oids_json: "{}".to_string(),
            updated_at: 0,
        }
    }

    #[test]
    fn worker_snapshot_contains_socket_paths_and_revision() {
        let snapshot = worker_snapshot(
            &runner_config_record(),
            "42",
            "/run/dm/snmp/worker.sock",
            "/run/dm/snmp/executor.sock",
            &[],
            &BTreeMap::new(),
        );
        assert_eq!(snapshot["snmpWatcher"]["desiredRevision"], "42");
        assert_eq!(
            snapshot["snmpWatcher"]["api"]["socketPath"],
            "/run/dm/snmp/worker.sock"
        );
        assert_eq!(
            snapshot["snmpWatcher"]["api"]["executorSocketPath"],
            "/run/dm/snmp/executor.sock"
        );
        assert_eq!(snapshot["snmpWatcher"]["polling"]["intervalSeconds"], 60);
        assert!(snapshot["snmpWatcher"]["trap"].get("listenHost").is_none());
        assert!(snapshot["snmpWatcher"]["trap"].get("listenPort").is_none());
        assert!(
            snapshot["snmpWatcher"]["targets"]
                .as_array()
                .is_some_and(|targets| targets.is_empty())
        );
    }

    #[test]
    fn worker_revision_response_requires_non_empty_bounded_revision() {
        assert_eq!(
            worker_revision_from_body(r#"{"reloaded":true,"desiredRevision":"revision-1"}"#),
            Some("revision-1".to_string())
        );
        assert_eq!(worker_revision_from_body(r#"{"desiredRevision":""}"#), None);
        assert_eq!(worker_revision_from_body(r#"{"desiredRevision":12}"#), None);
        assert_eq!(worker_revision_from_body("not-json"), None);
    }

    fn sample_target() -> RenderedTarget {
        RenderedTarget {
            device_id: "dev-1".to_string(),
            device_name: "Core Switch".to_string(),
            host: "10.0.0.1".to_string(),
            port: 161,
            version: "v3".to_string(),
            security_level: "authPriv".to_string(),
            security_name: "monitor".to_string(),
            auth_protocol: "sha".to_string(),
            priv_protocol: "aes".to_string(),
            context_name: String::new(),
            bulk_enabled: true,
            max_repetitions: 10,
            poll_interval_seconds: 30,
            timeout_ms: 3000,
            retry_count: 2,
            trap_enabled: true,
            alert_enabled: true,
            credential_lease_id: "lease-1".to_string(),
            items: vec![RenderedItem {
                item_id: "item-1".to_string(),
                name: "ifOperStatus".to_string(),
                key: "if_oper_status".to_string(),
                snmp_oid: "1.3.6.1.2.1.2.2.1.8.1".to_string(),
                value_type: "text".to_string(),
                delay_seconds: 0,
                timeout_ms: 0,
                preprocessing: "trim".to_string(),
                value_map_json: "{\"1\":\"up\",\"2\":\"down\"}".to_string(),
            }],
            authority_items: vec![
                RenderedItem {
                    item_id: "item-1".to_string(),
                    name: "ifOperStatus".to_string(),
                    key: "if_oper_status".to_string(),
                    snmp_oid: "1.3.6.1.2.1.2.2.1.8.1".to_string(),
                    value_type: "text".to_string(),
                    delay_seconds: 0,
                    timeout_ms: 0,
                    preprocessing: "trim".to_string(),
                    value_map_json: "{\"1\":\"up\",\"2\":\"down\"}".to_string(),
                },
                RenderedItem {
                    item_id: "trap-1".to_string(),
                    name: "linkDown".to_string(),
                    key: "link_down".to_string(),
                    snmp_oid: "snmptrap[linkDown]".to_string(),
                    value_type: "text".to_string(),
                    delay_seconds: 0,
                    timeout_ms: 0,
                    preprocessing: String::new(),
                    value_map_json: String::new(),
                },
            ],
        }
    }

    #[test]
    fn executor_snapshot_never_contains_credential_material() {
        let snapshot = worker_snapshot(
            &runner_config_record(),
            "42",
            "/run/dm/snmp/worker.sock",
            "/run/dm/snmp/executor.sock",
            std::slice::from_ref(&sample_target()),
            &BTreeMap::new(),
        );
        let encoded = serde_json::to_string(&snapshot).expect("snapshot json");
        assert!(!encoded.contains("authsecret"));
        assert!(!encoded.contains("privsecret"));
        assert!(!encoded.contains("\"community\""));
        assert!(!encoded.contains("authPassphrase"));
        assert!(!encoded.contains("privPassphrase"));
        assert!(encoded.contains("credentialLeaseId"));
        assert!(
            snapshot["snmpWatcher"]["targets"][0]
                .get("community")
                .is_none()
        );
        assert_eq!(
            snapshot["snmpWatcher"]["targets"][0]["items"][0]["delaySeconds"],
            30
        );
        assert_eq!(
            snapshot["snmpWatcher"]["targets"][0]["items"][0]["timeoutMs"],
            3000
        );
        assert_eq!(
            snapshot["snmpWatcher"]["targets"][0]["authorityItems"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );
        assert_eq!(snapshot["snmpWatcher"]["targets"][0]["retryCount"], 2);
        assert_eq!(snapshot["snmpWatcher"]["targets"][0]["trapEnabled"], true);
        assert_eq!(snapshot["snmpWatcher"]["targets"][0]["alertEnabled"], true);
    }

    #[test]
    fn worker_snapshot_contains_targets_items_and_value_map() {
        let snapshot = worker_snapshot(
            &runner_config_record(),
            "42",
            "/run/dm/snmp/worker.sock",
            "/run/dm/snmp/executor.sock",
            std::slice::from_ref(&sample_target()),
            &BTreeMap::new(),
        );
        let target = &snapshot["snmpWatcher"]["targets"][0];
        assert_eq!(target["deviceId"], "dev-1");
        assert_eq!(target["credentialLeaseId"], "lease-1");
        assert_eq!(target["host"], "10.0.0.1");
        assert_eq!(target["securityLevel"], "authPriv");
        assert!(target.get("authPassphrase").is_none());
        assert!(target.get("privPassphrase").is_none());
        assert_eq!(target["items"][0]["snmpOid"], "1.3.6.1.2.1.2.2.1.8.1");
        assert_eq!(
            target["items"][0]["valueMapJson"],
            "{\"1\":\"up\",\"2\":\"down\"}"
        );
        assert_eq!(target["items"][0]["delaySeconds"], 30);
        assert_eq!(target["items"][0]["timeoutMs"], 3000);
    }

    #[test]
    fn worker_snapshot_omits_empty_optional_target_fields() {
        let mut target = sample_target();
        target.security_name = String::new();
        target.auth_protocol = String::new();
        target.priv_protocol = String::new();
        target.context_name = String::new();
        target.version = "v2c".to_string();
        target.security_level = "noAuthNoPriv".to_string();
        let snapshot = worker_snapshot(
            &runner_config_record(),
            "42",
            "/run/dm/snmp/worker.sock",
            "/run/dm/snmp/executor.sock",
            std::slice::from_ref(&target),
            &BTreeMap::new(),
        );
        let target = &snapshot["snmpWatcher"]["targets"][0];
        assert!(target.get("authPassphrase").is_none());
        assert!(target.get("privPassphrase").is_none());
        assert!(target.get("securityName").is_none());
        assert!(target.get("authProtocol").is_none());
        assert!(target.get("privProtocol").is_none());
        assert!(target.get("contextName").is_none());
    }

    #[test]
    fn oid_map_version_is_stable_and_order_independent() {
        // Same pairs inserted in different orders must yield the same version (BTreeMap sorts).
        let mut a = BTreeMap::new();
        a.insert("cpu".to_string(), "1.3.6.1.4.1.2021.11.9.0".to_string());
        a.insert("sysName".to_string(), "1.3.6.1.2.1.1.5.0".to_string());
        let mut b = BTreeMap::new();
        b.insert("sysName".to_string(), "1.3.6.1.2.1.1.5.0".to_string());
        b.insert("cpu".to_string(), "1.3.6.1.4.1.2021.11.9.0".to_string());
        assert_eq!(oid_map_version(&a), oid_map_version(&b));
        // A changed OID value must change the version.
        let mut c = a.clone();
        c.insert("cpu".to_string(), "1.3.6.1.4.1.2021.11.9.1".to_string());
        assert_ne!(oid_map_version(&a), oid_map_version(&c));
        // Empty map is a fixed sentinel.
        assert_eq!(oid_map_version(&BTreeMap::new()), "empty");
        // Non-empty version is 16 hex chars (8 bytes).
        assert_eq!(oid_map_version(&a).len(), 16);
    }

    #[test]
    fn parses_cursor_envelope_and_reports_more_pages() {
        // The worker answers /samples/since with an envelope so a response that could not carry
        // every selected sample says so explicitly, instead of returning a truncated JSON array
        // (which the daemon could only fail to parse, losing the whole tick).
        let body = r#"{"samples":[{"itemId":"item-1","metric":"cpu","value":"42","status":"ok","time":"1970-01-01T00:00:02Z","seq":7}],"nextCursor":7,"hasMore":true}"#;
        let page = parse_samples_page(body).expect("envelope");
        assert_eq!(page.samples.len(), 1);
        assert_eq!(page.next_cursor, 7);
        assert!(page.has_more, "worker signalled another page is pending");
    }

    #[test]
    fn treats_a_bare_array_response_as_a_final_page() {
        // Backwards compatibility: a worker still serving the legacy /samples/latest array must not
        // break ingestion. Such a response is simply the last page, with no cursor to advance.
        let body = r#"[{"itemId":"item-1","metric":"cpu","value":"42","status":"ok","time":"1970-01-01T00:00:02Z"}]"#;
        let page = parse_samples_page(body).expect("legacy array");
        assert_eq!(page.samples.len(), 1);
        assert_eq!(page.next_cursor, 0, "a legacy array carries no cursor");
        assert!(!page.has_more);
    }

    #[test]
    fn rejects_a_truncated_samples_response() {
        // A truncated body must surface as an error rather than being silently read as "no samples":
        // treating it as empty would hide permanent data loss behind a healthy-looking tick.
        let truncated = r#"{"samples":[{"itemId":"item-1","metr"#;
        assert!(parse_samples_page(truncated).is_err());
    }

    #[test]
    fn parses_worker_status_json() {
        let body = r#"{"running":true,"targets":2,"items":5,"leaseDegradedTargets":1,"samples":100,"primaryHost":"10.0.0.1","desiredRevision":"42","activeRevision":"42","lastPollAt":"2026-07-24T00:00:00Z","lastPollStatus":"degraded","message":"credential lease unavailable"}"#;
        let status = parse_worker_status(body).expect("parse");
        assert!(status.running);
        assert_eq!(status.desired_revision, "42");
        assert_eq!(status.active_revision, "42");
        assert_eq!(status.lease_degraded_targets, 1);
        assert_eq!(status.target_count, 2);
        assert_eq!(status.item_count, 5);
        assert_eq!(status.sample_count, 100);
        assert_eq!(status.target_host, "10.0.0.1");
        assert_eq!(status.last_poll_status, "degraded");
        assert_eq!(status.last_poll_at.as_deref(), Some("2026-07-24T00:00:00Z"));

        assert!(parse_worker_status("not json").is_none());
    }
}
