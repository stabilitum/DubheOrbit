//! SNMP-Watcher 独立执行面。
//!
//! 该进程拥有 `adms_snmp` 数据库，控制面只通过受限 Unix socket 提交不可变配置快照、
//! 读取当前快照和管理短期 CredentialLease。执行面不读取 RDaemon 数据库，也不读取共享
//! YAML 或其他服务的凭据目录；所有未知请求、过期租约和未授权调用均默认拒绝。

mod authority;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{Context, anyhow, bail};
use base64::Engine;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, RwLock, Semaphore};
use uuid::Uuid;

const EXPECTED_SOCKET_PATH: &str = "/run/devicemanage/snmp-watcher/executor.sock";
const EXPECTED_WORKER_SOCKET_PATH: &str = "/run/devicemanage/snmp-watcher/worker.sock";
const CONTROL_GROUP: &str = "adms-rdaemon-snmp";
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 1024 * 1024;
// 512 个 Monitor Item 的边界请求仍受 4 MiB 整行上限约束。
const MAX_AUTHORITY_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_AUTHORITY_BATCH_SIZE: i64 = 1000;
const MAX_NOTIFICATION_ATTEMPTS: i32 = 1_000_000;
const MAX_NOTIFICATION_LEASE_MS: i64 = 60 * 60 * 1000;
const MAX_LEASE_TTL_SECONDS: i64 = 900;
const MIN_PROBE_TIMEOUT_MS: i32 = 100;
const MAX_PROBE_TIMEOUT_MS: i32 = 5_000;
const PROBE_DEVICE_COOLDOWN: Duration = Duration::from_secs(1);
const MAX_CONCURRENT_PROBES: usize = 4;
const CREDENTIAL_KEY_BYTES: usize = 32;
const BOOTSTRAP_REVISION: &str = "bootstrap";
/// 控制请求的时间窗与 nonce 边界（FIX-12，第 2 步）。
///
/// 与 StorageExecutor / NotificationExecutor **逐字段同值**：`exp - iat`、`iat` 相对当前
/// 时刻的偏移都不得超过该窗口；nonce 长度 16–128；`request_id` 8–128 且仅允许
/// `[A-Za-z0-9._:-]`。同一部署内不得出现两套可重放窗口。
const MAX_CLOCK_SKEW_SECONDS: i64 = 30;

type HmacSha256 = Hmac<Sha256>;
const BOOTSTRAP_SNAPSHOT: &str = r#"{"snmpWatcher":{"desiredRevision":"bootstrap","polling":{"enabled":true,"intervalSeconds":60,"timeoutMs":3000,"retries":2},"trap":{"enabled":true},"storage":{"maxSamples":5000},"api":{"socketPath":"/run/devicemanage/snmp-watcher/worker.sock","executorSocketPath":"/run/devicemanage/snmp-watcher/executor.sock"},"defaults":{"version":"v2c","port":161,"targetHost":""},"targets":[]},"oidProfiles":{"meta":{"version":"bootstrap","count":1},"profiles":{"default":{"sysDescr":"1.3.6.1.2.1.1.1.0"}}}}"#;

#[derive(Debug, Clone)]
struct CredentialLease {
    lease_id: String,
    device_id: String,
    revision: String,
    expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Caller {
    Control,
    Worker,
}

impl Caller {
    /// 映射到 `security.callerSecrets` 的键。仅控制面（RDaemon）走签名协议；
    /// Worker 读快照走独立的行协议，由 peer_cred + 控制组边界保护，不在此列。
    fn caller_name(self) -> &'static str {
        match self {
            Caller::Control => "adms-rdaemon",
            Caller::Worker => "adms-worker",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    server: ServerConfig,
    database: DatabaseConfig,
    credential_key_path: String,
    /// FIX-12：按调用方注入的 HMAC 凭据。`deny_unknown_fields` 仍生效，
    /// 故 secret 写错位置会在启动期失败。
    security: SecurityConfig,
}

/// 控制协议的调用方凭据。键与 `Caller::caller_name()` 对应。
///
/// **缺失即拒绝**：`verify_signed_request` 找不到对应凭据时直接报错，不退回无签名放行。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecurityConfig {
    caller_secrets: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServerConfig {
    socket_path: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DatabaseConfig {
    url: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Health,
    PublishSnapshot {
        revision: String,
        snapshot_json: String,
        #[serde(default)]
        created_by: Option<String>,
    },
    StageWorkerSnapshot {
        revision: String,
        snapshot_json: String,
    },
    DiscardWorkerSnapshot {
        revision: String,
    },
    GetRunnerConfig,
    UpsertRunnerConfig {
        config_json: String,
    },
    ListOidLibraries,
    GetOidLibrary {
        id: String,
    },
    CreateOidLibrary {
        library_json: String,
    },
    GetOwnedObservation {
        tenant_id: Uuid,
        device_id: String,
    },
    ListMonitorItems {
        device_id: String,
    },
    GetOwnedMonitoring {
        tenant_id: Uuid,
        device_id: String,
    },
    ListEnabledDeviceTargets,
    SaveDeviceMonitoring {
        monitoring_json: String,
        #[serde(default)]
        community: Option<String>,
        #[serde(default)]
        auth_passphrase: Option<String>,
        #[serde(default)]
        priv_passphrase: Option<String>,
    },
    DeleteDeviceAuthority {
        tenant_id: Uuid,
        device_id: String,
        now_epoch_millis: i64,
    },
    ActivateSnapshot {
        revision: String,
    },
    GetSnapshot,
    IssueLease {
        device_id: String,
        credential_ref: String,
        revision: String,
        ttl_seconds: i64,
    },
    RenewLease {
        lease_id: String,
        ttl_seconds: i64,
    },
    RevokeLease {
        lease_id: String,
    },
    ListActiveLeases,
    ValidateLease {
        lease_id: String,
        device_id: String,
    },
    Probe {
        device_id: String,
        oid: String,
        timeout_ms: i32,
    },
    AppendSample {
        sample_json: String,
    },
    AppendTrap {
        trap_json: String,
    },
    EvaluateAlerts {
        tenant_id: Uuid,
        device_ids: Vec<String>,
        now_epoch_millis: i64,
    },
    ListTriggerRules {
        tenant_id: Uuid,
    },
    DiagnosisNodataRules {
        tenant_id: Uuid,
        device_id: String,
        rule_id: Option<String>,
    },
    GetTriggerRule {
        tenant_id: Uuid,
        id: String,
    },
    SetSnmpTriggerRuleStatus {
        revision: i64,
        tenant_id: Uuid,
        id: String,
        enabled: bool,
    },
    SealNodataResult {
        tenant_id: Uuid,
        report_id: Uuid,
        ticket_id: Uuid,
    },
    ApplyDiagnosisNodata {
        change: adms_rdaemon::snmp_authority_contract::DiagnosisNodataChange,
    },
    UpsertTriggerRule {
        tenant_id: Uuid,
        rule_json: String,
    },
    DeleteTriggerRule {
        revision: i64,
        tenant_id: Uuid,
        id: String,
    },
    ListActionRules {
        tenant_id: Uuid,
    },
    GetActionRule {
        tenant_id: Uuid,
        id: String,
    },
    SetSnmpActionRuleStatus {
        tenant_id: Uuid,
        id: String,
        enabled: bool,
    },
    UpsertActionRule {
        tenant_id: Uuid,
        rule_json: String,
    },
    DeleteActionRule {
        tenant_id: Uuid,
        id: String,
    },
    ListActionDispatches {
        tenant_id: Uuid,
        alert_id: String,
    },
    InsertActionDispatch {
        tenant_id: Uuid,
        dispatch_json: String,
    },
    PromoteDueEscalations {
        tenant_id: Uuid,
        now_epoch_millis: i64,
        limit: i64,
    },
    ClaimDueNotifications {
        tenant_id: Uuid,
        delivery_permitted: bool,
        now_epoch_millis: i64,
        limit: i64,
        lease_until: i64,
    },
    MarkNotificationSent {
        tenant_id: Uuid,
        id: String,
        attempt_count: i32,
        delivery_id: String,
        now_epoch_millis: i64,
    },
    MarkNotificationFailure {
        tenant_id: Uuid,
        id: String,
        attempt_count: i32,
        detail: String,
        retryable: bool,
        retry_at: i64,
        now_epoch_millis: i64,
    },
    ReplayNotificationDeadLetter {
        tenant_id: Uuid,
        alert_id: String,
        id: String,
        now_epoch_millis: i64,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_lease_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    leases: Option<Vec<LeaseView>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sample_data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LeaseView {
    lease_id: String,
    device_id: String,
    expires_at: i64,
}

impl Response {
    fn ok() -> Self {
        Self {
            ok: true,
            error: None,
            revision: None,
            snapshot_json: None,
            lease_id: None,
            expires_at: None,
            active_revision: None,
            active: None,
            active_lease_count: None,
            leases: None,
            latency_ms: None,
            sample_data: None,
            status: None,
            data: None,
        }
    }

    fn error(error: &'static str) -> Self {
        Self {
            ok: false,
            error: Some(error),
            revision: None,
            snapshot_json: None,
            lease_id: None,
            expires_at: None,
            active_revision: None,
            active: None,
            active_lease_count: None,
            leases: None,
            latency_ms: None,
            sample_data: None,
            status: None,
            data: None,
        }
    }
}

#[derive(Clone)]
struct App {
    config: Arc<Config>,
    pool: PgPool,
    active_revision: Arc<RwLock<Option<String>>>,
    // 暂存版本只包含非敏感元数据。worker 在 stage_worker_snapshot 后、激活前可能读取候选；
    // 含凭据的 YAML 每次读取时重新生成，永不持久化。
    worker_revision: Arc<RwLock<Option<String>>>,
    leases: Arc<RwLock<HashMap<String, CredentialLease>>>,
    credential_key: Arc<[u8; CREDENTIAL_KEY_BYTES]>,
    probe_rate_limit: Arc<Mutex<ProbeRateLimiter>>,
    probe_slots: Arc<Semaphore>,
    /// FIX-12：已消费 nonce → 其 `exp`。每次校验顺带清理过期项，
    /// 故映射大小与并发控制请求数成正比，不会无界增长。
    used_nonces: Arc<Mutex<HashMap<String, i64>>>,
}

#[derive(Default)]
struct ProbeRateLimiter {
    last_started: HashMap<String, Instant>,
}

impl ProbeRateLimiter {
    fn accept(&mut self, device_id: &str, now: Instant) -> bool {
        self.last_started
            .retain(|_, last| now.saturating_duration_since(*last) < PROBE_DEVICE_COOLDOWN);
        if self
            .last_started
            .get(device_id)
            .is_some_and(|last| now.saturating_duration_since(*last) < PROBE_DEVICE_COOLDOWN)
        {
            return false;
        }
        self.last_started.insert(device_id.to_string(), now);
        true
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let config_path = std::env::var("SNMP_EXECUTOR_CONFIG")
        .unwrap_or_else(|_| "./Plugins/snmpWatcher/config/executor.json".to_string());
    let config: Config = serde_json::from_slice(&tokio::fs::read(&config_path).await?)
        .with_context(|| format!("读取 SNMP 执行面配置失败：{config_path}"))?;
    validate_config(&config)?;
    let credential_key = Arc::new(load_credential_key(&config.credential_key_path)?);
    let pool = adms_rdaemon::infrastructure::database::connect_executor_pool(
        &config.database.url,
        "adms_snmp",
        "adms_snmp_app",
        8,
    )
    .await?;
    sqlx::query("SELECT 1")
        .execute(&pool)
        .await
        .context("adms_snmp 数据库不可用")?;
    ensure_bootstrap_snapshot(&pool).await?;
    let active_revision = load_active_revision(&pool).await?;
    let worker_revision = active_revision.clone();
    let leases = load_active_leases(&pool).await?;
    serve(App {
        config: Arc::new(config),
        pool,
        active_revision: Arc::new(RwLock::new(active_revision)),
        worker_revision: Arc::new(RwLock::new(worker_revision)),
        leases: Arc::new(RwLock::new(leases)),
        credential_key,
        probe_rate_limit: Arc::new(Mutex::new(ProbeRateLimiter::default())),
        probe_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES)),
        used_nonces: Arc::new(Mutex::new(HashMap::new())),
    })
    .await
}

async fn load_active_revision(pool: &PgPool) -> anyhow::Result<Option<String>> {
    sqlx::query_scalar("SELECT revision FROM snmp_config_snapshot WHERE is_active = TRUE")
        .fetch_optional(pool)
        .await
        .context("读取 SNMP 活动快照失败")
}

async fn load_active_leases(pool: &PgPool) -> anyhow::Result<HashMap<String, CredentialLease>> {
    let now = now_ms();
    let rows = sqlx::query_as::<_, (String, String, String, String, i64)>(
        "SELECT lease_id, device_id, credential_ref, revision, expires_at FROM snmp_credential_lease WHERE revoked_at IS NULL AND expires_at > $1",
    )
    .bind(now)
    .fetch_all(pool)
    .await
    .context("加载 SNMP 凭据租约失败")?;
    Ok(rows
        .into_iter()
        .map(
            |(lease_id, device_id, _credential_ref, revision, expires_at)| {
                (
                    lease_id.clone(),
                    CredentialLease {
                        lease_id,
                        device_id,
                        revision,
                        expires_at,
                    },
                )
            },
        )
        .collect())
}

fn validate_config(config: &Config) -> anyhow::Result<()> {
    if config.server.socket_path != EXPECTED_SOCKET_PATH {
        bail!("SNMP 执行面必须使用受管 Unix socket 路径");
    }
    if config.database.url.trim().is_empty() || config.database.url.len() > 2048 {
        bail!("SNMP 执行面数据库连接配置无效");
    }
    if config.credential_key_path.trim().is_empty()
        || config.credential_key_path.len() > 1024
        || !Path::new(&config.credential_key_path).is_absolute()
    {
        bail!("SNMP 凭据主密钥路径无效");
    }
    Ok(())
}

fn load_credential_key(path: &str) -> anyhow::Result<[u8; CREDENTIAL_KEY_BYTES]> {
    let metadata = std::fs::symlink_metadata(path).context("读取 SNMP 凭据主密钥元数据失败")?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        bail!("SNMP 凭据主密钥必须是普通文件");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("SNMP 凭据主密钥权限必须禁止组和其他用户访问");
        }
    }
    let encoded = std::fs::read_to_string(path).context("读取 SNMP 凭据主密钥失败")?;
    let encoded = encoded.trim();
    if encoded.len() != CREDENTIAL_KEY_BYTES * 2 {
        bail!("SNMP 凭据主密钥长度无效");
    }
    let mut key = [0_u8; CREDENTIAL_KEY_BYTES];
    for (index, output) in key.iter_mut().enumerate() {
        let offset = index * 2;
        *output = u8::from_str_radix(&encoded[offset..offset + 2], 16)
            .context("SNMP 凭据主密钥编码无效")?;
    }
    Ok(key)
}

async fn serve(app: App) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let path = Path::new(&app.config.server.socket_path);
        if path.exists() {
            let metadata = std::fs::symlink_metadata(path)?;
            if !metadata.file_type().is_socket() {
                bail!("SNMP 执行面 socket 路径不是 Unix socket");
            }
            tokio::fs::remove_file(path).await?;
        }
        let parent = path.parent().ok_or_else(|| anyhow!("socket 缺少父目录"))?;
        tokio::fs::create_dir_all(parent).await?;
        let gid = resolve_group_gid(CONTROL_GROUP)?;
        assign_group(parent, gid)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750))?;
        let listener = UnixListener::bind(path)?;
        assign_group(path, gid)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        tracing::info!(socket_path = %path.display(), "SNMP 执行面控制 socket 已就绪");
        loop {
            let (stream, _) = listener.accept().await?;
            let app = app.clone();
            tokio::spawn(async move {
                if let Err(error) = handle_connection(app, stream).await {
                    tracing::warn!(error_kind = "snmp_executor", "控制请求失败：{error}");
                }
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = app;
        bail!("SNMP 执行面仅支持 Unix 主机");
    }
}

/// 已签名的控制请求信封（FIX-12 第 2 步）。
///
/// 线路格式：
/// `{"requestId":…,"nonce":…,"iat":…,"exp":…,"signature":…,"request":{"action":…,…}}`
///
/// 对原始请求字段验签；默认值和可选字段仅在验签通过后按业务类型解析。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignedRequest {
    request_id: String,
    nonce: String,
    iat: i64,
    exp: i64,
    signature: String,
    request: serde_json::Value,
}

/// 校验时间窗、HMAC 签名与 nonce 唯一性。**任何一项不满足都拒绝**，无降级路径。
///
/// 顺序有意如此：先做廉价的时间窗与长度检查，再算 HMAC，最后才取锁记录 nonce——
/// 畸形请求不会触碰共享状态。
async fn verify_signed_request(
    app: &App,
    signed: &SignedRequest,
    caller: &str,
) -> anyhow::Result<()> {
    let now = now_ms() / 1000;
    if signed.request_id.len() < 8
        || signed.request_id.len() > 128
        || !signed
            .request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        || signed.nonce.len() < 16
        || signed.nonce.len() > 128
        || signed.exp <= signed.iat
        || signed.exp <= now
        || signed.exp - signed.iat > MAX_CLOCK_SKEW_SECONDS
        || signed.iat > now + MAX_CLOCK_SKEW_SECONDS
    {
        bail!("SNMP 执行面请求时间窗非法");
    }
    let secret = app
        .config
        .security
        .caller_secrets
        .get(caller)
        .ok_or_else(|| anyhow!("SNMP 执行面调用方没有 HMAC 凭据"))?;
    verify_signature(signed, secret)?;
    let mut nonces = app.used_nonces.lock().await;
    nonces.retain(|_, expiry| *expiry > now);
    if nonces.contains_key(&signed.nonce) {
        bail!("SNMP 执行面 nonce 重放");
    }
    nonces.insert(signed.nonce.clone(), signed.exp);
    Ok(())
}

fn verify_signature(signed: &SignedRequest, secret: &str) -> anyhow::Result<()> {
    let mut unsigned = serde_json::to_value(signed)?;
    unsigned
        .as_object_mut()
        .ok_or_else(|| anyhow!("SNMP 信封不是对象"))?
        .remove("signature");
    // 必须用完全限定语法：本 crate 同时引入 `aes_gcm::aead::KeyInit`，
    // 它也为 `CoreWrapper<T>` 提供 `new_from_slice`，裸调用会触发 E0034 歧义。
    let mut mac = <HmacSha256 as hmac::Mac>::new_from_slice(secret.as_bytes())?;
    mac.update(&adms_rdaemon::ipc_signing::canonical_json_bytes(&unsigned)?);
    let provided = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signed.signature.as_bytes())
        .map_err(|_| anyhow!("SNMP 执行面签名编码非法"))?;
    mac.verify_slice(&provided)
        .map_err(|_| anyhow!("SNMP 执行面签名不匹配"))?;
    Ok(())
}

async fn handle_connection(app: App, stream: UnixStream) -> anyhow::Result<()> {
    #[cfg(unix)]
    let caller = resolve_caller(&stream)?;
    #[cfg(not(unix))]
    let caller = Caller::Control;
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader.take((MAX_LINE_BYTES + 1) as u64));
    let mut line = String::new();
    let size = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await??;
    if caller == Caller::Worker && line == "worker_snapshot\n" {
        write_worker_snapshot(&app, &mut writer).await?;
        writer.shutdown().await?;
        return Ok(());
    }
    let response = if size > MAX_LINE_BYTES || !line.ends_with('\n') {
        Response::error("invalid_request")
    } else {
        // FIX-12：验签先于任何业务分发。`peer_cred`（`resolve_caller`）仍是前置边界，
        // 签名是叠加的第二道防线，不是替代。
        match serde_json::from_str::<SignedRequest>(&line) {
            Ok(signed) => match verify_signed_request(&app, &signed, caller.caller_name()).await {
                Ok(()) => match serde_json::from_value(signed.request) {
                    Ok(request) => dispatch(&app, request, caller).await,
                    Err(_) => Response::error("invalid_request"),
                },
                Err(error) => {
                    tracing::warn!(error = %error, "SNMP 执行面拒绝未通过校验的请求");
                    Response::error("unauthorized")
                }
            },
            Err(_) => Response::error("invalid_request"),
        }
    };
    writer
        .write_all(serde_json::to_string(&response)?.as_bytes())
        .await?;
    writer.write_all(b"\n").await?;
    writer.shutdown().await?;
    Ok(())
}

async fn dispatch(app: &App, request: Request, caller: Caller) -> Response {
    if !request_allowed_for_caller(caller, &request) {
        return Response::error("unauthorized");
    }
    if let Some(error) = validate_authority_request(&request) {
        return Response::error(error);
    }
    match request {
        Request::Health => match sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&app.pool).await {
            Ok(_) => {
                let mut response = Response::ok();
                response.active_revision = app.active_revision.read().await.clone();
                response.active_lease_count = Some(active_lease_count(app).await);
                response
            }
            Err(_) => Response::error("database_unavailable"),
        },
        Request::PublishSnapshot { revision, snapshot_json, created_by } => {
            if !valid_token(&revision, 64) || snapshot_json.len() > MAX_SNAPSHOT_BYTES || serde_json::from_str::<serde_json::Value>(&snapshot_json).is_err() {
                return Response::error("invalid_snapshot");
            }
            let now = now_ms();
            let result = sqlx::query_scalar::<_, bool>(
                "SELECT api.publish_snmp_snapshot($1, $2::jsonb, $3, $4)",
            )
            .bind(&revision)
            .bind(&snapshot_json)
            .bind(now)
            .bind(created_by.as_deref())
            .fetch_one(&app.pool)
            .await;
            match result {
                Ok(true) => {
                    let mut response = Response::ok();
                    response.revision = Some(revision);
                    response
                }
                Ok(false) => Response::error("snapshot_exists"),
                Err(_) => Response::error("database_unavailable"),
            }
        }
        Request::ActivateSnapshot { revision } => {
            if !valid_token(&revision, 64) { return Response::error("invalid_snapshot"); }
            if !sqlx::query_scalar::<_, bool>("SELECT api.activate_snmp_snapshot($1)")
                .bind(&revision)
                .fetch_one(&app.pool)
                .await
                .unwrap_or(false)
            {
                return Response::error("snapshot_not_found");
            }
            *app.active_revision.write().await = Some(revision.clone());
            *app.worker_revision.write().await = Some(revision.clone());
            let mut response = Response::ok(); response.active_revision = Some(revision); response
        }
        Request::StageWorkerSnapshot {
            revision,
            snapshot_json,
        } => {
            if !valid_token(&revision, 64)
                || snapshot_json.is_empty()
                || snapshot_json.len() > MAX_SNAPSHOT_BYTES
                || snapshot_json.contains('\0')
            {
                return Response::error("invalid_snapshot");
            }
            match stage_worker_snapshot(app, &revision, &snapshot_json).await {
                Ok(()) => {
                    let mut response = Response::ok();
                    response.revision = Some(revision);
                    response
                }
                Err(error) => {
                    tracing::warn!(error_kind = "snmp_executor", "写入候选 worker 配置失败：{error}");
                    Response::error("runtime_config_unavailable")
                }
            }
        }
        Request::DiscardWorkerSnapshot { revision } => {
            if !valid_token(&revision, 64) {
                return Response::error("invalid_snapshot");
            }
            let active_revision = app.active_revision.read().await.clone();
            let mut worker_revision = app.worker_revision.write().await;
            if worker_revision.as_deref() != Some(revision.as_str()) {
                return Response::error("candidate_not_selected");
            }
            *worker_revision = active_revision;
            let mut response = Response::ok();
            response.active_revision = worker_revision.clone();
            response
        }
        Request::GetRunnerConfig => {
            authority_result(authority::get_runner_config(&app.pool).await)
        }
        Request::UpsertRunnerConfig { config_json } => {
            match serde_json::from_str::<authority::RunnerConfigWrite>(&config_json) {
                Ok(config) if config.is_valid() => {
                    authority_result(authority::upsert_runner_config(&app.pool, config).await)
                }
                _ => Response::error("invalid_runner_config"),
            }
        }
        Request::ListOidLibraries => {
            authority_result(authority::list_oid_libraries(&app.pool).await)
        }
        Request::GetOidLibrary { id } => {
            authority_result(authority::get_oid_library(&app.pool, &id).await)
        }
        Request::CreateOidLibrary { library_json } => {
            match serde_json::from_str::<authority::OidLibraryWrite>(&library_json) {
                Ok(library) if library.is_valid() => {
                    authority_result(authority::create_oid_library(&app.pool, library).await)
                }
                _ => Response::error("invalid_oid_library"),
            }
        }
        Request::GetOwnedObservation { tenant_id, device_id } => {
            authority_result(authority::owned_observation(&app.pool, tenant_id, &device_id).await)
        }
        Request::ListMonitorItems { device_id } => {
            authority_result(authority::list_monitor_items(&app.pool, &device_id).await)
        }
        Request::GetOwnedMonitoring { tenant_id, device_id } => {
            authority_result(authority::owned_monitoring(&app.pool, tenant_id, &device_id).await)
        }
        Request::ListEnabledDeviceTargets => {
            authority_result(authority::list_enabled_device_targets(&app.pool).await)
        }
        Request::SaveDeviceMonitoring {
            monitoring_json,
            community,
            auth_passphrase,
            priv_passphrase,
        } => {
            if community.as_deref().is_some_and(|value| {
                value.trim().is_empty() || value.len() > 255 || value.chars().any(char::is_control)
            }) || auth_passphrase.as_deref().is_some_and(|value| {
                value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control)
            }) || priv_passphrase.as_deref().is_some_and(|value| {
                value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control)
            })
            {
                return Response::error("invalid_credentials");
            }
            let config = match serde_json::from_str::<authority::DeviceMonitoringWrite>(
                &monitoring_json,
            ) {
                Ok(config) if config.is_valid() => config,
                _ => return Response::error("invalid_device_monitoring"),
            };
            let community_ciphertext = match community
                .as_deref()
                .map(|value| encrypt_credential(&app.credential_key, value))
                .transpose()
            {
                Ok(value) => value,
                Err(_) => return Response::error("credential_store_unavailable"),
            };
            let auth_ciphertext = match auth_passphrase
                .as_deref()
                .map(|value| encrypt_credential(&app.credential_key, value))
                .transpose()
            {
                Ok(value) => value,
                Err(_) => return Response::error("credential_store_unavailable"),
            };
            let priv_ciphertext = match priv_passphrase
                .as_deref()
                .map(|value| encrypt_credential(&app.credential_key, value))
                .transpose()
            {
                Ok(value) => value,
                Err(_) => return Response::error("credential_store_unavailable"),
            };
            match authority::save_device_monitoring(
                &app.pool,
                config,
                community_ciphertext,
                auth_ciphertext,
                priv_ciphertext,
            )
            .await
            {
                Ok(false) => Response::error("snmp_community_required"),
                Err(e) if e.is::<authority::MonitoringConflict>() => Response::error("snmp_monitoring_conflict"),
                result => authority_result(result),
            }
        }
        Request::DeleteDeviceAuthority {
            tenant_id, device_id, now_epoch_millis,
        } => {
            let mut leases = app.leases.write().await;
            match authority::delete_device_authority(&app.pool, tenant_id, &device_id, now_epoch_millis).await {
                Ok(deleted) => {
                    leases.retain(|_, lease| lease.device_id != device_id);
                    authority_result::<bool>(Ok(deleted))
                }
                Err(_) => Response::error("database_unavailable"),
            }
        }
        Request::GetSnapshot => match sqlx::query_as::<_, (String, String)>("SELECT revision, snapshot_json::text FROM snmp_config_snapshot WHERE is_active = TRUE LIMIT 1").fetch_optional(&app.pool).await {
            Ok(Some((revision, snapshot))) => { let mut response = Response::ok(); response.revision = Some(revision); response.snapshot_json = Some(snapshot); response }
            Ok(None) => Response::error("snapshot_not_found"),
            Err(_) => Response::error("database_unavailable"),
        },
        Request::IssueLease { device_id, credential_ref, revision, ttl_seconds } => {
            if !valid_token(&device_id, 64) || !valid_token(&credential_ref, 128) || !valid_token(&revision, 64) || !(1..=MAX_LEASE_TTL_SECONDS).contains(&ttl_seconds) { return Response::error("invalid_lease"); }
            // 删除与签发按同一顺序更新数据库和本进程缓存。
            let mut leases = app.leases.write().await;
            let lease_id = Uuid::new_v4().to_string(); let issued = now_ms(); let expires = issued.saturating_add(ttl_seconds.saturating_mul(1000));
            if sqlx::query_scalar::<_, bool>("SELECT api.issue_snmp_credential_lease($1, $2, $3, $4, $5, $6)").bind(&lease_id).bind(&device_id).bind(&credential_ref).bind(&revision).bind(issued).bind(expires).fetch_one(&app.pool).await.is_err() { return Response::error("database_unavailable"); }
            leases.insert(lease_id.clone(), CredentialLease { lease_id: lease_id.clone(), device_id, revision, expires_at: expires });
            let mut response = Response::ok(); response.lease_id = Some(lease_id); response.expires_at = Some(expires); response
        }
        Request::RenewLease { lease_id, ttl_seconds } => renew_lease(app, &lease_id, ttl_seconds).await,
        Request::RevokeLease { lease_id } => revoke_lease(app, &lease_id).await,
        Request::ListActiveLeases => {
            let active_revision = app.active_revision.read().await.clone();
            let now = now_ms();
            let mut response = Response::ok();
            response.active_revision = active_revision.clone();
            response.leases = Some(app.leases.read().await.values().filter(|lease| active_revision.as_deref() == Some(lease.revision.as_str()) && lease.expires_at > now).map(|lease| LeaseView { lease_id: lease.lease_id.clone(), device_id: lease.device_id.clone(), expires_at: lease.expires_at }).collect());
            response
        }
        Request::ValidateLease { lease_id, device_id } => validate_lease(app, &lease_id, &device_id).await,
        Request::Probe {
            device_id,
            oid,
            timeout_ms,
        } => probe(app, &device_id, &oid, timeout_ms).await,
        Request::AppendSample { sample_json } => append_json(app, "snmp_sample", &sample_json).await,
        Request::AppendTrap { trap_json } => append_json(app, "snmp_trap_event", &trap_json).await,
        Request::EvaluateAlerts { tenant_id, device_ids, now_epoch_millis } => {
            authority_result(authority::evaluate_alerts(&app.pool, tenant_id, &device_ids, now_epoch_millis).await)
        }
        Request::ListTriggerRules { tenant_id } => {
            authority_result(authority::list_trigger_rules(&app.pool, tenant_id).await)
        }
        Request::DiagnosisNodataRules { tenant_id, device_id, rule_id } => {
            authority_result(authority::diagnosis_nodata_rules(&app.pool, tenant_id, &device_id, rule_id.as_deref()).await)
        }
        Request::GetTriggerRule { tenant_id, id } => {
            authority_result(authority::get_trigger_rule(&app.pool, tenant_id, &id).await)
        }
        Request::SetSnmpTriggerRuleStatus { tenant_id, id, enabled, revision } => {
            authority_result(authority::set_snmp_trigger_rule_status(&app.pool, tenant_id, &id, enabled, revision).await)
        }
        Request::SealNodataResult { tenant_id, report_id, ticket_id } => {
            authority_result(authority::seal_nodata_result(&app.pool, tenant_id, report_id, ticket_id).await)
        }
        Request::ApplyDiagnosisNodata { change } => {
            authority_result(authority::apply_diagnosis_nodata(&app.pool, change).await)
        }
        Request::UpsertTriggerRule { tenant_id, rule_json } => {
            match serde_json::from_str::<authority::TriggerRuleWrite>(&rule_json) {
                Ok(rule) if rule.is_valid() => {
                    authority_result(authority::upsert_trigger_rule(&app.pool, tenant_id, rule).await)
                }
                Err(_) => Response::error("invalid_trigger_rule"),
                Ok(_) => Response::error("invalid_trigger_rule"),
            }
        }
        Request::DeleteTriggerRule { tenant_id, id, revision } => {
            authority_result(authority::delete_trigger_rule(&app.pool, tenant_id, &id, revision).await)
        }
        Request::ListActionRules { tenant_id } => {
            authority_result(authority::list_action_rules(&app.pool, tenant_id).await)
        }
        Request::GetActionRule { tenant_id, id } => {
            authority_result(authority::get_action_rule(&app.pool, tenant_id, &id).await)
        }
        Request::SetSnmpActionRuleStatus { tenant_id, id, enabled } => {
            authority_result(authority::set_snmp_action_rule_status(&app.pool, tenant_id, &id, enabled).await)
        }
        Request::UpsertActionRule { tenant_id, rule_json } => {
            match serde_json::from_str::<authority::ActionRuleWrite>(&rule_json) {
                Ok(rule) if rule.is_valid() => {
                    authority_result(authority::upsert_action_rule(&app.pool, tenant_id, rule).await)
                }
                Err(_) => Response::error("invalid_action_rule"),
                Ok(_) => Response::error("invalid_action_rule"),
            }
        }
        Request::DeleteActionRule { tenant_id, id } => {
            authority_result(authority::delete_action_rule(&app.pool, tenant_id, &id).await)
        }
        Request::ListActionDispatches { tenant_id, alert_id } => {
            authority_result(authority::list_action_dispatches(&app.pool, tenant_id, &alert_id).await)
        }
        Request::InsertActionDispatch { tenant_id, dispatch_json } => {
            match serde_json::from_str::<authority::ActionDispatchWrite>(&dispatch_json) {
                Ok(item) if item.is_valid() => {
                    authority_result(authority::insert_action_dispatch(&app.pool, tenant_id, item).await)
                }
                Err(_) => Response::error("invalid_action_dispatch"),
                Ok(_) => Response::error("invalid_action_dispatch"),
            }
        }
        Request::PromoteDueEscalations { tenant_id,
            now_epoch_millis,
            limit,
        } => authority_result(
            authority::promote_due_escalations(&app.pool, tenant_id, now_epoch_millis, limit).await,
        ),
        Request::ClaimDueNotifications { tenant_id, delivery_permitted,
            now_epoch_millis,
            limit,
            lease_until,
        } => authority_result(
            authority::claim_due_notifications(
                &app.pool, tenant_id, delivery_permitted,
                now_epoch_millis,
                limit,
                lease_until,
            )
            .await,
        ),
        Request::MarkNotificationSent { tenant_id,
            id,
            attempt_count,
            delivery_id,
            now_epoch_millis,
        } => authority_result(
            authority::mark_notification_sent(
                &app.pool, tenant_id,
                &id,
                attempt_count,
                &delivery_id,
                now_epoch_millis,
            )
            .await,
        ),
        Request::MarkNotificationFailure { tenant_id,
            id,
            attempt_count,
            detail,
            retryable,
            retry_at,
            now_epoch_millis,
        } => authority_result(
            authority::mark_notification_failure(
                &app.pool,
                tenant_id,
                authority::NotificationFailure {
                    id: &id,
                    attempt_count,
                    detail: &detail,
                    retryable,
                    retry_at,
                    now: now_epoch_millis,
                },
            )
            .await,
        ),
        Request::ReplayNotificationDeadLetter { tenant_id, alert_id,
            id,
            now_epoch_millis,
        } => authority_result(
            authority::replay_dead_letter(&app.pool, tenant_id, &alert_id, &id, now_epoch_millis).await,
        ),
    }
}

fn request_allowed_for_caller(caller: Caller, request: &Request) -> bool {
    caller == Caller::Control || matches!(request, Request::ValidateLease { .. })
}

fn validate_authority_request(request: &Request) -> Option<&'static str> {
    let valid_time = |value: i64| value >= 0;
    let valid_json = |value: &str| {
        !value.is_empty() && value.len() <= MAX_AUTHORITY_JSON_BYTES && !value.contains('\0')
    };
    match request {
        Request::UpsertRunnerConfig { config_json } if !valid_json(config_json) => {
            Some("invalid_runner_config")
        }
        Request::GetOidLibrary { id } if !valid_token(id, 64) => Some("invalid_oid_library"),
        Request::CreateOidLibrary { library_json } if !valid_json(library_json) => {
            Some("invalid_oid_library")
        }
        Request::DiagnosisNodataRules {
            device_id, rule_id, ..
        } if !valid_token(device_id, 64)
            || rule_id.as_deref().is_some_and(|id| !valid_token(id, 64)) =>
        {
            Some("invalid_trigger_rule")
        }
        Request::GetOwnedMonitoring { device_id, .. }
        | Request::GetOwnedObservation { device_id, .. }
        | Request::ListMonitorItems { device_id }
            if !valid_token(device_id, 64) =>
        {
            Some("invalid_device_monitoring")
        }
        Request::SaveDeviceMonitoring {
            monitoring_json, ..
        } if !valid_json(monitoring_json) => Some("invalid_device_monitoring"),
        Request::DeleteDeviceAuthority {
            device_id,
            now_epoch_millis,
            ..
        } if !valid_token(device_id, 64) || !valid_time(*now_epoch_millis) => {
            Some("invalid_device_delete")
        }
        Request::EvaluateAlerts {
            device_ids,
            now_epoch_millis,
            ..
        } if !valid_time(*now_epoch_millis)
            || device_ids.is_empty()
            || device_ids.len() > 64
            || device_ids.iter().any(|id| !valid_token(id, 64)) =>
        {
            Some("invalid_alert_evaluation")
        }
        Request::SetSnmpTriggerRuleStatus { id, .. }
        | Request::GetTriggerRule { id, .. }
        | Request::DeleteTriggerRule { id, .. }
            if !valid_token(id, 64) =>
        {
            Some("invalid_trigger_rule")
        }
        Request::UpsertTriggerRule { rule_json, .. } if !valid_json(rule_json) => {
            Some("invalid_trigger_rule")
        }
        Request::SetSnmpActionRuleStatus { id, .. }
        | Request::GetActionRule { id, .. }
        | Request::DeleteActionRule { id, .. }
            if !valid_token(id, 64) =>
        {
            Some("invalid_action_rule")
        }
        Request::UpsertActionRule { rule_json, .. } if !valid_json(rule_json) => {
            Some("invalid_action_rule")
        }
        Request::ListActionDispatches { alert_id, .. } if !valid_token(alert_id, 64) => {
            Some("invalid_action_dispatch")
        }
        Request::InsertActionDispatch { dispatch_json, .. } if !valid_json(dispatch_json) => {
            Some("invalid_action_dispatch")
        }
        Request::PromoteDueEscalations {
            now_epoch_millis,
            limit,
            ..
        } if !valid_time(*now_epoch_millis) || !(1..=MAX_AUTHORITY_BATCH_SIZE).contains(limit) => {
            Some("invalid_escalation_promotion")
        }
        Request::ClaimDueNotifications {
            now_epoch_millis,
            limit,
            lease_until,
            ..
        } if !valid_time(*now_epoch_millis)
            || !(1..=MAX_AUTHORITY_BATCH_SIZE).contains(limit)
            || *lease_until <= *now_epoch_millis
            || lease_until.saturating_sub(*now_epoch_millis) > MAX_NOTIFICATION_LEASE_MS =>
        {
            Some("invalid_notification_claim")
        }
        Request::MarkNotificationSent {
            id,
            attempt_count,
            delivery_id,
            now_epoch_millis,
            ..
        } if !valid_token(id, 64)
            || !(1..=MAX_NOTIFICATION_ATTEMPTS).contains(attempt_count)
            || !valid_bounded_text(delivery_id, 192)
            || !valid_time(*now_epoch_millis) =>
        {
            Some("invalid_notification_result")
        }
        Request::MarkNotificationFailure {
            id,
            attempt_count,
            detail,
            retry_at,
            now_epoch_millis,
            ..
        } if !valid_token(id, 64)
            || !(1..=MAX_NOTIFICATION_ATTEMPTS).contains(attempt_count)
            || !valid_bounded_text(detail, 1000)
            || !valid_time(*now_epoch_millis)
            || *retry_at < *now_epoch_millis =>
        {
            Some("invalid_notification_result")
        }
        Request::ReplayNotificationDeadLetter {
            id,
            alert_id,
            now_epoch_millis,
            ..
        } if !valid_token(id, 64)
            || !valid_token(alert_id, 64)
            || !valid_time(*now_epoch_millis) =>
        {
            Some("invalid_notification_replay")
        }
        _ => None,
    }
}

fn authority_result<T: Serialize>(result: anyhow::Result<T>) -> Response {
    match result.and_then(|value| serde_json::to_value(value).map_err(Into::into)) {
        Ok(data) => {
            let mut response = Response::ok();
            response.data = Some(data);
            response
        }
        Err(error) => {
            tracing::warn!(error_kind = "snmp_authority", "SNMP 权威操作失败：{error}");
            Response::error("authority_unavailable")
        }
    }
}

async fn renew_lease(app: &App, lease_id: &str, ttl_seconds: i64) -> Response {
    if !valid_token(lease_id, 64) || !(1..=MAX_LEASE_TTL_SECONDS).contains(&ttl_seconds) {
        return Response::error("invalid_lease");
    }
    let now = now_ms();
    let expires_at = now.saturating_add(ttl_seconds.saturating_mul(1000));
    let active_revision = app.active_revision.read().await.clone();
    let Some(lease) = app.leases.read().await.get(lease_id).cloned() else {
        return Response::error("lease_not_active");
    };
    if lease.expires_at <= now || active_revision.as_deref() != Some(lease.revision.as_str()) {
        return Response::error("lease_not_active");
    }
    let result =
        sqlx::query_scalar::<_, bool>("SELECT api.renew_snmp_credential_lease($1, $2, $3, $4)")
            .bind(lease_id)
            .bind(&lease.revision)
            .bind(now)
            .bind(expires_at)
            .fetch_one(&app.pool)
            .await;
    if !matches!(result, Ok(true)) {
        return Response::error("lease_not_active");
    }
    if let Some(lease) = app.leases.write().await.get_mut(lease_id) {
        lease.expires_at = expires_at;
    }
    let mut response = Response::ok();
    response.lease_id = Some(lease_id.to_string());
    response.expires_at = Some(expires_at);
    response
}

async fn revoke_lease(app: &App, lease_id: &str) -> Response {
    if !valid_token(lease_id, 64) {
        return Response::error("invalid_lease");
    }
    match sqlx::query_scalar::<_, bool>("SELECT api.revoke_snmp_credential_lease($1, $2)")
        .bind(lease_id)
        .bind(now_ms())
        .fetch_one(&app.pool)
        .await
    {
        Ok(true) => {
            app.leases.write().await.remove(lease_id);
            Response::ok()
        }
        Ok(false) => Response::error("lease_not_active"),
        Err(_) => Response::error("database_unavailable"),
    }
}

async fn validate_lease(app: &App, lease_id: &str, device_id: &str) -> Response {
    if !valid_token(lease_id, 64) || !valid_token(device_id, 64) {
        return Response::error("invalid_lease");
    }
    let now = now_ms();
    let active_revision = app.active_revision.read().await.clone();
    let lease = app.leases.read().await.get(lease_id).cloned();
    let Some(lease) = lease else {
        return Response::error("lease_not_active");
    };
    if lease.device_id != device_id
        || lease.expires_at <= now
        || active_revision.as_deref() != Some(lease.revision.as_str())
    {
        return Response::error("lease_not_active");
    }
    let mut response = Response::ok();
    response.active = Some(true);
    response.lease_id = Some(lease.lease_id);
    response.expires_at = Some(lease.expires_at);
    response.active_revision = active_revision;
    response
}

#[derive(Debug, PartialEq, Eq)]
struct ProbeTarget {
    lease_id: String,
}

async fn probe(app: &App, device_id: &str, oid: &str, timeout_ms: i32) -> Response {
    let Some(oid) = normalize_probe_oid(oid) else {
        return Response::error("invalid_probe");
    };
    if !valid_token(device_id, 64)
        || !(MIN_PROBE_TIMEOUT_MS..=MAX_PROBE_TIMEOUT_MS).contains(&timeout_ms)
    {
        return Response::error("invalid_probe");
    }
    let _slot = match app.probe_slots.clone().try_acquire_owned() {
        Ok(slot) => slot,
        Err(_) => return Response::error("probe_busy"),
    };

    // 持有 revision 读锁直至 Worker 完成，防止一次 probe 跨越活动快照切换。
    let active_revision = app.active_revision.read().await;
    let Some(revision) = active_revision.as_deref() else {
        return Response::error("snapshot_not_found");
    };
    let snapshot_json = match sqlx::query_scalar::<_, String>(
        "SELECT worker_snapshot_json::text FROM snmp_config_snapshot WHERE revision = $1 AND is_active = TRUE AND worker_snapshot_json IS NOT NULL LIMIT 1",
    )
    .bind(revision)
    .fetch_optional(&app.pool)
    .await
    {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => return Response::error("snapshot_not_found"),
        Err(_) => return Response::error("database_unavailable"),
    };
    let target = match resolve_probe_target(&snapshot_json, revision, device_id, &oid) {
        Ok(target) => target,
        Err(error) => return Response::error(error),
    };
    let now = now_ms();
    let lease = app.leases.read().await.get(&target.lease_id).cloned();
    if !probe_lease_is_active(lease.as_ref(), device_id, revision, now) {
        return Response::error("lease_not_active");
    }
    if !app
        .probe_rate_limit
        .lock()
        .await
        .accept(device_id, Instant::now())
    {
        return Response::error("probe_rate_limited");
    }

    let started = Instant::now();
    let worker = match call_worker_probe(device_id, &oid, timeout_ms).await {
        Ok(value) => value,
        Err(error) => return Response::error(error),
    };
    if worker.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        return Response::error("worker_response_invalid");
    }
    let status = match worker.get("status").and_then(serde_json::Value::as_str) {
        Some("ok") => "ok",
        Some("timeout") => "timeout",
        Some("unreachable") => "unreachable",
        Some("not_supported") => "not_supported",
        _ => return Response::error("worker_response_invalid"),
    };
    let mut sample = serde_json::Map::new();
    sample.insert("oid".to_string(), serde_json::Value::String(oid));
    for field in ["value", "type"] {
        if let Some(value) = worker.get(field).and_then(serde_json::Value::as_str) {
            sample.insert(
                field.to_string(),
                serde_json::Value::String(value.to_string()),
            );
        }
    }
    let mut response = Response::ok();
    response.status = Some(status);
    response.latency_ms = Some(started.elapsed().as_millis().min(i64::MAX as u128) as i64);
    response.sample_data = Some(serde_json::Value::Object(sample));
    response
}

fn probe_lease_is_active(
    lease: Option<&CredentialLease>,
    device_id: &str,
    revision: &str,
    now: i64,
) -> bool {
    lease.is_some_and(|lease| {
        lease.device_id == device_id && lease.revision == revision && lease.expires_at > now
    })
}

fn normalize_probe_oid(value: &str) -> Option<String> {
    let value = value.trim();
    if value.to_ascii_lowercase().starts_with("walk[") {
        return None;
    }
    let bare = value
        .strip_prefix("get[")
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(value);
    let value = bare.strip_prefix('.').unwrap_or(bare);
    if value.is_empty()
        || value.len() > 510
        || !value
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    Some(value.to_string())
}

fn resolve_probe_target(
    snapshot_json: &str,
    revision: &str,
    device_id: &str,
    oid: &str,
) -> Result<ProbeTarget, &'static str> {
    let snapshot: serde_json::Value =
        serde_json::from_str(snapshot_json).map_err(|_| "snapshot_invalid")?;
    let worker = snapshot
        .get("snmpWatcher")
        .and_then(serde_json::Value::as_object)
        .ok_or("snapshot_invalid")?;
    if worker
        .get("desiredRevision")
        .and_then(serde_json::Value::as_str)
        != Some(revision)
        || worker
            .get("api")
            .and_then(|value| value.get("socketPath"))
            .and_then(serde_json::Value::as_str)
            != Some(EXPECTED_WORKER_SOCKET_PATH)
    {
        return Err("snapshot_invalid");
    }
    let target = worker
        .get("targets")
        .and_then(serde_json::Value::as_array)
        .and_then(|targets| {
            targets.iter().find(|target| {
                target.get("deviceId").and_then(serde_json::Value::as_str) == Some(device_id)
                    && target.get("enabled").and_then(serde_json::Value::as_bool) == Some(true)
            })
        })
        .ok_or("probe_target_not_allowed")?;
    let allowed = target
        .get("items")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("enabled").and_then(serde_json::Value::as_bool) == Some(true)
                    && item
                        .get("snmpOid")
                        .and_then(serde_json::Value::as_str)
                        .and_then(normalize_probe_oid)
                        .as_deref()
                        == Some(oid)
            })
        });
    if !allowed {
        return Err("probe_oid_not_allowed");
    }
    let lease_id = target
        .get("credentialLeaseId")
        .and_then(serde_json::Value::as_str)
        .filter(|value| valid_token(value, 64))
        .ok_or("lease_not_active")?;
    Ok(ProbeTarget {
        lease_id: lease_id.to_string(),
    })
}

#[cfg(unix)]
async fn call_worker_probe(
    device_id: &str,
    oid: &str,
    timeout_ms: i32,
) -> Result<serde_json::Value, &'static str> {
    const MAX_PROBE_RESPONSE_BYTES: usize = 16 * 1024;

    let request = format!(
        "POST /probe?device_id={device_id}&oid={oid}&timeout_ms={timeout_ms} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    let exchange = async {
        let mut stream = UnixStream::connect(EXPECTED_WORKER_SOCKET_PATH)
            .await
            .map_err(|_| "worker_unavailable")?;
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|_| "worker_unavailable")?;
        let mut raw = Vec::new();
        stream
            .take((MAX_PROBE_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .await
            .map_err(|_| "worker_unavailable")?;
        if raw.len() > MAX_PROBE_RESPONSE_BYTES {
            return Err("worker_response_invalid");
        }
        let text = std::str::from_utf8(&raw).map_err(|_| "worker_response_invalid")?;
        let (headers, body) = text
            .split_once("\r\n\r\n")
            .ok_or("worker_response_invalid")?;
        let status = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or("worker_response_invalid")?;
        if !(200..300).contains(&status) {
            return Err(if status == 409 {
                "lease_not_active"
            } else {
                "worker_rejected_probe"
            });
        }
        serde_json::from_str(body).map_err(|_| "worker_response_invalid")
    };
    tokio::time::timeout(Duration::from_millis(timeout_ms as u64 + 1_000), exchange)
        .await
        .map_err(|_| "worker_unavailable")?
}

#[cfg(not(unix))]
async fn call_worker_probe(
    _device_id: &str,
    _oid: &str,
    _timeout_ms: i32,
) -> Result<serde_json::Value, &'static str> {
    Err("worker_unavailable")
}

async fn active_lease_count(app: &App) -> usize {
    let active_revision = app.active_revision.read().await.clone();
    let now = now_ms();
    app.leases
        .read()
        .await
        .values()
        .filter(|lease| {
            active_revision.as_deref() == Some(lease.revision.as_str()) && lease.expires_at > now
        })
        .count()
}

async fn append_json(app: &App, table: &str, payload: &str) -> Response {
    let value: serde_json::Value = match serde_json::from_str(payload) {
        Ok(value) if payload.len() <= MAX_SNAPSHOT_BYTES => value,
        _ => return Response::error("invalid_payload"),
    };
    let result = match table {
        "snmp_sample" => append_sample_value(&app.pool, &value, None).await,
        "snmp_trap_event" => append_trap_value(&app.pool, &value, payload).await,
        _ => return Response::error("invalid_payload"),
    };
    authority_result(result)
}

struct NormalizedSample {
    item_id: String,
    device_id: String,
    item_key: String,
    raw_value: Option<String>,
    mapped_value: Option<String>,
    state: String,
    error: Option<String>,
    checked_at: i64,
}

fn normalize_sample(
    value: &serde_json::Value,
    routed_item: Option<(&str, &str)>,
) -> Option<NormalizedSample> {
    let text = |name: &str| value.get(name).and_then(serde_json::Value::as_str);
    let raw = value.get("raw");
    let raw_text = |name: &str| {
        raw.and_then(|item| item.get(name))
            .and_then(serde_json::Value::as_str)
            .filter(|item| !item.is_empty())
            .map(ToString::to_string)
    };
    let item_id = routed_item
        .map(|(id, _)| id.to_string())
        .or_else(|| text("itemId").map(ToString::to_string))?;
    let item_key = routed_item
        .map(|(_, key)| key.to_string())
        .or_else(|| text("metric").map(ToString::to_string))?;
    let device_id = text("deviceId")?.to_string();
    let checked_at = text("time")
        .and_then(parse_iso8601_to_millis)
        .or_else(|| value.get("checkedAt").and_then(serde_json::Value::as_i64))
        .unwrap_or_else(now_ms);
    let sample = NormalizedSample {
        item_id,
        device_id,
        item_key,
        raw_value: raw_text("rawValue")
            .or_else(|| text("rawValue").map(ToString::to_string))
            .or_else(|| text("value").map(ToString::to_string)),
        mapped_value: raw_text("mappedValue")
            .or_else(|| text("mappedValue").map(ToString::to_string)),
        state: text("status")
            .or_else(|| text("state"))
            .unwrap_or("unknown")
            .to_string(),
        error: text("error").map(ToString::to_string),
        checked_at,
    };
    sample.is_valid().then_some(sample)
}

impl NormalizedSample {
    fn is_valid(&self) -> bool {
        valid_token(&self.item_id, 64)
            && valid_token(&self.device_id, 64)
            && valid_token(&self.item_key, 255)
            && matches!(
                self.state.as_str(),
                "ok" | "error" | "timeout" | "received" | "unknown"
            )
            && self
                .raw_value
                .as_deref()
                .is_none_or(|value| value.len() <= 4096 && !value.contains('\0'))
            && self
                .mapped_value
                .as_deref()
                .is_none_or(|value| value.len() <= 4096 && !value.contains('\0'))
            && self
                .error
                .as_deref()
                .is_none_or(|value| value.len() <= 1000 && !value.contains('\0'))
            && self.checked_at >= 0
    }
}

async fn append_sample_value(
    pool: &PgPool,
    value: &serde_json::Value,
    routed_item: Option<(&str, &str)>,
) -> anyhow::Result<bool> {
    let sample = normalize_sample(value, routed_item).context("SNMP 样本缺少权威字段")?;
    Ok(
        sqlx::query_scalar(
            "SELECT api.append_snmp_sample($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(sample.item_id)
        .bind(sample.device_id)
        .bind(sample.item_key)
        .bind(sample.raw_value)
        .bind(sample.mapped_value)
        .bind(sample.state)
        .bind(sample.error)
        .bind(sample.checked_at)
        .bind(now_ms())
        .fetch_one(pool)
        .await?,
    )
}

async fn append_trap_value(
    pool: &PgPool,
    value: &serde_json::Value,
    payload: &str,
) -> anyhow::Result<bool> {
    let source_host = value
        .get("host")
        .or_else(|| value.get("sourceHost"))
        .and_then(serde_json::Value::as_str)
        .context("SNMP Trap 缺少来源主机")?;
    sqlx::query("SELECT api.append_snmp_trap($1, $2, $3::jsonb, $4)")
        .bind(Uuid::new_v4().to_string())
        .bind(source_host)
        .bind(payload)
        .bind(now_ms())
        .execute(pool)
        .await?;

    let Some(device_id) = value.get("deviceId").and_then(serde_json::Value::as_str) else {
        return Ok(false);
    };
    let record = value
        .get("raw")
        .and_then(|raw| raw.get("rawValue"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or(payload);
    let items = sqlx::query_as::<_, (String, String, String)>(
        "SELECT id, item_key, snmp_oid FROM snmp_monitor_item \
         WHERE device_id = $1 AND enabled = TRUE ORDER BY created_at, id",
    )
    .bind(device_id)
    .fetch_all(pool)
    .await?;
    let Some((item_id, item_key)) = route_trap_item(&items, record) else {
        return Ok(false);
    };
    append_sample_value(pool, value, Some((&item_id, &item_key))).await
}

fn route_trap_item(items: &[(String, String, String)], record: &str) -> Option<(String, String)> {
    let mut fallback = None;
    for (id, key, oid) in items {
        if oid == "snmptrap.fallback" {
            fallback = fallback.or_else(|| Some((id.clone(), key.clone())));
            continue;
        }
        let Some(pattern) = oid
            .strip_prefix("snmptrap[")
            .and_then(|value| value.strip_suffix(']'))
        else {
            continue;
        };
        if regex::Regex::new(pattern).is_ok_and(|regex| regex.is_match(record)) {
            return Some((id.clone(), key.clone()));
        }
    }
    fallback
}

fn parse_iso8601_to_millis(value: &str) -> Option<i64> {
    let parsed =
        time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()?;
    i64::try_from(parsed.unix_timestamp_nanos() / 1_000_000).ok()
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
    !value.is_empty()
        && value.len() <= max
        && !value.contains('\0')
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
fn community_is_available(
    version: &str,
    submitted_community: Option<&str>,
    stored_community: Option<&str>,
) -> bool {
    version == "v3" || submitted_community.is_some() || stored_community.is_some()
}

fn encrypt_credential(key: &[u8; CREDENTIAL_KEY_BYTES], plaintext: &str) -> anyhow::Result<String> {
    let cipher_key = Key::<Aes256Gcm>::from_slice(key).to_owned();
    let cipher = Aes256Gcm::new(&cipher_key);
    let mut nonce_bytes = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_bytes())
        .map_err(|_| anyhow!("SNMP 凭据加密失败"))?;
    let mut encoded = nonce_bytes.to_vec();
    encoded.extend(ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(encoded))
}

fn decrypt_credential(key: &[u8; CREDENTIAL_KEY_BYTES], encoded: &str) -> anyhow::Result<String> {
    let encoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .context("SNMP 凭据密文编码无效")?;
    if encoded.len() <= 12 {
        bail!("SNMP 凭据密文长度无效");
    }
    let cipher_key = Key::<Aes256Gcm>::from_slice(key).to_owned();
    let cipher = Aes256Gcm::new(&cipher_key);
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&encoded[..12]), &encoded[12..])
        .map_err(|_| anyhow!("SNMP 凭据认证失败"))?;
    String::from_utf8(plaintext).context("SNMP 凭据不是 UTF-8")
}

async fn build_worker_config(
    app: &App,
    revision: &str,
    snapshot_json: &str,
) -> anyhow::Result<(String, String)> {
    let mut snapshot: serde_json::Value =
        serde_json::from_str(snapshot_json).context("SNMP worker 快照 JSON 无效")?;
    let root = snapshot
        .as_object_mut()
        .ok_or_else(|| anyhow!("SNMP worker 快照必须是对象"))?;
    let worker = root
        .get_mut("snmpWatcher")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| anyhow!("SNMP worker 快照缺少 snmpWatcher"))?;
    if worker
        .get("desiredRevision")
        .and_then(serde_json::Value::as_str)
        != Some(revision)
    {
        bail!("SNMP worker 快照版本不一致");
    }
    let targets = worker
        .get_mut("targets")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| anyhow!("SNMP worker 快照缺少 targets"))?;
    for target in targets {
        let target = target
            .as_object_mut()
            .ok_or_else(|| anyhow!("SNMP worker target 格式无效"))?;
        if target.contains_key("community")
            || target.contains_key("authPassphrase")
            || target.contains_key("privPassphrase")
        {
            bail!("SNMP worker 快照不得携带凭据明文");
        }
        let device_id = target
            .get("deviceId")
            .and_then(serde_json::Value::as_str)
            .filter(|value| valid_token(value, 64))
            .ok_or_else(|| anyhow!("SNMP worker target 缺少有效 deviceId"))?;
        let version = target
            .get("version")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("SNMP worker target 缺少 version"))?;
        if !matches!(version, "v1" | "v2c" | "v3") {
            bail!("SNMP worker target version 无效");
        }
        let credentials = sqlx::query_as::<_, (Option<String>, Option<String>, Option<String>)>(
            "SELECT encrypted_community, encrypted_auth_passphrase, encrypted_priv_passphrase FROM snmp_device_config WHERE device_id = $1",
        )
        .bind(device_id)
        .fetch_optional(&app.pool)
        .await?
        .ok_or_else(|| anyhow!("SNMP 凭据不存在"))?;
        let community = credentials
            .0
            .filter(|value| !value.is_empty())
            .map(|value| decrypt_credential(&app.credential_key, &value))
            .transpose()?;
        if matches!(version, "v1" | "v2c") && community.is_none() {
            bail!("SNMP v1/v2c community 未托管");
        }
        if let Some(community) = community {
            target.insert(
                "community".to_string(),
                serde_json::Value::String(community),
            );
        }
        if let Some(ciphertext) = credentials.1.filter(|value| !value.is_empty()) {
            target.insert(
                "authPassphrase".to_string(),
                serde_json::Value::String(decrypt_credential(&app.credential_key, &ciphertext)?),
            );
        }
        if let Some(ciphertext) = credentials.2.filter(|value| !value.is_empty()) {
            target.insert(
                "privPassphrase".to_string(),
                serde_json::Value::String(decrypt_credential(&app.credential_key, &ciphertext)?),
            );
        }
    }
    let worker_value = serde_json::Value::Object(worker.clone());
    let oid_profiles = root
        .remove("oidProfiles")
        .ok_or_else(|| anyhow!("SNMP worker 快照缺少 oidProfiles"))?;
    let plugin_yml = serde_yaml::to_string(&serde_json::json!({"snmpWatcher": worker_value}))?;
    let oid_profiles_yml = serde_yaml::to_string(&oid_profiles)?;
    Ok((plugin_yml, oid_profiles_yml))
}

async fn ensure_bootstrap_snapshot(pool: &PgPool) -> anyhow::Result<()> {
    let now = now_ms();
    serde_json::from_str::<serde_json::Value>(BOOTSTRAP_SNAPSHOT)
        .context("SNMP worker bootstrap 快照 JSON 无效")?;
    sqlx::query("SELECT api.ensure_snmp_bootstrap_snapshot($1, $2::jsonb, $3)")
        .bind(BOOTSTRAP_REVISION)
        .bind(BOOTSTRAP_SNAPSHOT)
        .bind(now)
        .execute(pool)
        .await
        .context("初始化 SNMP worker bootstrap 快照失败")?;
    Ok(())
}

async fn stage_worker_snapshot(
    app: &App,
    revision: &str,
    snapshot_json: &str,
) -> anyhow::Result<()> {
    // 暂存时先完整构建一次，使凭据缺失或 worker 数据格式错误在 reload 前阻断；明文结果
    // 随函数返回立即释放，worker reload 后再次从加密存储重建。
    let _ = build_worker_config(app, revision, snapshot_json).await?;
    let updated =
        sqlx::query_scalar::<_, bool>("SELECT api.stage_snmp_worker_snapshot($1, $2::jsonb)")
            .bind(revision)
            .bind(snapshot_json)
            .fetch_one(&app.pool)
            .await
            .context("保存 SNMP worker 候选快照失败")?;
    if !updated {
        bail!("SNMP worker 候选快照缺少对应控制快照");
    }
    *app.worker_revision.write().await = Some(revision.to_string());
    Ok(())
}

async fn write_worker_snapshot(
    app: &App,
    writer: &mut tokio::net::unix::OwnedWriteHalf,
) -> anyhow::Result<()> {
    let revision = match app.worker_revision.read().await.clone() {
        Some(revision) => Some(revision),
        None => app.active_revision.read().await.clone(),
    };
    let revision = revision.ok_or_else(|| anyhow!("SNMP worker 尚无可用快照"))?;
    let snapshot_json = sqlx::query_scalar::<_, String>(
        "SELECT worker_snapshot_json::text FROM snmp_config_snapshot WHERE revision = $1 AND worker_snapshot_json IS NOT NULL LIMIT 1",
    )
    .bind(&revision)
    .fetch_optional(&app.pool)
    .await?
    .ok_or_else(|| anyhow!("SNMP worker 快照不存在"))?;
    let (plugin_yml, oid_profiles_yml) =
        build_worker_config(app, &revision, &snapshot_json).await?;
    if plugin_yml.is_empty()
        || oid_profiles_yml.is_empty()
        || plugin_yml.len() > MAX_SNAPSHOT_BYTES
        || oid_profiles_yml.len() > MAX_SNAPSHOT_BYTES
        || !valid_token(&revision, 64)
    {
        bail!("SNMP worker 快照大小或版本无效");
    }
    let header = format!(
        "OK {revision} {} {}\n",
        plugin_yml.len(),
        oid_profiles_yml.len()
    );
    writer.write_all(header.as_bytes()).await?;
    writer.write_all(plugin_yml.as_bytes()).await?;
    writer.write_all(oid_profiles_yml.as_bytes()).await?;
    Ok(())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(unix)]
fn resolve_user_uid(username: &str) -> anyhow::Result<u32> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::ptr;
    let username = CString::new(username)?;
    let mut buffer = vec![0_u8; 16 * 1024];
    let mut passwd = MaybeUninit::<libc::passwd>::zeroed();
    let mut result = ptr::null_mut();
    let error = unsafe {
        libc::getpwnam_r(
            username.as_ptr(),
            passwd.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if error != 0 || result.is_null() {
        bail!("系统账户不存在")
    }
    Ok(unsafe { (*result).pw_uid })
}

#[cfg(unix)]
fn resolve_caller(stream: &UnixStream) -> anyhow::Result<Caller> {
    let peer_uid = stream.peer_cred()?.uid();
    if resolve_user_uid("adms-rdaemon").ok() == Some(peer_uid) {
        return Ok(Caller::Control);
    }
    if resolve_user_uid("adms-snmp").ok() == Some(peer_uid) {
        return Ok(Caller::Worker);
    }
    bail!("SNMP 执行面调用方身份不受信任")
}

#[cfg(unix)]
fn resolve_group_gid(group_name: &str) -> anyhow::Result<u32> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::ptr;
    let group_name = CString::new(group_name)?;
    let mut buffer = vec![0_u8; 16 * 1024];
    let mut group = MaybeUninit::<libc::group>::zeroed();
    let mut result = ptr::null_mut();
    let error = unsafe {
        libc::getgrnam_r(
            group_name.as_ptr(),
            group.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if error != 0 || result.is_null() {
        bail!("SNMP 控制组不存在")
    }
    Ok(unsafe { (*result).gr_gid })
}

#[cfg(unix)]
fn assign_group(path: &Path, gid: u32) -> anyhow::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes())?;
    if unsafe { libc::chown(path.as_ptr(), u32::MAX, gid) } != 0 {
        bail!("无法设置 SNMP socket 组")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_signature_covers_wire_fields_before_applying_request_defaults() {
        let request = serde_json::json!({"snapshot_json": "{}", "revision": "r1", "action": "publish_snapshot"});
        let payload =
            adms_rdaemon::ipc_signing::sign_canonical_envelope("test-key", &request).unwrap();
        let mut signed: SignedRequest = serde_json::from_slice(&payload).unwrap();
        verify_signature(&signed, "test-key").unwrap();
        assert!(matches!(
            serde_json::from_value(signed.request.clone()).unwrap(),
            Request::PublishSnapshot {
                created_by: None,
                ..
            }
        ));
        signed.request["revision"] = serde_json::json!("r2");
        assert!(verify_signature(&signed, "test-key").is_err());
    }

    #[test]
    fn credential_cipher_round_trips_without_plaintext_storage() {
        let key = [0x5a; CREDENTIAL_KEY_BYTES];
        let ciphertext = encrypt_credential(&key, "snmp-secret").expect("encrypt");
        assert!(!ciphertext.contains("snmp-secret"));
        assert_eq!(
            decrypt_credential(&key, &ciphertext).expect("decrypt"),
            "snmp-secret"
        );
    }

    #[test]
    fn credential_cipher_rejects_tampering() {
        let key = [0x33; CREDENTIAL_KEY_BYTES];
        let ciphertext = encrypt_credential(&key, "snmp-secret").expect("encrypt");
        let mut bytes = base64::engine::general_purpose::STANDARD
            .decode(ciphertext)
            .expect("base64");
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let tampered = base64::engine::general_purpose::STANDARD.encode(bytes);
        assert!(decrypt_credential(&key, &tampered).is_err());
    }

    #[test]
    fn v1_and_v2c_require_submitted_or_stored_community() {
        for version in ["v1", "v2c"] {
            assert!(!community_is_available(version, None, None));
            assert!(community_is_available(version, Some("submitted"), None));
            assert!(community_is_available(version, None, Some("encrypted")));
        }
        assert!(community_is_available("v3", None, None));
    }

    #[test]
    fn bootstrap_snapshot_is_valid_and_contains_empty_targets() {
        let snapshot: serde_json::Value =
            serde_json::from_str(BOOTSTRAP_SNAPSHOT).expect("bootstrap JSON");
        assert_eq!(
            snapshot["snmpWatcher"]["desiredRevision"],
            BOOTSTRAP_REVISION
        );
        assert!(
            snapshot["snmpWatcher"]["targets"]
                .as_array()
                .is_some_and(|targets| targets.is_empty())
        );
        assert!(snapshot["snmpWatcher"]["trap"].get("listenHost").is_none());
        assert!(snapshot["snmpWatcher"]["trap"].get("listenPort").is_none());
        assert!(snapshot["oidProfiles"]["profiles"]["default"]["sysDescr"].is_string());
    }

    fn probe_snapshot(revision: &str, oid: &str) -> String {
        serde_json::json!({
            "snmpWatcher": {
                "desiredRevision": revision,
                "api": {"socketPath": EXPECTED_WORKER_SOCKET_PATH},
                "targets": [{
                    "enabled": true,
                    "deviceId": "device-1",
                    "credentialLeaseId": "lease-1",
                    "items": [{"enabled": true, "snmpOid": oid}]
                }]
            }
        })
        .to_string()
    }

    #[test]
    fn probe_accepts_only_allowlisted_get_from_active_revision() {
        let snapshot = probe_snapshot("revision-1", "get[.1.3.6.1.2.1.1.1.0]");
        let target = resolve_probe_target(&snapshot, "revision-1", "device-1", "1.3.6.1.2.1.1.1.0")
            .expect("allowlisted GET");
        assert_eq!(target.lease_id, "lease-1");
        assert_eq!(
            resolve_probe_target(&snapshot, "stale-revision", "device-1", "1.3.6.1.2.1.1.1.0"),
            Err("snapshot_invalid")
        );
        assert_eq!(
            resolve_probe_target(&snapshot, "revision-1", "device-2", "1.3.6.1.2.1.1.1.0"),
            Err("probe_target_not_allowed")
        );
        assert_eq!(
            resolve_probe_target(&snapshot, "revision-1", "device-1", "1.3.6.1.2.1.1.2.0"),
            Err("probe_oid_not_allowed")
        );
    }

    #[test]
    fn probe_rejects_walk_and_malformed_oids() {
        assert_eq!(
            normalize_probe_oid("get[.1.3.6.1]"),
            Some("1.3.6.1".to_string())
        );
        assert_eq!(normalize_probe_oid(".1.3.6.1"), Some("1.3.6.1".to_string()));
        assert_eq!(normalize_probe_oid("walk[1.3.6.1]"), None);
        assert_eq!(normalize_probe_oid("1..3"), None);
        assert_eq!(normalize_probe_oid("public"), None);
    }

    #[test]
    fn probe_rate_limit_is_per_device_and_recovers_after_cooldown() {
        let mut limiter = ProbeRateLimiter::default();
        let started = Instant::now();
        assert!(limiter.accept("device-1", started));
        assert!(!limiter.accept("device-1", started + Duration::from_millis(999)));
        assert!(limiter.accept("device-2", started + Duration::from_millis(999)));
        assert!(limiter.accept("device-1", started + PROBE_DEVICE_COOLDOWN));
    }

    #[test]
    fn probe_concurrency_and_timeout_contracts_are_bounded() {
        assert_eq!(MIN_PROBE_TIMEOUT_MS, 100);
        assert_eq!(MAX_PROBE_TIMEOUT_MS, 5_000);
        let semaphore = Semaphore::new(MAX_CONCURRENT_PROBES);
        let permits = (0..MAX_CONCURRENT_PROBES)
            .map(|_| semaphore.try_acquire().expect("slot"))
            .collect::<Vec<_>>();
        assert!(semaphore.try_acquire().is_err());
        drop(permits);
        assert!(semaphore.try_acquire().is_ok());
    }

    #[test]
    fn probe_lease_must_match_device_revision_and_expiry() {
        let lease = CredentialLease {
            lease_id: "lease-1".to_string(),
            device_id: "device-1".to_string(),
            revision: "revision-1".to_string(),
            expires_at: 2_000,
        };
        assert!(probe_lease_is_active(
            Some(&lease),
            "device-1",
            "revision-1",
            1_999
        ));
        assert!(!probe_lease_is_active(
            Some(&lease),
            "device-2",
            "revision-1",
            1_999
        ));
        assert!(!probe_lease_is_active(
            Some(&lease),
            "device-1",
            "revision-2",
            1_999
        ));
        assert!(!probe_lease_is_active(
            Some(&lease),
            "device-1",
            "revision-1",
            2_000
        ));
        assert!(!probe_lease_is_active(
            None,
            "device-1",
            "revision-1",
            1_999
        ));
    }

    #[test]
    fn authority_ipc_rejects_unknown_fields_and_wrong_caller() {
        assert!(
            serde_json::from_str::<Request>(
                r#"{"action":"evaluate_alerts","nowEpochMillis":1,"unexpected":true}"#,
            )
            .is_err()
        );
        let evaluate = Request::EvaluateAlerts {
            tenant_id: Uuid::new_v4(),
            device_ids: vec!["device-1".into()],
            now_epoch_millis: 1,
        };
        assert!(request_allowed_for_caller(Caller::Control, &evaluate));
        assert!(!request_allowed_for_caller(Caller::Worker, &evaluate));
        assert!(request_allowed_for_caller(
            Caller::Worker,
            &Request::ValidateLease {
                lease_id: "lease-1".to_string(),
                device_id: "device-1".to_string(),
            }
        ));
    }

    #[test]
    fn evaluation_requires_a_bounded_device_batch() {
        let request = |device_ids| Request::EvaluateAlerts {
            tenant_id: Uuid::new_v4(),
            device_ids,
            now_epoch_millis: 1,
        };
        assert!(validate_authority_request(&request(Vec::new())).is_some());
        assert!(validate_authority_request(&request(vec![".invalid".into()])).is_some());
        let ids: Vec<_> = (0..65).map(|i| format!("device-{i}")).collect();
        assert!(validate_authority_request(&request(ids[..64].to_vec())).is_none());
        assert!(validate_authority_request(&request(ids)).is_some());
    }

    #[test]
    fn authority_ipc_rejects_invalid_ids_times_limits_and_notification_fields() {
        let invalid_id = "!".repeat(65);
        for request in [
            Request::GetTriggerRule {
                tenant_id: Uuid::new_v4(),
                id: invalid_id.clone(),
            },
            Request::DeleteTriggerRule {
                tenant_id: Uuid::new_v4(),
                id: invalid_id.clone(),
                revision: 1,
            },
            Request::GetActionRule {
                tenant_id: Uuid::new_v4(),
                id: invalid_id.clone(),
            },
            Request::DeleteActionRule {
                tenant_id: Uuid::new_v4(),
                id: invalid_id,
            },
        ] {
            assert!(validate_authority_request(&request).is_some());
        }
        assert!(
            validate_authority_request(&Request::DeleteDeviceAuthority {
                tenant_id: Uuid::new_v4(),
                device_id: ".device".to_string(),
                now_epoch_millis: 1,
            })
            .is_some()
        );
        assert!(
            validate_authority_request(&Request::DeleteDeviceAuthority {
                tenant_id: Uuid::new_v4(),
                device_id: "device-1".to_string(),
                now_epoch_millis: -1,
            })
            .is_some()
        );
        assert!(
            validate_authority_request(&Request::EvaluateAlerts {
                tenant_id: Uuid::new_v4(),
                device_ids: vec!["device-1".into()],
                now_epoch_millis: -1,
            })
            .is_some()
        );
        assert!(
            validate_authority_request(&Request::PromoteDueEscalations {
                tenant_id: Uuid::new_v4(),
                now_epoch_millis: 1,
                limit: 0,
            })
            .is_some()
        );
        assert!(
            validate_authority_request(&Request::ClaimDueNotifications {
                tenant_id: Uuid::new_v4(),
                delivery_permitted: true,
                now_epoch_millis: 1,
                limit: 1,
                lease_until: 1 + MAX_NOTIFICATION_LEASE_MS + 1,
            })
            .is_some()
        );
        assert!(
            validate_authority_request(&Request::MarkNotificationSent {
                tenant_id: Uuid::new_v4(),
                id: "dispatch-1".to_string(),
                attempt_count: 1,
                delivery_id: "bad\nvalue".to_string(),
                now_epoch_millis: 1,
            })
            .is_some()
        );
        assert!(
            validate_authority_request(&Request::MarkNotificationFailure {
                tenant_id: Uuid::new_v4(),
                id: "dispatch-1".to_string(),
                attempt_count: 1,
                detail: "失败".to_string(),
                retryable: true,
                retry_at: 9,
                now_epoch_millis: 10,
            })
            .is_some()
        );
    }

    #[test]
    fn poll_sample_normalization_is_bounded_and_requires_authority_identity() {
        let sample = serde_json::json!({
            "itemId": "item-1",
            "deviceId": "device-1",
            "metric": "cpu",
            "status": "ok",
            "time": "1970-01-01T00:00:02Z",
            "raw": {"rawValue": "42", "mappedValue": "42%"}
        });
        let normalized = normalize_sample(&sample, None).expect("合法轮询样本");
        assert_eq!(normalized.item_id, "item-1");
        assert_eq!(normalized.device_id, "device-1");
        assert_eq!(normalized.item_key, "cpu");
        assert_eq!(normalized.raw_value.as_deref(), Some("42"));
        assert_eq!(normalized.mapped_value.as_deref(), Some("42%"));
        assert_eq!(normalized.checked_at, 2_000);

        let missing_device = serde_json::json!({
            "itemId": "item-1",
            "metric": "cpu",
            "status": "ok"
        });
        assert!(normalize_sample(&missing_device, None).is_none());
        let missing_item = serde_json::json!({
            "deviceId": "device-1",
            "metric": "cpu",
            "status": "ok"
        });
        assert!(normalize_sample(&missing_item, None).is_none());
    }

    #[test]
    fn trap_routing_prefers_regex_then_fallback_and_overrides_untrusted_item() {
        let items = vec![
            (
                "item-fallback".to_string(),
                "trap.fallback".to_string(),
                "snmptrap.fallback".to_string(),
            ),
            (
                "item-link-down".to_string(),
                "trap.link-down".to_string(),
                r"snmptrap[linkDown]".to_string(),
            ),
        ];
        assert_eq!(
            route_trap_item(&items, r#"{"varbinds":["linkDown"]}"#),
            Some(("item-link-down".to_string(), "trap.link-down".to_string()))
        );
        assert_eq!(
            route_trap_item(&items, r#"{"varbinds":["coldStart"]}"#),
            Some(("item-fallback".to_string(), "trap.fallback".to_string()))
        );

        let trap = serde_json::json!({
            "itemId": "untrusted-item",
            "deviceId": "device-1",
            "metric": "trap",
            "status": "received",
            "checkedAt": 2_000,
            "raw": {"rawValue": "linkDown"}
        });
        let normalized = normalize_sample(&trap, Some(("item-link-down", "trap.link-down")))
            .expect("已路由 Trap 样本");
        assert_eq!(normalized.item_id, "item-link-down");
        assert_eq!(normalized.item_key, "trap.link-down");
    }
}
