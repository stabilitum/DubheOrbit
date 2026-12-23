//! StorageExecutor 加密分块与密文副本执行面。
//!
//! 该进程只接受受限 Unix socket 调用；它不读取 RDaemon 配置、不持有 KEK，也不做业务授权。
//! DEK 从 `start` 进入内存，在每个 chunk 写入前使用 AES-256-GCM 加密，操作结束或失败后从
//! 内存移除。数据库只保存对象、分块、策略和副本索引，不保存 DEK 或明文对象。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, anyhow, bail};
use base64::Engine;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;
use uuid::Uuid;

mod cleanup;
mod replication;

const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_NAMESPACE_BYTES: usize = 64;
const EXPECTED_SOCKET_PATH: &str = "/run/devicemanage/storage-executor/control.sock";
const STORAGE_CONTROL_GROUP: &str = "adms-storage-client";
/// 请求时间窗与 nonce 边界（FIX-12）。
///
/// 与 NotificationExecutor 逐字段一致：`exp - iat`、`iat` 相对当前时刻的偏移都不得超过该窗口；
/// nonce 长度 16–128；`request_id` 8–128 且仅允许 `[A-Za-z0-9._:-]`。
/// **刻意与既有执行面取同值**，避免同一部署内出现两套可重放窗口。
const MAX_CLOCK_SKEW_SECONDS: i64 = 30;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    server: ServerConfig,
    database: DatabaseConfig,
    storage: StorageConfig,
    /// FIX-12：按调用方注入的 HMAC 凭据。`deny_unknown_fields` 仍生效，故配置里多出任何
    /// 未声明字段都会在启动期失败——包括把 secret 写错位置。
    security: SecurityConfig,
}

/// 控制协议的调用方凭据。键为调用方身份（与 `PeerKind` 的解析结果对应），值为 HMAC 密钥。
///
/// 契约：**缺失即拒绝**——`verify_signed_request` 在找不到对应调用方凭据时直接报错，
/// 不退回"无签名放行"，避免配置遗漏被静默降级为无认证。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecurityConfig {
    caller_secrets: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServerConfig {
    socket_path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DatabaseConfig {
    url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StorageConfig {
    local_root: PathBuf,
    capability_ttl_seconds: u64,
    #[serde(default = "default_read_capability_ttl_seconds")]
    read_capability_ttl_seconds: u64,
    max_chunk_bytes: usize,
    #[serde(default = "default_worker_interval_seconds")]
    worker_interval_seconds: u64,
    #[serde(default = "default_job_lease_seconds")]
    job_lease_seconds: u64,
}

/// `Serialize` 是验签所必需：签名信封在复算 HMAC 前需要把 `request` 连同其它字段
/// 一起重新序列化，故 `Request: Deserialize` 之外还必须可序列化（E0277 级联要求）。
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Health,
    ListConfiguration,
    UpsertTarget {
        name: String,
        kind: String,
        endpoint: Option<String>,
        base_path: String,
        credential_ref: Option<String>,
        enabled: bool,
    },
    FormatReplica {
        policy: String,
        target: String,
    },
    UpsertPolicy {
        name: String,
        namespace: String,
        retention_days: Option<i32>,
        max_retries: i32,
        retry_base_seconds: i32,
        targets: Vec<PolicyTargetInput>,
    },
    Start {
        operation_id: String,
        namespace: String,
        #[serde(default)]
        profile: Option<String>,
        dek_base64: String,
        max_bytes: u64,
    },
    Append {
        capability: String,
        sequence: u64,
        data_base64: String,
    },
    OpenRawStream {
        capability: String,
    },
    AbortRaw {
        operation_id: String,
    },
    Renew {
        capability: String,
    },
    Finish {
        capability: String,
        state: FinishState,
    },
    GrantRead {
        operation_id: String,
        dek_base64: String,
    },
    GrantCommittedRead {
        operation_id: String,
        dek_base64: String,
    },
    GrantWorkerRead {
        operation_id: String,
        dek_base64: String,
    },
    InspectSealed {
        operation_id: String,
    },
    InspectRecordingState {
        operation_id: String,
    },
    SetExpiry {
        operation_id: String,
        expires_at_ms: i64,
    },
    HoldRecording {
        operation_id: String,
        until_ms: i64,
    },
    InspectRawChunk {
        operation_id: String,
        sequence: u64,
    },
    OpenRead {
        capability: String,
        sequence: u64,
    },
    OpenReadBatch {
        capability: String,
        sequence: u64,
        count: u8,
    },
    Delete {
        operation_id: String,
    },
}

/// `Serialize` 同样是验签的级联要求（`Request` 需可序列化 → 其字段类型也需可序列化）。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyTargetInput {
    target_name: String,
    required: bool,
    priority: i16,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum FinishState {
    Completed,
    Failed,
    Aborted,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plaintext_chunk_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunk_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_frame: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<ResponseData>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum ResponseData {
    ReadBatch {
        chunks: Vec<String>,
    },
    Formatted {
        queued: i64,
    },
    Configuration(ConfigurationView),
    Sealed {
        #[serde(rename = "finishedAtMs")]
        finished_at_ms: i64,
    },
    RawChunk {
        #[serde(rename = "sha256")]
        digest: String,
    },
    RecordingState {
        state: String,
        #[serde(rename = "capabilityExpiresAtMs")]
        capability_expires_at_ms: i64,
        #[serde(rename = "retentionExpiresAtMs")]
        retention_expires_at_ms: Option<i64>,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigurationView {
    targets: Vec<StorageTargetView>,
    policies: Vec<StoragePolicyView>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct StorageTargetView {
    name: String,
    kind: String,
    endpoint: Option<String>,
    base_path: String,
    credential_configured: bool,
    enabled: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StoragePolicyView {
    name: String,
    namespace: String,
    retention_days: Option<i32>,
    max_retries: i32,
    retry_base_seconds: i32,
    targets: Vec<StoragePolicyTargetView>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct StoragePolicyTargetView {
    policy_name: String,
    target_name: String,
    required: bool,
    priority: i16,
}

impl Response {
    fn ok() -> Self {
        Self {
            ok: true,
            error: None,
            capability: None,
            accepted_bytes: None,
            plaintext_chunk_base64: None,
            chunk_count: None,
            next_frame: None,
            data: None,
        }
    }

    fn error(error: &'static str) -> Self {
        Self {
            ok: false,
            error: Some(error),
            capability: None,
            accepted_bytes: None,
            plaintext_chunk_base64: None,
            chunk_count: None,
            next_frame: None,
            data: None,
        }
    }
}

#[derive(Debug)]
struct App {
    config: Config,
    pool: PgPool,
    deks: Mutex<HashMap<String, Vec<u8>>>,
    read_deks: Mutex<HashMap<String, ReadGrant>>,
    /// FIX-12：已消费 nonce → 其 `exp`。过期项在每次校验时顺带清理，
    /// 故映射大小与并发请求数成正比，不会无界增长。
    used_nonces: Mutex<HashMap<String, i64>>,
    raw_streams: Mutex<std::collections::HashSet<String>>,
}

#[derive(Debug, Clone)]
struct ReadGrant {
    operation_id: Uuid,
    dek: Vec<u8>,
    expires_at_ms: i64,
    reader: PeerKind,
    committed_only: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let config_path = std::env::var("STORAGE_EXECUTOR_CONFIG")
        .unwrap_or_else(|_| "./Plugins/storageExecutor/config/executor.json".to_string());
    let config: Config = serde_json::from_slice(&tokio::fs::read(&config_path).await?)
        .with_context(|| format!("读取 StorageExecutor 配置失败：{config_path}"))?;
    validate_config(&config)?;
    create_dir_all_private(&config.storage.local_root).await?;
    let pool = adms_rdaemon::infrastructure::database::connect_executor_pool(
        &config.database.url,
        "adms_storage",
        "adms_storage_app",
        5,
    )
    .await?;
    sqlx::query("SELECT 1")
        .execute(&pool)
        .await
        .context("StorageExecutor 数据库不可用")?;
    let app = Arc::new(App {
        config,
        pool,
        deks: Mutex::new(HashMap::new()),
        read_deks: Mutex::new(HashMap::new()),
        used_nonces: Mutex::new(HashMap::new()),
        raw_streams: Mutex::new(std::collections::HashSet::new()),
    });
    let worker_app = Arc::clone(&app);
    tokio::spawn(async move {
        replication::run(worker_app).await;
    });
    let cleanup_app = Arc::clone(&app);
    tokio::spawn(async move {
        cleanup::run(cleanup_app).await;
    });
    serve(app).await
}

fn validate_config(config: &Config) -> anyhow::Result<()> {
    if config.server.socket_path != EXPECTED_SOCKET_PATH {
        bail!("StorageExecutor 必须使用受管 Unix socket 路径");
    }
    if config.storage.capability_ttl_seconds == 0 || config.storage.capability_ttl_seconds > 3600 {
        bail!("StorageExecutor capability TTL 超出范围");
    }
    if !(60..=3600).contains(&config.storage.read_capability_ttl_seconds) {
        bail!("StorageExecutor 只读 capability TTL 超出范围");
    }
    if config.storage.max_chunk_bytes == 0 || config.storage.max_chunk_bytes > 1024 * 1024 {
        bail!("StorageExecutor chunk 大小超出范围");
    }
    if config.storage.worker_interval_seconds == 0 || config.storage.worker_interval_seconds > 300 {
        bail!("StorageExecutor worker 轮询间隔超出范围");
    }
    if config.storage.job_lease_seconds < 10 || config.storage.job_lease_seconds > 900 {
        bail!("StorageExecutor job 租约超出范围");
    }
    if config.storage.local_root.as_os_str().is_empty() || !config.storage.local_root.is_absolute()
    {
        bail!("StorageExecutor localRoot 必须是绝对路径");
    }
    Ok(())
}

fn parse_max_bytes(value: u64) -> Result<i64, &'static str> {
    if value == 0 || value > i64::MAX as u64 {
        return Err("invalid_limits");
    }
    Ok(value as i64)
}

async fn serve(app: Arc<App>) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let path = Path::new(&app.config.server.socket_path);
        if path.exists() {
            let metadata = std::fs::symlink_metadata(path)?;
            if !metadata.file_type().is_socket() {
                bail!("StorageExecutor socket 路径不是 Unix socket");
            }
            tokio::fs::remove_file(path).await?;
        }
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("StorageExecutor socket 缺少父目录"))?;
        tokio::fs::create_dir_all(parent).await?;
        let control_group_gid = resolve_group_gid(STORAGE_CONTROL_GROUP)?;
        assign_group(parent, control_group_gid)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750))?;
        let mode = std::fs::metadata(parent)?.permissions().mode() & 0o777;
        if mode & 0o027 != 0 {
            bail!("StorageExecutor socket 目录权限过宽");
        }
        let listener = UnixListener::bind(path)?;
        assign_group(path, control_group_gid)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        tracing::info!(socket_path = %path.display(), "StorageExecutor 控制 socket 已就绪");
        loop {
            let (stream, _) = listener.accept().await?;
            let app = Arc::clone(&app);
            tokio::spawn(async move {
                if let Err(error) = handle_connection(app, stream).await {
                    tracing::warn!(error_kind = "storage_executor", "控制请求失败：{error}");
                }
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = app;
        bail!("StorageExecutor 仅支持 Unix 主机");
    }
}

/// 已签名的控制请求信封（FIX-12）。
///
/// 线路格式：
/// `{"requestId":…,"nonce":…,"iat":…,"exp":…,"signature":…,"request":{"action":…,…}}`
///
/// 签名载荷 = **移除 `signature` 后的整个信封 JSON 序列化**，与 NotificationExecutor 同算法。
/// 两侧同属一个 Cargo 包、共用同一 `serde_json`，故字段顺序（结构体声明顺序）天然一致。
///
/// 必须**同时**派生 `Serialize`：验签时要把收到的信封重新序列化（移除 `signature` 后）
/// 才能复算 HMAC，只 derive `Deserialize` 会触发 E0277（`to_value` 要求 `Serialize`）。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignedRequest {
    request_id: String,
    nonce: String,
    iat: i64,
    exp: i64,
    signature: String,
    request: Request,
}

fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// 校验时间窗、HMAC 签名与 nonce 唯一性。**任何一项不满足都拒绝**，无降级路径。
///
/// 顺序有意如此：先做廉价的时间窗与长度检查，再算 HMAC，最后才取锁记录 nonce——
/// 这样畸形请求不会触碰共享状态。
async fn verify_signed_request(
    app: &App,
    signed: &SignedRequest,
    caller: &str,
) -> anyhow::Result<()> {
    let now = now_seconds();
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
        bail!("StorageExecutor 请求时间窗非法");
    }
    let secret = app
        .config
        .security
        .caller_secrets
        .get(caller)
        .ok_or_else(|| anyhow!("StorageExecutor 调用方没有 HMAC 凭据"))?;
    let mut unsigned = serde_json::to_value(signed)?;
    unsigned
        .as_object_mut()
        .ok_or_else(|| anyhow!("StorageExecutor 请求不是对象"))?
        .remove("signature");
    // 必须用完全限定语法：本 crate 同时引入了 `aes_gcm::aead::KeyInit`，它也为
    // `CoreWrapper<T>` 提供 `new_from_slice`，裸调用会触发 E0034 歧义（Pipeline #80）。
    let mut mac = <HmacSha256 as hmac::Mac>::new_from_slice(secret.as_bytes())?;
    mac.update(&serde_json::to_vec(&unsigned)?);
    let provided = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signed.signature.as_bytes())
        .map_err(|_| anyhow!("StorageExecutor 签名编码非法"))?;
    mac.verify_slice(&provided)
        .map_err(|_| anyhow!("StorageExecutor 签名不匹配"))?;
    let mut nonces = app.used_nonces.lock().await;
    nonces.retain(|_, expiry| *expiry > now);
    if nonces.contains_key(&signed.nonce) {
        bail!("StorageExecutor nonce 重放");
    }
    nonces.insert(signed.nonce.clone(), signed.exp);
    Ok(())
}

async fn handle_connection(app: Arc<App>, stream: UnixStream) -> anyhow::Result<()> {
    let peer_kind;
    #[cfg(unix)]
    {
        let peer = stream.peer_cred()?;
        peer_kind = if resolve_user_uid("adms-rdaemon").ok() == Some(peer.uid()) {
            PeerKind::RDaemon
        } else if resolve_user_uid("adms-gateway").ok() == Some(peer.uid()) {
            PeerKind::Gateway
        } else if resolve_user_uid("adms-recordings").ok() == Some(peer.uid()) {
            PeerKind::RecordingsManager
        } else {
            bail!("StorageExecutor 调用方身份不受信任");
        };
    }
    #[cfg(not(unix))]
    {
        peer_kind = PeerKind::Gateway;
    }
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    let size = tokio::time::timeout(
        Duration::from_secs(5),
        (&mut reader)
            .take((MAX_LINE_BYTES + 1) as u64)
            .read_line(&mut line),
    )
    .await??;
    let response = if size == 0 || size > MAX_LINE_BYTES || !line.ends_with('\n') {
        Response::error("invalid_request")
    } else {
        match serde_json::from_str::<SignedRequest>(&line) {
            Ok(signed) => {
                // FIX-12：验签先于任何业务分发。`peer_cred` 仍是前置边界（上面已拒绝未知 UID），
                // 签名是叠加的第二道防线，不是替代。
                match verify_signed_request(&app, &signed, peer_kind.caller_name()).await {
                    Ok(()) => {
                        if let Request::OpenRawStream { capability } = &signed.request {
                            return raw_stream(&app, peer_kind, capability, reader, writer).await;
                        }
                        dispatch(app, signed.request, peer_kind).await
                    }
                    Err(error) => {
                        tracing::warn!(error = %error, "StorageExecutor 拒绝未通过校验的请求");
                        Response::error("unauthorized")
                    }
                }
            }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerKind {
    RDaemon,
    Gateway,
    RecordingsManager,
}

impl PeerKind {
    /// 映射到 `security.callerSecrets` 的键。刻意用与 `preflight.sh` 一致的
    /// `adms-<role>` 形式，使配置文件与 socket 实际的 Unix 主体名可直接对照。
    fn caller_name(self) -> &'static str {
        match self {
            PeerKind::RDaemon => "adms-rdaemon",
            PeerKind::Gateway => "adms-gateway",
            PeerKind::RecordingsManager => "adms-recordings",
        }
    }
}

/// 头像使用共享 namespace；用户间隔离依靠主库对象句柄、DEK 和会话授权。
const AVATAR_NAMESPACE: &str = "avatar";

fn derived_namespace(namespace: &str) -> bool {
    matches!(
        namespace,
        "recording_preview"
            | "recording_export"
            | "recording_checkpoint"
            | "audit_command"
            | "audit_clipboard"
            | "audit_file_metadata"
    )
}

fn recording_namespace(namespace: &str) -> bool {
    matches!(namespace, "recording_raw" | "recording_context") || derived_namespace(namespace)
}

fn management_allowed(peer_kind: PeerKind) -> bool {
    matches!(peer_kind, PeerKind::RDaemon)
}

fn start_allowed(peer_kind: PeerKind, namespace: &str) -> bool {
    matches!(peer_kind, PeerKind::RDaemon)
        && (matches!(namespace, "site_logo" | AVATAR_NAMESPACE) || recording_namespace(namespace))
}

fn append_allowed(peer_kind: PeerKind, namespace: &str) -> bool {
    match peer_kind {
        PeerKind::Gateway => false,
        PeerKind::RDaemon => matches!(namespace, "site_logo" | AVATAR_NAMESPACE),
        PeerKind::RecordingsManager => recording_namespace(namespace),
    }
}

fn finish_allowed(peer_kind: PeerKind, namespace: &str, state: FinishState) -> bool {
    match peer_kind {
        PeerKind::Gateway => false,
        PeerKind::RecordingsManager => recording_namespace(namespace),
        PeerKind::RDaemon => {
            matches!(namespace, "site_logo")
                || namespace == AVATAR_NAMESPACE
                || (recording_namespace(namespace) && matches!(state, FinishState::Aborted))
        }
    }
}

fn grant_read_allowed(peer_kind: PeerKind, namespace: &str) -> bool {
    matches!(peer_kind, PeerKind::RDaemon)
        && (matches!(namespace, "site_logo" | AVATAR_NAMESPACE) || recording_namespace(namespace))
}

fn open_read_allowed(peer_kind: PeerKind, namespace: &str) -> bool {
    match peer_kind {
        PeerKind::Gateway => false,
        PeerKind::RDaemon => {
            matches!(namespace, "site_logo" | AVATAR_NAMESPACE) || derived_namespace(namespace)
        }
        PeerKind::RecordingsManager => recording_namespace(namespace),
    }
}

fn delete_allowed(peer_kind: PeerKind, namespace: &str) -> bool {
    matches!(peer_kind, PeerKind::RDaemon) && matches!(namespace, "site_logo" | AVATAR_NAMESPACE)
}

async fn dispatch(app: Arc<App>, request: Request, peer_kind: PeerKind) -> Response {
    match request {
        Request::OpenRawStream { .. } => Response::error("invalid_transport"),
        Request::AbortRaw { operation_id } => {
            if peer_kind != PeerKind::RDaemon {
                return Response::error("forbidden");
            }
            let Ok(operation) = Uuid::parse_str(&operation_id) else {
                return Response::error("invalid_operation_id");
            };
            let result = async {
                let mut transaction = app.pool.begin().await?;
                let row = sqlx::query_as::<_, (String, String)>(
                    "SELECT capability_hash,state FROM api.lock_storage_operation($1,FALSE) WHERE namespace='recording_raw'",
                ).bind(operation.to_string()).fetch_optional(&mut *transaction).await?;
                let Some((hash, state)) = row else { return Ok::<bool, sqlx::Error>(false); };
                if state == "OPEN" {
                    let aborted = sqlx::query_scalar::<_, bool>("SELECT api.finish_storage_operation($1,'ABORTED',NULL,NULL,$2)")
                        .bind(&hash).bind(now_ms()).fetch_one(&mut *transaction).await?;
                    if !aborted { return Ok(false); }
                }
                transaction.commit().await?;
                app.deks.lock().await.remove(&hash);
                Ok(true)
            }.await;
            if matches!(result, Ok(true)) {
                Response::ok()
            } else {
                Response::error("raw_abort_failed")
            }
        }
        Request::Health => match sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&app.pool)
            .await
        {
            Ok(_) => Response::ok(),
            Err(_) => Response::error("database_unavailable"),
        },
        Request::ListConfiguration => {
            if !management_allowed(peer_kind) {
                return Response::error("forbidden");
            }
            list_configuration(&app).await
        }
        Request::UpsertTarget {
            name,
            kind,
            endpoint,
            base_path,
            credential_ref,
            enabled,
        } => {
            if !management_allowed(peer_kind) {
                return Response::error("forbidden");
            }
            upsert_target(
                &app,
                &name,
                &kind,
                endpoint.as_deref(),
                &base_path,
                credential_ref.as_deref(),
                enabled,
            )
            .await
        }
        Request::FormatReplica { policy, target } => {
            if !management_allowed(peer_kind) {
                return Response::error("forbidden");
            }
            if !is_valid_name(&policy) || !is_valid_name(&target) {
                return Response::error("protected_replica");
            }
            match sqlx::query_scalar::<_, i64>("SELECT api.format_policy_replica($1,$2,$3)")
                .bind(policy)
                .bind(target)
                .bind(now_ms())
                .fetch_one(&app.pool)
                .await
            {
                Ok(queued) => {
                    let mut r = Response::ok();
                    r.data = Some(ResponseData::Formatted { queued });
                    r
                }
                Err(e) => storage_write_error(&e, "protected_replica"),
            }
        }
        Request::UpsertPolicy {
            name,
            namespace,
            retention_days,
            max_retries,
            retry_base_seconds,
            targets,
        } => {
            if !management_allowed(peer_kind) {
                return Response::error("forbidden");
            }
            upsert_policy(
                &app,
                &name,
                &namespace,
                retention_days,
                max_retries,
                retry_base_seconds,
                targets,
            )
            .await
        }
        Request::Start {
            operation_id,
            namespace,
            profile,
            dek_base64,
            max_bytes,
        } => {
            if !start_allowed(peer_kind, &namespace) {
                return Response::error("forbidden");
            }
            start(
                &app,
                &operation_id,
                &namespace,
                profile.as_deref(),
                &dek_base64,
                max_bytes,
            )
            .await
        }
        Request::Append {
            capability,
            sequence,
            data_base64,
        } => append(&app, peer_kind, &capability, sequence, &data_base64).await,
        Request::Renew { capability } => renew(&app, peer_kind, &capability).await,
        Request::Finish { capability, state } => finish(&app, peer_kind, &capability, state).await,
        Request::GrantRead {
            operation_id,
            dek_base64,
        } => grant_read(&app, peer_kind, &operation_id, &dek_base64, None).await,
        Request::GrantWorkerRead {
            operation_id,
            dek_base64,
        } => {
            grant_read(
                &app,
                peer_kind,
                &operation_id,
                &dek_base64,
                Some(PeerKind::RecordingsManager),
            )
            .await
        }
        Request::GrantCommittedRead {
            operation_id,
            dek_base64,
        } => grant_committed_read(&app, peer_kind, &operation_id, &dek_base64).await,
        Request::InspectSealed { operation_id } => {
            if peer_kind != PeerKind::RDaemon {
                return Response::error("forbidden");
            }
            let Ok(id) = Uuid::parse_str(&operation_id) else {
                return Response::error("invalid_operation_id");
            };
            match sqlx::query_as::<_, (i64, i64)>(
                "SELECT operation.expected_sequence, operation.finished_at_ms FROM storage_operations AS operation JOIN storage_objects AS object USING (operation_id) WHERE operation.operation_id = $1 AND operation.state = 'COMPLETED' AND object.state IN ('COMPLETED', 'PENDING_REPLICATION') AND NOT EXISTS (SELECT FROM storage_replicas lr WHERE lr.operation_id=$1 AND lr.target_name='local-encrypted' AND lr.state IN ('DELETING','DELETED','FAILED')) AND NOT EXISTS (SELECT 1 FROM storage_tombstones WHERE operation_id = $1) AND (object.retention_expires_at_ms IS NULL OR object.retention_expires_at_ms > $2)",
            ).bind(id).bind(now_ms()).fetch_optional(&app.pool).await {
                Ok(Some((count, finished))) => {
                    let mut response = Response::ok();
                    response.chunk_count = u64::try_from(count).ok();
                    response.data = Some(ResponseData::Sealed { finished_at_ms: finished });
                    response
                }
                Ok(None) => Response::error("object_not_sealed"),
                Err(_) => Response::error("database_unavailable"),
            }
        }
        Request::InspectRecordingState { operation_id } => {
            if peer_kind != PeerKind::RDaemon {
                return Response::error("forbidden");
            }
            let Ok(operation) = Uuid::parse_str(&operation_id) else {
                return Response::error("invalid_operation_id");
            };
            match sqlx::query_as::<_, (String,i64,Option<i64>)>(
                "SELECT operation.state,operation.expires_at_ms,object.retention_expires_at_ms FROM storage_operations AS operation JOIN storage_objects AS object USING(operation_id) WHERE operation.operation_id=$1 AND operation.namespace='recording_raw' AND NOT EXISTS(SELECT FROM storage_replicas WHERE operation_id=$1 AND target_name='local-encrypted' AND format_requested) AND NOT EXISTS(SELECT 1 FROM storage_tombstones WHERE operation_id=$1)"
            ).bind(operation).fetch_optional(&app.pool).await {
                Ok(Some((state,capability_expires_at_ms,retention_expires_at_ms))) => {
                    let mut response=Response::ok();
                    response.data=Some(ResponseData::RecordingState { state,capability_expires_at_ms,retention_expires_at_ms });
                    response
                }
                Ok(None) => Response::error("object_not_found"),
                Err(_) => Response::error("database_unavailable"),
            }
        }
        Request::HoldRecording {
            operation_id,
            until_ms,
        } => {
            if peer_kind != PeerKind::RDaemon {
                return Response::error("forbidden");
            }
            let Ok(operation) = Uuid::parse_str(&operation_id) else {
                return Response::error("invalid_operation_id");
            };
            match sqlx::query_scalar::<_, bool>("SELECT api.hold_recording_raw($1,$2,$3)")
                .bind(operation)
                .bind(until_ms)
                .bind(now_ms())
                .fetch_one(&app.pool)
                .await
            {
                Ok(true) => Response::ok(),
                Ok(false) => Response::error("object_expired_or_deleted"),
                Err(_) => Response::error("database_unavailable"),
            }
        }
        Request::SetExpiry {
            operation_id,
            expires_at_ms,
        } => {
            if peer_kind != PeerKind::RDaemon {
                return Response::error("forbidden");
            }
            let Ok(operation) = Uuid::parse_str(&operation_id) else {
                return Response::error("invalid_operation_id");
            };
            match sqlx::query_scalar::<_, bool>("SELECT api.recording_object_expiry($1,$2,$3)")
                .bind(operation)
                .bind(expires_at_ms)
                .bind(now_ms())
                .fetch_one(&app.pool)
                .await
            {
                Ok(true) => Response::ok(),
                Ok(false) => Response::error("object_expired_or_deleted"),
                Err(_) => Response::error("database_unavailable"),
            }
        }
        Request::InspectRawChunk {
            operation_id,
            sequence,
        } => {
            if peer_kind != PeerKind::RDaemon {
                return Response::error("forbidden");
            }
            let Ok(operation) = Uuid::parse_str(&operation_id) else {
                return Response::error("invalid_operation_id");
            };
            let Ok(sequence) = i64::try_from(sequence) else {
                return Response::error("invalid_sequence");
            };
            match sqlx::query_as::<_, (i64,String)>("SELECT watermark.next_frame, watermark.plaintext_sha256 FROM recording_raw_watermarks AS watermark JOIN storage_objects AS object USING(operation_id) WHERE watermark.operation_id=$1 AND watermark.sequence=$2 AND object.state<>'DELETED' AND (object.retention_expires_at_ms IS NULL OR object.retention_expires_at_ms>$3)")
                .bind(operation).bind(sequence).bind(now_ms()).fetch_optional(&app.pool).await {
                Ok(Some((next,digest))) => { let mut response=Response::ok(); response.next_frame=u64::try_from(next).ok(); response.data=Some(ResponseData::RawChunk {digest}); response }
                Ok(None) => Response::error("source_unavailable"),
                Err(_) => Response::error("database_unavailable"),
            }
        }
        Request::OpenRead {
            capability,
            sequence,
        } => open_read(&app, peer_kind, &capability, sequence).await,
        Request::OpenReadBatch {
            capability,
            sequence,
            count,
        } => {
            if !read_batch_allowed(peer_kind, sequence, count) {
                return Response::error("invalid_batch");
            }
            let mut chunks = Vec::new();
            let mut encoded_bytes = 0;
            for offset in 0..u64::from(count) {
                let Some(index) = sequence.checked_add(offset) else {
                    return Response::error("invalid_batch");
                };
                let response = open_read(&app, peer_kind, &capability, index).await;
                if !response.ok {
                    return response;
                }
                let Some(chunk) = response.plaintext_chunk_base64 else {
                    return Response::error("invalid_batch");
                };
                // 每次最多 1 MiB 原文的 Base64，响应仍低于 2 MiB IPC 上限。
                if encoded_bytes + chunk.len() > 1_398_104 {
                    if chunks.is_empty() {
                        return Response::error("chunk_too_large");
                    }
                    break;
                }
                encoded_bytes += chunk.len();
                chunks.push(chunk);
            }
            let mut response = Response::ok();
            response.data = Some(ResponseData::ReadBatch { chunks });
            response
        }
        Request::Delete { operation_id } => delete(&app, peer_kind, &operation_id).await,
    }
}

#[derive(Debug, sqlx::FromRow)]
struct StoragePolicyRow {
    name: String,
    namespace: String,
    retention_days: Option<i32>,
    max_retries: i32,
    retry_base_seconds: i32,
}

async fn list_configuration(app: &App) -> Response {
    let targets = match sqlx::query_as::<_, StorageTargetView>(
        "SELECT name, kind, endpoint, base_path, (credential_ref IS NOT NULL) AS credential_configured, enabled FROM storage_targets ORDER BY name",
    )
    .fetch_all(&app.pool)
    .await
    {
        Ok(targets) => targets,
        Err(_) => return Response::error("database_unavailable"),
    };
    let policies = match sqlx::query_as::<_, StoragePolicyRow>(
        "SELECT name, namespace, retention_days, max_retries, retry_base_seconds FROM storage_policies ORDER BY name",
    )
    .fetch_all(&app.pool)
    .await
    {
        Ok(policies) => policies,
        Err(_) => return Response::error("database_unavailable"),
    };
    let selections = match sqlx::query_as::<_, StoragePolicyTargetView>(
        "SELECT policy_name, target_name, required, priority FROM storage_policy_targets ORDER BY policy_name, priority, target_name",
    )
    .fetch_all(&app.pool)
    .await
    {
        Ok(selections) => selections,
        Err(_) => return Response::error("database_unavailable"),
    };
    let mut policy_views = Vec::with_capacity(policies.len());
    for policy in policies {
        let policy_targets = selections
            .iter()
            .filter(|selection| selection.policy_name == policy.name)
            .cloned()
            .collect();
        policy_views.push(StoragePolicyView {
            name: policy.name,
            namespace: policy.namespace,
            retention_days: policy.retention_days,
            max_retries: policy.max_retries,
            retry_base_seconds: policy.retry_base_seconds,
            targets: policy_targets,
        });
    }
    let mut response = Response::ok();
    response.data = Some(ResponseData::Configuration(ConfigurationView {
        targets,
        policies: policy_views,
    }));
    response
}

fn storage_write_error(err: &sqlx::Error, invalid: &'static str) -> Response {
    match err.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("22023" | "23514") => Response::error(invalid),
        Some("55006") => Response::error("replication_busy"),
        _ => Response::error("database_unavailable"),
    }
}

async fn upsert_target(
    app: &App,
    name: &str,
    kind: &str,
    endpoint: Option<&str>,
    base_path: &str,
    credential_ref: Option<&str>,
    enabled: bool,
) -> Response {
    if !is_valid_name(name)
        || !matches!(kind, "LOCAL" | "S3" | "SFTP" | "WEBDAV" | "BACKUP_NODE")
        || !replication::is_valid_target_base_path(base_path)
    {
        return Response::error("invalid_target");
    }
    let is_local = kind == "LOCAL";
    if (is_local && (endpoint.is_some() || credential_ref.is_some() || !enabled))
        || (!is_local && endpoint.is_none())
    {
        return Response::error("invalid_target");
    }
    if kind == "BACKUP_NODE" {
        if !endpoint.is_some_and(is_valid_name)
            || credential_ref.is_some()
            || enabled
            || !is_valid_name(base_path)
        {
            return Response::error("invalid_target");
        }
    } else if let Some(endpoint) = endpoint {
        if endpoint.len() > 512 || endpoint.bytes().any(|byte| byte.is_ascii_control()) {
            return Response::error("invalid_target");
        }
        let expected_scheme = match kind {
            "SFTP" => "sftp",
            "S3" | "WEBDAV" => "https",
            _ => return Response::error("invalid_target"),
        };
        let Ok(url) = url::Url::parse(endpoint) else {
            return Response::error("invalid_target");
        };
        if (matches!(kind, "SFTP" | "WEBDAV") && !matches!(url.path(), "" | "/"))
            || url.scheme() != expected_scheme
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Response::error("invalid_target");
        }
    }
    if let Some(credential_ref) = credential_ref
        && !is_valid_credential_ref(credential_ref)
    {
        return Response::error("invalid_target");
    }
    if let Err(e) = sqlx::query("SELECT api.upsert_storage_target($1, $2, $3, $4, $5, $6, $7)")
        .bind(name)
        .bind(kind)
        .bind(endpoint)
        .bind(base_path)
        .bind(credential_ref)
        .bind(enabled)
        .bind(now_ms())
        .execute(&app.pool)
        .await
    {
        return storage_write_error(&e, "invalid_target");
    }
    Response::ok()
}

async fn upsert_policy(
    app: &App,
    name: &str,
    namespace: &str,
    retention_days: Option<i32>,
    max_retries: i32,
    retry_base_seconds: i32,
    targets: Vec<PolicyTargetInput>,
) -> Response {
    if !is_valid_name(name)
        || !is_valid_name(namespace)
        || targets.is_empty()
        || targets.len() > 32
        || retention_days.is_some_and(|days| !(1..=36_500).contains(&days))
        || (retention_days.is_some() && namespace != "export" && !recording_namespace(namespace))
        || !(0..=32).contains(&max_retries)
        || !(1..=3600).contains(&retry_base_seconds)
    {
        return Response::error("invalid_policy");
    }
    let mut seen = std::collections::HashSet::with_capacity(targets.len());
    if targets.iter().any(|target| {
        !is_valid_name(&target.target_name)
            || !(0..=1000).contains(&target.priority)
            || !seen.insert(target.target_name.clone())
    }) || !targets.iter().any(|target| target.required)
    {
        return Response::error("invalid_policy");
    }
    let namespace_exists =
        sqlx::query_scalar::<_, i32>("SELECT 1 FROM storage_namespaces WHERE name = $1")
            .bind(namespace)
            .fetch_optional(&app.pool)
            .await;
    if !matches!(namespace_exists, Ok(Some(1))) {
        return Response::error(if namespace_exists.is_ok() {
            "invalid_policy"
        } else {
            "database_unavailable"
        });
    }
    let target_count =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM storage_targets WHERE name = ANY($1)")
            .bind(seen.iter().cloned().collect::<Vec<_>>())
            .fetch_one(&app.pool)
            .await;
    if !matches!(target_count, Ok(count) if count == seen.len() as i64) {
        return Response::error(if target_count.is_ok() {
            "invalid_policy"
        } else {
            "database_unavailable"
        });
    }
    let target_names = targets
        .iter()
        .map(|target| target.target_name.clone())
        .collect::<Vec<_>>();
    let required = targets
        .iter()
        .map(|target| target.required)
        .collect::<Vec<_>>();
    let priorities = targets
        .iter()
        .map(|target| target.priority)
        .collect::<Vec<_>>();
    if let Err(e) =
        sqlx::query("SELECT api.upsert_storage_policy($1, $2, $3, $4, $5, $6, $7, $8, $9)")
            .bind(name)
            .bind(namespace)
            .bind(retention_days)
            .bind(max_retries)
            .bind(retry_base_seconds)
            .bind(target_names)
            .bind(required)
            .bind(priorities)
            .bind(now_ms())
            .execute(&app.pool)
            .await
    {
        return storage_write_error(&e, "invalid_policy");
    }
    Response::ok()
}

fn is_valid_credential_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

async fn start(
    app: &App,
    operation_id: &str,
    namespace: &str,
    profile: Option<&str>,
    dek_base64: &str,
    max_bytes: u64,
) -> Response {
    let Ok(operation_id) = Uuid::parse_str(operation_id) else {
        return Response::error("invalid_operation_id");
    };
    if !is_valid_name(namespace) {
        return Response::error("invalid_limits");
    }
    let Ok(max_bytes) = parse_max_bytes(max_bytes) else {
        return Response::error("invalid_limits");
    };
    let Ok(dek) = base64::engine::general_purpose::STANDARD.decode(dek_base64) else {
        return Response::error("invalid_dek");
    };
    if dek.len() != 32 {
        return Response::error("invalid_dek");
    }
    let mut capability_bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut capability_bytes);
    let capability = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(capability_bytes);
    let hash = hash_capability(&capability);
    let now = now_ms();
    let expires = now + (app.config.storage.capability_ttl_seconds as i64 * 1000);
    let profile = profile
        .map(str::to_owned)
        .unwrap_or_else(|| default_policy_name(namespace));
    if !is_valid_name(&profile) {
        return Response::error("invalid_profile");
    }
    let result = sqlx::query_scalar::<_, bool>(
        "SELECT api.start_storage_operation($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(operation_id)
    .bind(namespace)
    .bind(&profile)
    .bind(&hash)
    .bind(expires)
    .bind(max_bytes)
    .bind(now)
    .fetch_one(&app.pool)
    .await;
    match result {
        Ok(true) => {}
        Ok(false) => return Response::error("invalid_profile"),
        Err(_) => return Response::error("operation_conflict"),
    }
    app.deks.lock().await.insert(hash, dek);
    let mut response = Response::ok();
    response.capability = Some(capability);
    response
}

/// 按调用方 namespace 续租有效的录像写能力；不改变对象保留期。
async fn renew(app: &App, peer_kind: PeerKind, capability: &str) -> Response {
    if !matches!(peer_kind, PeerKind::Gateway | PeerKind::RecordingsManager) {
        return Response::error("forbidden");
    }
    let hash = hash_capability(capability);
    let namespace = sqlx::query_scalar::<_, String>(
        "SELECT namespace FROM storage_operations WHERE capability_hash = $1 AND state = 'OPEN'",
    )
    .bind(&hash)
    .fetch_optional(&app.pool)
    .await;
    if !matches!(namespace, Ok(Some(ref namespace)) if append_allowed(peer_kind, namespace)) {
        return Response::error("forbidden");
    }
    if !app.deks.lock().await.contains_key(&hash) {
        return Response::error("capability_expired");
    }
    let now = now_ms();
    let expires = now + (app.config.storage.capability_ttl_seconds as i64 * 1000);
    match sqlx::query_scalar::<_, bool>("SELECT api.renew_recording_operation($1, $2, $3)")
        .bind(&hash)
        .bind(now)
        .bind(expires)
        .fetch_one(&app.pool)
        .await
    {
        Ok(true) => Response::ok(),
        Ok(false) => Response::error("capability_expired"),
        Err(_) => Response::error("database_unavailable"),
    }
}

/// 单能力单 writer；每帧仍复用加密事务及固定保留期，ACK 先于下一帧读取。
async fn raw_stream(
    app: &App,
    peer: PeerKind,
    capability: &str,
    mut reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    mut writer: tokio::net::unix::OwnedWriteHalf,
) -> anyhow::Result<()> {
    use adms_rdaemon::recording_transport as wire;
    anyhow::ensure!(peer == PeerKind::RecordingsManager, "raw 流调用方无权访问");
    let hash = hash_capability(capability);
    let namespace = sqlx::query_scalar::<_, String>(
        "SELECT namespace FROM storage_operations WHERE capability_hash=$1 AND state='OPEN'",
    )
    .bind(&hash)
    .fetch_optional(&app.pool)
    .await?;
    anyhow::ensure!(
        namespace.as_deref() == Some("recording_raw"),
        "raw 流能力无效"
    );
    anyhow::ensure!(
        app.raw_streams.lock().await.insert(hash.clone()),
        "raw writer 已存在"
    );
    let result = async {
        anyhow::ensure!(renew(app, peer, capability).await.ok, "raw 能力不可续租");
        wire::write_ack(&mut writer, 0, 0).await?;
        let mut chunk = 0_u64;
        let mut next_frame = 0;
        loop {
            let (kind, sequence, length) =
                tokio::time::timeout(Duration::from_secs(15), wire::read_header(&mut reader))
                    .await??;
            anyhow::ensure!(sequence == chunk, "raw 流块序号不连续");
            anyhow::ensure!(renew(app, peer, capability).await.ok, "raw 续租失败");
            let mut payload = vec![0; length];
            tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut payload)).await??;
            match kind {
                wire::APPEND => {
                    let mut decoder =
                        adms_rdaemon::recording_contract::RawDecoder::at_sequence(next_frame);
                    let frames = decoder.push(&payload)?;
                    decoder.finish()?;
                    next_frame = frames
                        .last()
                        .context("raw 帧缺失")?
                        .sequence
                        .checked_add(1)
                        .context("raw 帧序号耗尽")?;
                    anyhow::ensure!(
                        append_bytes(app, peer, capability, chunk, &payload)
                            .await
                            .ok,
                        "raw 持久化失败"
                    );
                    chunk = chunk.checked_add(1).context("raw 块序号耗尽")?;
                }
                wire::HEARTBEAT => {}
                wire::COMPLETE | wire::FAIL => {
                    let state = if kind == wire::COMPLETE {
                        FinishState::Completed
                    } else {
                        FinishState::Failed
                    };
                    anyhow::ensure!(
                        finish(app, peer, capability, state).await.ok,
                        "raw 封存失败"
                    );
                    wire::write_ack(&mut writer, chunk, next_frame).await?;
                    return Ok::<(), anyhow::Error>(());
                }
                _ => unreachable!(),
            }
            wire::write_ack(&mut writer, chunk, next_frame).await?;
        }
    }
    .await;
    if result.is_err() {
        let _ = finish(app, peer, capability, FinishState::Failed).await;
        tracing::warn!(
            reason_code = "RAW_STREAM_FAILED",
            "录像持久流终止，拒绝发布为完整录像"
        );
    }
    app.raw_streams.lock().await.remove(&hash);
    result
}

async fn append(
    app: &App,
    peer_kind: PeerKind,
    capability: &str,
    sequence: u64,
    data_base64: &str,
) -> Response {
    if peer_kind == PeerKind::RecordingsManager {
        let namespace = sqlx::query_scalar::<_, String>(
            "SELECT namespace FROM storage_operations WHERE capability_hash=$1",
        )
        .bind(hash_capability(capability))
        .fetch_optional(&app.pool)
        .await;
        if matches!(namespace, Ok(Some(ref namespace)) if namespace == "recording_raw") {
            return Response::error("binary_transport_required");
        }
    }
    let Ok(data) = base64::engine::general_purpose::STANDARD.decode(data_base64) else {
        return Response::error("invalid_chunk");
    };
    append_bytes(app, peer_kind, capability, sequence, &data).await
}

async fn append_bytes(
    app: &App,
    peer_kind: PeerKind,
    capability: &str,
    sequence: u64,
    data: &[u8],
) -> Response {
    let hash = hash_capability(capability);
    if data.is_empty() || data.len() > app.config.storage.max_chunk_bytes {
        return Response::error("invalid_chunk");
    }
    let Some(dek) = app.deks.lock().await.get(&hash).cloned() else {
        return Response::error("capability_expired");
    };
    let Ok(sequence) = i64::try_from(sequence) else {
        return Response::error("invalid_sequence");
    };
    let Ok(mut transaction) = app.pool.begin().await else {
        return Response::error("database_unavailable");
    };
    let Ok(operation) = sqlx::query_as::<_, Operation>("SELECT operation_id, namespace, policy_name, max_bytes, accepted_bytes, expected_sequence, expires_at_ms, state FROM api.lock_storage_operation($1, TRUE)")
        .bind(&hash).fetch_optional(&mut *transaction).await else { return Response::error("database_unavailable") };
    let Some(operation) = operation else {
        return Response::error("capability_expired");
    };
    if !append_allowed(peer_kind, &operation.namespace) {
        return Response::error("forbidden");
    }
    if operation.state != "OPEN"
        || operation.expires_at_ms < now_ms()
        || sequence != operation.expected_sequence
    {
        return Response::error("invalid_sequence");
    }
    let Ok(data_len) = i64::try_from(data.len()) else {
        return Response::error("invalid_chunk");
    };
    if operation.accepted_bytes.saturating_add(data_len) > operation.max_bytes {
        return Response::error("size_limit");
    }
    let encrypted = match encrypt_chunk(&dek, &operation.operation_id.to_string(), sequence, data) {
        Ok(value) => value,
        Err(_) => return Response::error("encryption_failed"),
    };
    let relative_path = format!("{}/{:020}.chunk", operation.operation_id, sequence);
    let path = app.config.storage.local_root.join(&relative_path);
    if write_private_file(&path, &encrypted).await.is_err() {
        return Response::error("storage_unavailable");
    }
    let encrypted_size = i64::try_from(encrypted.len()).unwrap_or(i64::MAX);
    let ciphertext_sha256 = sha256_hex(&encrypted);
    let appended = sqlx::query_scalar::<_, bool>(
        "SELECT api.append_storage_chunk($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&hash)
    .bind(sequence)
    .bind(data_len)
    .bind(encrypted_size)
    .bind(&ciphertext_sha256)
    .bind(&relative_path)
    .bind(now_ms())
    .fetch_one(&mut *transaction)
    .await;
    if !matches!(appended, Ok(true)) {
        let _ = tokio::fs::remove_file(&path).await;
        return Response::error(if appended.is_ok() {
            "invalid_sequence"
        } else {
            "database_unavailable"
        });
    }
    if operation.namespace == "recording_raw" {
        let boundary = (|| -> anyhow::Result<(i64, i64)> {
            let first = u64::from_be_bytes(
                data.get(4..12)
                    .ok_or_else(|| anyhow!("raw 头缺失"))?
                    .try_into()?,
            );
            let mut decoder = adms_rdaemon::recording_contract::RawDecoder::at_sequence(first);
            let frames = decoder.push(data)?;
            decoder.finish()?;
            let next = frames
                .last()
                .ok_or_else(|| anyhow!("raw 为空"))?
                .sequence
                .checked_add(1)
                .ok_or_else(|| anyhow!("raw 序号溢出"))?;
            Ok((i64::try_from(first)?, i64::try_from(next)?))
        })();
        let Ok((first, next)) = boundary else {
            return Response::error("invalid_raw");
        };
        if !matches!(
            sqlx::query_scalar::<_, bool>("SELECT api.recording_raw_watermark($1,$2,$3,$4,$5)")
                .bind(operation.operation_id)
                .bind(sequence)
                .bind(first)
                .bind(next)
                .bind(sha256_hex(data))
                .fetch_one(&mut *transaction)
                .await,
            Ok(true)
        ) {
            return Response::error("invalid_raw_watermark");
        }
    }
    if transaction.commit().await.is_err() {
        return Response::error("database_unavailable");
    }
    let mut response = Response::ok();
    response.accepted_bytes = Some(data.len() as u64);
    response
}

async fn finish(app: &App, peer_kind: PeerKind, capability: &str, state: FinishState) -> Response {
    let hash = hash_capability(capability);
    let state_text = match state {
        FinishState::Completed => "COMPLETED",
        FinishState::Failed => "FAILED",
        FinishState::Aborted => "ABORTED",
    };
    let Ok(mut transaction) = app.pool.begin().await else {
        return Response::error("database_unavailable");
    };
    let Ok(Some(operation)) = sqlx::query_as::<_, Operation>("SELECT operation_id, namespace, policy_name, max_bytes, accepted_bytes, expected_sequence, expires_at_ms, state FROM api.lock_storage_operation($1, TRUE)")
        .bind(&hash).fetch_optional(&mut *transaction).await else {
        return Response::error("database_unavailable");
    };
    if !finish_allowed(peer_kind, &operation.namespace, state) {
        return Response::error("forbidden");
    }
    if operation.state != "OPEN" || operation.expires_at_ms < now_ms() {
        return Response::error("invalid_capability");
    }
    let finished_at = now_ms();
    if state_text == "COMPLETED" {
        let Ok(chunks) = sqlx::query_as::<_, ChunkDigest>("SELECT sequence, ciphertext_sha256, encrypted_size FROM storage_chunks WHERE operation_id = $1 ORDER BY sequence")
            .bind(operation.operation_id).fetch_all(&mut *transaction).await else {
            return Response::error("database_unavailable");
        };
        let object_digest = object_digest(&chunks);
        let encrypted_bytes = chunks.iter().map(|chunk| chunk.encrypted_size).sum::<i64>();
        if !matches!(
            sqlx::query_scalar::<_, bool>(
                "SELECT api.finish_storage_operation($1, $2, $3, $4, $5)",
            )
            .bind(&hash)
            .bind(state_text)
            .bind(&object_digest)
            .bind(encrypted_bytes)
            .bind(finished_at)
            .fetch_one(&mut *transaction)
            .await,
            Ok(true)
        ) {
            return Response::error("database_unavailable");
        }
        if enqueue_replication_jobs(
            &mut transaction,
            operation.operation_id,
            &operation.policy_name,
            &object_digest,
            encrypted_bytes,
        )
        .await
        .is_err()
        {
            return Response::error("database_unavailable");
        }
    } else if !matches!(
        sqlx::query_scalar::<_, bool>(
            "SELECT api.finish_storage_operation($1, $2, NULL, NULL, $3)",
        )
        .bind(&hash)
        .bind(state_text)
        .bind(finished_at)
        .fetch_one(&mut *transaction)
        .await,
        Ok(true)
    ) {
        return Response::error("database_unavailable");
    }
    if transaction.commit().await.is_err() {
        return Response::error("database_unavailable");
    }
    app.deks.lock().await.remove(&hash);
    Response::ok()
}

const fn default_worker_interval_seconds() -> u64 {
    5
}

const fn default_read_capability_ttl_seconds() -> u64 {
    3600
}

const fn default_job_lease_seconds() -> u64 {
    120
}

async fn grant_read(
    app: &App,
    peer_kind: PeerKind,
    operation_id: &str,
    dek_base64: &str,
    reader: Option<PeerKind>,
) -> Response {
    let Ok(operation_id) = Uuid::parse_str(operation_id) else {
        return Response::error("invalid_operation_id");
    };
    let Ok(dek) = base64::engine::general_purpose::STANDARD.decode(dek_base64) else {
        return Response::error("invalid_dek");
    };
    if dek.len() != 32 {
        return Response::error("invalid_dek");
    }
    let Ok(Some(operation)) = sqlx::query_as::<_, CompletedOperation>(
        "SELECT namespace, expected_sequence, accepted_bytes FROM storage_operations WHERE operation_id = $1 AND state = 'COMPLETED' AND NOT EXISTS (SELECT FROM storage_replicas lr WHERE lr.operation_id=$1 AND lr.target_name='local-encrypted' AND lr.state IN ('DELETING','DELETED','FAILED'))",
    )
    .bind(operation_id)
    .fetch_optional(&app.pool)
    .await
    else {
        return Response::error("database_unavailable");
    };
    if !grant_read_allowed(peer_kind, &operation.namespace) {
        return Response::error("forbidden");
    }
    if reader.is_some() && !derived_namespace(&operation.namespace) {
        return Response::error("forbidden");
    }
    let Ok(chunk_count_u64) = u64::try_from(operation.expected_sequence) else {
        return Response::error("invalid_operation");
    };

    let mut capability_bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut capability_bytes);
    let capability = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(capability_bytes);
    let hash = hash_capability(&capability);
    let now = now_ms();
    let expires = now + (app.config.storage.read_capability_ttl_seconds as i64 * 1000);
    if sqlx::query("SELECT api.grant_storage_read_capability($1, $2, $3, $4)")
        .bind(&hash)
        .bind(operation_id)
        .bind(expires)
        .bind(now)
        .execute(&app.pool)
        .await
        .is_err()
    {
        return Response::error("database_unavailable");
    }
    let mut grants = app.read_deks.lock().await;
    grants.retain(|_, grant| grant.expires_at_ms > now);
    if grants.len() >= 16384 {
        return Response::error("read_grant_capacity");
    }
    grants.insert(
        hash,
        ReadGrant {
            operation_id,
            dek,
            expires_at_ms: expires,
            reader: if let Some(reader) = reader {
                reader
            } else if matches!(
                operation.namespace.as_str(),
                "recording_raw" | "recording_context"
            ) {
                PeerKind::RecordingsManager
            } else {
                PeerKind::RDaemon
            },
            committed_only: false,
        },
    );
    let mut response = Response::ok();
    response.capability = Some(capability);
    response.chunk_count = Some(chunk_count_u64);
    if reader.is_none() && operation.namespace == "recording_export" {
        response.accepted_bytes = u64::try_from(operation.accepted_bytes).ok();
    }
    response
}

/// RDaemon 显式授予录像插件读取已提交块；不授予写能力、不读取 partial 文件。
/// DEK 仅进入内存；来源到期、删除或执行面重启均使能力失效。
async fn grant_committed_read(
    app: &App,
    peer_kind: PeerKind,
    operation_id: &str,
    dek_base64: &str,
) -> Response {
    if peer_kind != PeerKind::RDaemon {
        return Response::error("forbidden");
    }
    let Ok(operation_id) = Uuid::parse_str(operation_id) else {
        return Response::error("invalid_operation_id");
    };
    let Ok(dek) = base64::engine::general_purpose::STANDARD.decode(dek_base64) else {
        return Response::error("invalid_dek");
    };
    if dek.len() != 32 {
        return Response::error("invalid_dek");
    }
    let now = now_ms();
    let operation = sqlx::query_as::<_, (i64, Option<i64>)>(
        "SELECT operation.expected_sequence, object.retention_expires_at_ms FROM storage_operations AS operation JOIN storage_objects AS object USING (operation_id) WHERE operation.operation_id = $1 AND operation.namespace IN ('recording_raw', 'recording_context') AND operation.state IN ('OPEN', 'COMPLETED') AND NOT EXISTS (SELECT FROM storage_replicas lr WHERE lr.operation_id=$1 AND lr.target_name='local-encrypted' AND lr.state IN ('DELETING','DELETED','FAILED')) AND NOT EXISTS (SELECT 1 FROM storage_tombstones WHERE operation_id = $1) AND (object.retention_expires_at_ms IS NULL OR object.retention_expires_at_ms > $2)",
    ).bind(operation_id).bind(now).fetch_optional(&app.pool).await;
    let (count, retention) = match operation {
        Ok(Some(value)) => value,
        Ok(None) => return Response::error("source_unavailable"),
        Err(_) => return Response::error("database_unavailable"),
    };
    let expires = (now + (app.config.storage.read_capability_ttl_seconds as i64 * 1000))
        .min(retention.unwrap_or(i64::MAX));
    let mut random = [0_u8; 32];
    OsRng.fill_bytes(&mut random);
    let capability = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random);
    let hash = hash_capability(&capability);
    if sqlx::query("SELECT api.grant_storage_read_capability($1, $2, $3, $4)")
        .bind(&hash)
        .bind(operation_id)
        .bind(expires)
        .bind(now)
        .execute(&app.pool)
        .await
        .is_err()
    {
        return Response::error("database_unavailable");
    }
    let mut grants = app.read_deks.lock().await;
    grants.retain(|_, grant| grant.expires_at_ms > now);
    if grants.len() >= 16384 {
        return Response::error("read_grant_capacity");
    }
    grants.insert(
        hash,
        ReadGrant {
            operation_id,
            dek,
            expires_at_ms: expires,
            reader: PeerKind::RecordingsManager,
            committed_only: true,
        },
    );
    let mut response = Response::ok();
    response.capability = Some(capability);
    response.chunk_count = u64::try_from(count).ok();
    response
}

fn read_batch_allowed(peer_kind: PeerKind, sequence: u64, count: u8) -> bool {
    peer_kind == PeerKind::RecordingsManager
        && (1..=2).contains(&count)
        && sequence
            .checked_add(u64::from(count) - 1)
            .is_some_and(|last| i64::try_from(last).is_ok())
}

async fn open_read(app: &App, peer_kind: PeerKind, capability: &str, sequence: u64) -> Response {
    let hash = hash_capability(capability);
    let Ok(sequence) = i64::try_from(sequence) else {
        return Response::error("invalid_sequence");
    };
    let Some(grant) = app.read_deks.lock().await.get(&hash).cloned() else {
        return Response::error("capability_expired");
    };
    let Ok(operation) = sqlx::query_as::<_, ReadOperation>(
        "SELECT capabilities.operation_id, capabilities.expires_at_ms, operations.namespace, operations.expected_sequence, operations.state FROM storage_read_capabilities AS capabilities INNER JOIN storage_operations AS operations ON operations.operation_id = capabilities.operation_id WHERE capabilities.capability_hash = $1",
    )
    .bind(&hash)
    .fetch_optional(&app.pool)
    .await
    else {
        return Response::error("database_unavailable");
    };
    let Some(operation) = operation else {
        app.read_deks.lock().await.remove(&hash);
        return Response::error("capability_expired");
    };
    if grant.reader != peer_kind || !open_read_allowed(peer_kind, &operation.namespace) {
        return Response::error("forbidden");
    }
    let now = now_ms();
    let live = if grant.committed_only {
        matches!(operation.state.as_str(), "OPEN" | "COMPLETED")
    } else {
        operation.state == "COMPLETED"
    };
    // 与删除/到期共用数据库状态，不依赖 capability 的剩余时间延长原件寿命。
    let retained = sqlx::query_scalar::<_, bool>(
        "SELECT NOT EXISTS (SELECT FROM storage_replicas lr WHERE lr.operation_id=$1 AND lr.target_name='local-encrypted' AND lr.state IN ('DELETING','DELETED','FAILED')) AND NOT EXISTS (SELECT 1 FROM storage_tombstones WHERE operation_id = $1) AND EXISTS (SELECT 1 FROM storage_objects WHERE operation_id = $1 AND (retention_expires_at_ms IS NULL OR retention_expires_at_ms > $2))",
    ).bind(operation.operation_id).bind(now).fetch_one(&app.pool).await;
    if !matches!(retained, Ok(true)) {
        return Response::error("source_expired_or_deleted");
    }
    if operation.operation_id != grant.operation_id
        || operation.expires_at_ms < now_ms()
        || !live
        || sequence >= operation.expected_sequence
    {
        if operation.expires_at_ms < now_ms() {
            app.read_deks.lock().await.remove(&hash);
        }
        return Response::error("invalid_capability");
    }
    let Ok(Some(chunk)) = sqlx::query_as::<_, StoredChunk>(
        "SELECT object_path, ciphertext_sha256 FROM storage_chunks WHERE operation_id = $1 AND sequence = $2",
    )
    .bind(operation.operation_id)
    .bind(sequence)
    .fetch_optional(&app.pool)
    .await
    else {
        return Response::error("database_unavailable");
    };
    let Ok(bytes) = tokio::fs::read(app.config.storage.local_root.join(chunk.object_path)).await
    else {
        return Response::error("storage_unavailable");
    };
    if sha256_hex(&bytes) != chunk.ciphertext_sha256 {
        return Response::error("integrity_check_failed");
    }
    let Ok(plaintext) = decrypt_chunk(
        &grant.dek,
        &operation.operation_id.to_string(),
        sequence,
        &bytes,
    ) else {
        return Response::error("decryption_failed");
    };
    let mut response = Response::ok();
    response.plaintext_chunk_base64 =
        Some(base64::engine::general_purpose::STANDARD.encode(plaintext));
    response.chunk_count = u64::try_from(operation.expected_sequence).ok();
    response
}

async fn delete(app: &App, peer_kind: PeerKind, operation_id: &str) -> Response {
    let Ok(operation_id) = Uuid::parse_str(operation_id) else {
        return Response::error("invalid_operation_id");
    };
    let Ok(mut transaction) = app.pool.begin().await else {
        return Response::error("database_unavailable");
    };
    let Ok(operation) = sqlx::query_as::<_, Operation>("SELECT operation_id, namespace, policy_name, max_bytes, accepted_bytes, expected_sequence, expires_at_ms, state FROM api.lock_storage_operation($1, FALSE)")
        .bind(operation_id.to_string()).fetch_optional(&mut *transaction).await else {
        return Response::error("database_unavailable");
    };
    let Some(operation) = operation else {
        return Response::error("invalid_operation_id");
    };
    if !delete_allowed(peer_kind, &operation.namespace) {
        return Response::error("forbidden");
    }
    if operation.state == "DELETED" {
        return Response::ok();
    }
    if operation.state == "OPEN" {
        return Response::error("invalid_capability");
    }
    let deleted_at = now_ms();
    if !matches!(
        sqlx::query_scalar::<_, bool>("SELECT api.delete_storage_operation($1, $2)")
            .bind(operation.operation_id)
            .bind(deleted_at)
            .fetch_one(&mut *transaction)
            .await,
        Ok(true)
    ) {
        return Response::error("database_unavailable");
    }
    if transaction.commit().await.is_err() {
        return Response::error("database_unavailable");
    }
    // 文件由持久化 DELETE job 删除，失败与重启均可重试。
    Response::ok()
}

#[derive(Debug, sqlx::FromRow)]
struct Operation {
    operation_id: Uuid,
    namespace: String,
    policy_name: String,
    max_bytes: i64,
    accepted_bytes: i64,
    expected_sequence: i64,
    expires_at_ms: i64,
    state: String,
}

#[derive(Debug, sqlx::FromRow)]
struct ReadOperation {
    operation_id: Uuid,
    expires_at_ms: i64,
    namespace: String,
    expected_sequence: i64,
    state: String,
}

#[derive(Debug, sqlx::FromRow)]
struct CompletedOperation {
    accepted_bytes: i64,
    namespace: String,
    expected_sequence: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct StoredChunk {
    object_path: String,
    ciphertext_sha256: String,
}

#[derive(Debug, sqlx::FromRow)]
struct ChunkDigest {
    sequence: i64,
    ciphertext_sha256: String,
    encrypted_size: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct PolicyTarget {
    target_name: String,
    kind: String,
    max_retries: i32,
}

async fn enqueue_replication_jobs(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    operation_id: Uuid,
    policy_name: &str,
    object_digest: &str,
    encrypted_bytes: i64,
) -> Result<(), sqlx::Error> {
    let targets = sqlx::query_as::<_, PolicyTarget>("SELECT targets.name AS target_name, targets.kind, policies.max_retries FROM storage_policy_targets AS selections INNER JOIN storage_targets AS targets ON targets.name = selections.target_name INNER JOIN storage_policies AS policies ON policies.name = selections.policy_name WHERE selections.policy_name = $1 AND targets.enabled = TRUE ORDER BY selections.priority, targets.name")
        .bind(policy_name)
        .fetch_all(&mut **transaction)
        .await?;
    if targets.is_empty() {
        return Err(sqlx::Error::RowNotFound);
    }
    let now = now_ms();
    let mut remote_count = 0_u32;
    for target in targets {
        let primary = target.kind == "LOCAL" && target.target_name == "local-encrypted";
        let state = if primary {
            "ACTIVE"
        } else {
            remote_count += 1;
            "PENDING"
        };
        sqlx::query("SELECT api.upsert_storage_replica($1, $2, $3, $4, $5, $6)")
            .bind(operation_id)
            .bind(&target.target_name)
            .bind(state)
            .bind(encrypted_bytes)
            .bind(object_digest)
            .bind(now)
            .execute(&mut **transaction)
            .await?;
        if !primary {
            sqlx::query("SELECT api.enqueue_storage_replication_job($1, $2, $3, 'REPLICATE', $4, $5, FALSE)")
                .bind(Uuid::new_v4())
                .bind(operation_id)
                .bind(&target.target_name)
                .bind(target.max_retries)
                .bind(now)
                .execute(&mut **transaction)
                .await?;
        }
    }
    if remote_count == 0 {
        let completed =
            sqlx::query_scalar::<_, bool>("SELECT api.complete_storage_without_remote($1)")
                .bind(operation_id)
                .fetch_one(&mut **transaction)
                .await?;
        if !completed {
            return Err(sqlx::Error::RowNotFound);
        }
    }
    Ok(())
}

fn default_policy_name(namespace: &str) -> String {
    format!("{namespace}-default")
}

fn is_valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NAMESPACE_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn object_digest(chunks: &[ChunkDigest]) -> String {
    let mut digest = Sha256::new();
    for chunk in chunks {
        digest.update(chunk.sequence.to_be_bytes());
        digest.update(chunk.encrypted_size.to_be_bytes());
        digest.update(chunk.ciphertext_sha256.as_bytes());
    }
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

async fn remove_operation_files(local_root: &Path, operation_id: Uuid) -> anyhow::Result<()> {
    let operation_root = local_root.join(operation_id.to_string());
    match tokio::fs::remove_dir_all(&operation_root).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn hash_capability(capability: &str) -> String {
    sha256_hex(capability.as_bytes())
}

fn encrypt_chunk(
    dek: &[u8],
    operation_id: &str,
    sequence: i64,
    plaintext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(dek).map_err(|_| anyhow!("invalid DEK"))?;
    let mut nonce_bytes = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = format!("{operation_id}:{sequence}");
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            aes_gcm::aead::Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("chunk encryption failed"))?;
    Ok([nonce_bytes.as_slice(), ciphertext.as_slice()].concat())
}

fn decrypt_chunk(
    dek: &[u8],
    operation_id: &str,
    sequence: i64,
    encrypted: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if encrypted.len() <= 12 + 16 {
        return Err(anyhow!("encrypted chunk is too short"));
    }
    let cipher = Aes256Gcm::new_from_slice(dek).map_err(|_| anyhow!("invalid DEK"))?;
    let (nonce, ciphertext) = encrypted.split_at(12);
    let aad = format!("{operation_id}:{sequence}");
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            aes_gcm::aead::Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("chunk decryption failed"))
}

async fn write_private_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path.parent().ok_or_else(|| anyhow!("对象路径缺少父目录"))?;
    create_dir_all_private(parent).await?;
    let temp = path.with_extension("partial");
    #[cfg(unix)]
    {
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)
            .await?;
        file.write_all(bytes).await?;
        file.flush().await?;
        file.sync_all().await?;
    }
    #[cfg(not(unix))]
    {
        tokio::fs::write(&temp, bytes).await?;
    }
    tokio::fs::rename(temp, path).await?;
    #[cfg(unix)]
    {
        // 文件内容、目录中的 rename 和新对象目录都必须先于数据库 ACK 持久化。
        tokio::fs::File::open(parent).await?.sync_all().await?;
        if let Some(ancestor) = parent.parent() {
            tokio::fs::File::open(ancestor).await?.sync_all().await?;
        }
    }
    Ok(())
}

async fn create_dir_all_private(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let mut builder = tokio::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path).await?;
    }
    #[cfg(not(unix))]
    tokio::fs::create_dir_all(path).await?;
    Ok(())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_millis() as i64)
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
        bail!("StorageExecutor socket 组不存在")
    }
    Ok(unsafe { (*result).gr_gid })
}

#[cfg(unix)]
fn assign_group(path: &Path, group_gid: u32) -> anyhow::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes())?;
    if unsafe { libc::chown(path.as_ptr(), u32::MAX, group_gid) } != 0 {
        bail!("StorageExecutor 无法设置 Unix socket 组")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 仅连接 CI 独立临时 PostgreSQL，覆盖真实加密落盘、连续 ACK 和断线收尾。
    #[tokio::test]
    #[ignore = "需要 Linux CI 隔离存储库"]
    async fn raw_binary_stream_persists_and_fails_closed() {
        use adms_rdaemon::recording_contract::{Direction, append_raw};
        use adms_rdaemon::recording_transport as wire;
        let database = std::env::var("STORAGE_TEST_DATABASE_URL").unwrap();
        let root = std::env::temp_dir().join(format!("adms-raw-stream-{}", Uuid::new_v4()));
        create_dir_all_private(&root).await.unwrap();
        let mut config: serde_json::Value =
            serde_json::from_str(include_str!("../config/executor.json.template")).unwrap();
        config["storage"]["localRoot"] = serde_json::json!(root);
        config["database"]["url"] = serde_json::json!(database);
        let app = Arc::new(App {
            config: serde_json::from_value(config).unwrap(),
            pool: sqlx::postgres::PgPoolOptions::new()
                .after_connect(|connection, _| {
                    Box::pin(async move {
                        sqlx::query("SET ROLE storage_test_runtime")
                            .execute(&mut *connection)
                            .await?;
                        sqlx::query("SET search_path=pg_catalog,data")
                            .execute(&mut *connection)
                            .await?;
                        Ok(())
                    })
                })
                .connect(&database)
                .await
                .unwrap(),
            deks: Mutex::new(HashMap::new()),
            read_deks: Mutex::new(HashMap::new()),
            used_nonces: Mutex::new(HashMap::new()),
            raw_streams: Mutex::new(std::collections::HashSet::new()),
        });
        let open = serde_json::json!({"action":"open_raw_stream", "capability":"a".repeat(64)});
        let secret = &app.config.security.caller_secrets["adms-recordings"];
        let signed: SignedRequest = serde_json::from_slice(
            &adms_rdaemon::ipc_signing::sign_envelope(secret, &open).unwrap(),
        )
        .unwrap();
        verify_signed_request(&app, &signed, "adms-recordings")
            .await
            .unwrap();
        assert!(
            verify_signed_request(&app, &signed, "adms-recordings")
                .await
                .is_err()
        );
        let wrong: SignedRequest = serde_json::from_slice(
            &adms_rdaemon::ipc_signing::sign_envelope("wrong signing key", &open).unwrap(),
        )
        .unwrap();
        assert!(
            verify_signed_request(&app, &wrong, "adms-recordings")
                .await
                .is_err()
        );
        for mode in ["complete", "disconnect", "wrong_sequence"] {
            let operation = Uuid::new_v4();
            let response = start(
                &app,
                &operation.to_string(),
                "recording_raw",
                Some("recording_raw-default"),
                &base64::engine::general_purpose::STANDARD.encode([7; 32]),
                1024 * 1024,
            )
            .await;
            assert!(response.ok, "{:?}", response.error);
            let capability = response.capability.unwrap();
            let (server, mut client) = UnixStream::pair().unwrap();
            let (read, write) = server.into_split();
            let server_app = Arc::clone(&app);
            let done = tokio::spawn(async move {
                raw_stream(
                    &server_app,
                    PeerKind::RecordingsManager,
                    &capability,
                    BufReader::new(read),
                    write,
                )
                .await
            });
            assert_eq!(wire::read_ack(&mut client).await.unwrap(), (0, 0));
            let mut expected = Vec::new();
            for sequence in 0..2 {
                let mut bytes = Vec::new();
                append_raw(
                    &mut bytes,
                    sequence,
                    Direction::ServerToClient,
                    1000 + sequence,
                    b"private recording bytes",
                )
                .unwrap();
                expected.push(bytes.clone());
                client
                    .write_all(&wire::header(wire::APPEND, sequence, bytes.len()).unwrap())
                    .await
                    .unwrap();
                client.write_all(&bytes).await.unwrap();
                assert_eq!(
                    wire::read_ack(&mut client).await.unwrap(),
                    (sequence + 1, sequence + 1)
                );
            }
            let count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM storage_chunks WHERE operation_id=$1")
                    .bind(operation)
                    .fetch_one(&app.pool)
                    .await
                    .unwrap();
            assert_eq!(count, 2);
            let encrypted = tokio::fs::read(
                root.join(operation.to_string())
                    .join("00000000000000000000.chunk"),
            )
            .await
            .unwrap();
            assert!(
                !encrypted
                    .windows(23)
                    .any(|window| window == b"private recording bytes")
            );
            assert_eq!(
                decrypt_chunk(&[7; 32], &operation.to_string(), 0, &encrypted).unwrap(),
                expected[0]
            );
            match mode {
                "complete" => {
                    client
                        .write_all(&wire::header(wire::HEARTBEAT, 2, 0).unwrap())
                        .await
                        .unwrap();
                    assert_eq!(wire::read_ack(&mut client).await.unwrap(), (2, 2));
                    client
                        .write_all(&wire::header(wire::COMPLETE, 2, 0).unwrap())
                        .await
                        .unwrap();
                    assert_eq!(wire::read_ack(&mut client).await.unwrap(), (2, 2));
                    assert!(done.await.unwrap().is_ok());
                }
                "wrong_sequence" => {
                    client
                        .write_all(&wire::header(wire::HEARTBEAT, 8, 0).unwrap())
                        .await
                        .unwrap();
                    assert!(done.await.unwrap().is_err());
                }
                _ => {
                    drop(client);
                    assert!(done.await.unwrap().is_err());
                }
            }
            let state: String =
                sqlx::query_scalar("SELECT state FROM storage_operations WHERE operation_id=$1")
                    .bind(operation)
                    .fetch_one(&app.pool)
                    .await
                    .unwrap();
            assert_eq!(
                state,
                if mode == "complete" {
                    "COMPLETED"
                } else {
                    "FAILED"
                }
            );
            assert!(app.raw_streams.lock().await.is_empty());
        }
        app.pool.close().await;
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn batch_reads_reject_other_callers_empty_counts_and_sequence_overflow() {
        assert!(read_batch_allowed(PeerKind::RecordingsManager, 0, 2));
        for peer in [PeerKind::RDaemon, PeerKind::Gateway] {
            assert!(!read_batch_allowed(peer, 0, 1));
        }
        for count in [0, 3, u8::MAX] {
            assert!(!read_batch_allowed(PeerKind::RecordingsManager, 0, count));
        }
        assert!(!read_batch_allowed(
            PeerKind::RecordingsManager,
            u64::MAX,
            2
        ));
        assert!(!read_batch_allowed(
            PeerKind::RecordingsManager,
            i64::MAX as u64,
            2
        ));
        assert!(read_batch_allowed(
            PeerKind::RecordingsManager,
            i64::MAX as u64,
            1
        ));
    }

    #[test]
    fn recording_state_contract_names_both_deadlines() {
        let value = serde_json::to_value(ResponseData::RecordingState {
            state: "COMPLETED".into(),
            capability_expires_at_ms: 300000,
            retention_expires_at_ms: Some(604800000),
        })
        .unwrap();
        assert_eq!(value["capabilityExpiresAtMs"], 300000);
        assert_eq!(value["retentionExpiresAtMs"], 604800000);
        assert!(value.get("expiresAtMs").is_none());
    }

    #[test]
    fn encrypt_chunk_is_nonce_prefixed_and_non_deterministic() {
        let first = encrypt_chunk(
            &[7_u8; 32],
            "00000000-0000-0000-0000-000000000001",
            0,
            b"secret",
        )
        .expect("encrypt");
        let second = encrypt_chunk(
            &[7_u8; 32],
            "00000000-0000-0000-0000-000000000001",
            0,
            b"secret",
        )
        .expect("encrypt");
        assert_eq!(first.len(), 12 + 6 + 16);
        assert_ne!(first, second);
        assert_eq!(
            decrypt_chunk(
                &[7_u8; 32],
                "00000000-0000-0000-0000-000000000001",
                0,
                &first,
            )
            .expect("decrypt"),
            b"secret"
        );
    }

    #[test]
    fn decrypt_chunk_rejects_wrong_sequence_or_key() {
        let encrypted = encrypt_chunk(
            &[7_u8; 32],
            "00000000-0000-0000-0000-000000000001",
            0,
            b"secret",
        )
        .expect("encrypt");
        assert!(
            decrypt_chunk(
                &[7_u8; 32],
                "00000000-0000-0000-0000-000000000001",
                1,
                &encrypted,
            )
            .is_err()
        );
        assert!(
            decrypt_chunk(
                &[8_u8; 32],
                "00000000-0000-0000-0000-000000000001",
                0,
                &encrypted,
            )
            .is_err()
        );
    }

    #[test]
    fn capability_hash_is_fixed_length() {
        assert_eq!(hash_capability("capability").len(), 64);
    }

    #[test]
    fn config_rejects_unknown_database_keys() {
        let config = r#"{
            "server": {"socketPath": "/run/devicemanage/storage-executor/control.sock"},
            "database": {"url": "postgres://localhost/adms_storage", "unexpected": true},
            "storage": {"localRoot": "/var/lib/adms-storage", "capabilityTtlSeconds": 300, "maxChunkBytes": 1024}
        }"#;
        assert!(serde_json::from_str::<Config>(config).is_err());
    }

    #[test]
    fn max_bytes_rejects_zero_and_values_outside_postgres_bigint() {
        assert_eq!(parse_max_bytes(1), Ok(1));
        assert_eq!(parse_max_bytes(0), Err("invalid_limits"));
        assert_eq!(parse_max_bytes(i64::MAX as u64 + 1), Err("invalid_limits"));
    }

    #[test]
    fn namespace_and_profile_names_reject_path_or_case_ambiguity() {
        for value in ["recording", "site_logo", "export-2026"] {
            assert!(is_valid_name(value), "{value} should be accepted");
        }
        for value in ["", "Recording", "../recording", "recording/old", "含中文"] {
            assert!(!is_valid_name(value), "{value} should be rejected");
        }
    }

    #[test]
    fn default_policy_is_scoped_to_its_namespace() {
        assert_eq!(default_policy_name("recording"), "recording-default");
        assert_ne!(
            default_policy_name("recording"),
            default_policy_name("site_logo")
        );
    }

    #[test]
    fn namespace_permission_matrix_rejects_cross_plane_access() {
        assert!(start_allowed(PeerKind::RDaemon, "recording_raw"));
        assert!(start_allowed(PeerKind::RDaemon, "site_logo"));
        assert!(!start_allowed(PeerKind::Gateway, "recording_raw"));
        assert!(!start_allowed(PeerKind::RDaemon, "export"));

        assert!(!append_allowed(PeerKind::Gateway, "recording_raw"));
        assert!(append_allowed(PeerKind::RecordingsManager, "recording_raw"));
        assert!(append_allowed(PeerKind::RDaemon, "site_logo"));
        assert!(!append_allowed(PeerKind::Gateway, "site_logo"));
        assert!(!append_allowed(PeerKind::RDaemon, "recording_raw"));

        assert!(!finish_allowed(
            PeerKind::Gateway,
            "recording_raw",
            FinishState::Completed
        ));
        assert!(finish_allowed(
            PeerKind::RDaemon,
            "recording_raw",
            FinishState::Aborted
        ));
        assert!(!finish_allowed(
            PeerKind::RDaemon,
            "recording_raw",
            FinishState::Completed
        ));

        assert!(grant_read_allowed(PeerKind::RDaemon, "recording_raw"));
        assert!(grant_read_allowed(PeerKind::RDaemon, "site_logo"));
        assert!(!grant_read_allowed(PeerKind::Gateway, "recording_raw"));
        assert!(!open_read_allowed(PeerKind::Gateway, "recording_raw"));
        assert!(open_read_allowed(PeerKind::RDaemon, "site_logo"));
        assert!(!open_read_allowed(PeerKind::Gateway, "site_logo"));
        assert!(delete_allowed(PeerKind::RDaemon, "site_logo"));
        assert!(!delete_allowed(PeerKind::RDaemon, "recording_raw"));
    }

    #[test]
    fn object_digest_binds_sequence_size_and_ciphertext_digest() {
        let first = [ChunkDigest {
            sequence: 0,
            ciphertext_sha256: "a".repeat(64),
            encrypted_size: 32,
        }];
        let changed = [ChunkDigest {
            sequence: 1,
            ciphertext_sha256: "a".repeat(64),
            encrypted_size: 32,
        }];
        assert_ne!(object_digest(&first), object_digest(&changed));
    }

    #[test]
    fn shared_avatar_namespace_is_rdameon_only_across_every_operation() {
        let namespace = AVATAR_NAMESPACE;
        for state in [FinishState::Completed, FinishState::Aborted] {
            assert!(finish_allowed(PeerKind::RDaemon, namespace, state));
            assert!(!finish_allowed(PeerKind::Gateway, namespace, state));
        }
        assert!(start_allowed(PeerKind::RDaemon, namespace));
        assert!(append_allowed(PeerKind::RDaemon, namespace));
        assert!(grant_read_allowed(PeerKind::RDaemon, namespace));
        assert!(open_read_allowed(PeerKind::RDaemon, namespace));
        assert!(delete_allowed(PeerKind::RDaemon, namespace));

        // Gateway 只服务录像数据面，绝不能读写用户头像。
        assert!(!start_allowed(PeerKind::Gateway, namespace));
        assert!(!append_allowed(PeerKind::Gateway, namespace));
        assert!(!grant_read_allowed(PeerKind::Gateway, namespace));
        assert!(!open_read_allowed(PeerKind::Gateway, namespace));
        assert!(!delete_allowed(PeerKind::Gateway, namespace));
    }

    #[test]
    fn unknown_avatar_namespaces_are_rejected_by_every_operation() {
        for namespace in ["avatar_", "avatar_alice", "avatar_BOB", "Avatar"] {
            assert!(!start_allowed(PeerKind::RDaemon, namespace), "{namespace}");
            assert!(!append_allowed(PeerKind::RDaemon, namespace), "{namespace}");
            assert!(
                !grant_read_allowed(PeerKind::RDaemon, namespace),
                "{namespace}"
            );
            assert!(
                !open_read_allowed(PeerKind::RDaemon, namespace),
                "{namespace}"
            );
            assert!(!delete_allowed(PeerKind::RDaemon, namespace), "{namespace}");
        }
    }
}
