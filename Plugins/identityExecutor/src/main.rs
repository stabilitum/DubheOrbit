//! 独立认证权威执行面。
//!
//! IdentityExecutor 只接受固定 Unix socket 上的 versioned JSON 行请求。外部 interface 同时要求
//! `SO_PEERCRED`、HMAC、短时间窗、nonce 和 request idempotency；凭据、login proof、Session、
//! Ticket、登录限流和认证审计的实现全部留在本模块及 `device_manage` 私有 schema 内。

use std::collections::HashMap;
use std::future::Future;
use std::io::{IsTerminal, Read};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;

use adms_rdaemon::event_contract::TraceContext;
use adms_rdaemon::ipc_signing::canonical_json_bytes;
use anyhow::{Context, anyhow, bail};
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::Engine;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

mod credential_changes;
mod identity_directory;
mod identity_events;
mod password_policy;
mod screen_lock;
mod shadow;

type HmacSha256 = Hmac<Sha256>;

const PROTOCOL_VERSION: u16 = 1;
const EXPECTED_SOCKET_PATH: &str = "/run/devicemanage/identity-executor/control.sock";
const SOCKET_GROUP: &str = "adms-auth-client";
const RDAEMON_USER: &str = "adms-rdaemon";
const GATEWAY_USER: &str = "adms-gateway";
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_CLOCK_SKEW_SECONDS: i64 = 30;
const MAX_PASSWORD_BYTES: usize = 256;
const MAX_BOOTSTRAP_INPUT_BYTES: usize = 1_024;
const MAX_SESSION_LIFETIME_MS: i64 = 30 * 24 * 60 * 60 * 1_000;
const BOOTSTRAP_PRINCIPAL_ID: &str = "user-bootstrap-admin";
const BOOTSTRAP_USERNAME: &str = "admin";
const BOOTSTRAP_CREDENTIAL_VERSION: i64 = 1;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    server: ServerConfig,
    database: DatabaseConfig,
    security: SecurityConfig,
    authentication: AuthenticationConfig,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServerConfig {
    socket_path: String,
    allowed_users: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DatabaseConfig {
    url: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecurityConfig {
    gateway_hmac_secret: String,
    hmac_secret: String,
    session_digest_secret: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthenticationConfig {
    max_concurrent_password_checks: usize,
    max_failed_attempts: i32,
    failure_window_seconds: i64,
    lock_seconds: i64,
    login_proof_ttl_seconds: i64,
    cleanup_retention_seconds: i64,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BootstrapCredentialInput {
    tenant_id: uuid::Uuid,
    principal_id: String,
    username: String,
    password: String,
    enabled: bool,
    credential_version: i64,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    version: u16,
    request_id: String,
    nonce: String,
    iat: i64,
    exp: i64,
    signature: String,
    action: String,
    payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    traceparent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tracestate: Option<String>,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Response {
    version: u16,
    request_id: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

impl Response {
    fn error(request_id: &str, error: &'static str) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id: request_id.to_string(),
            ok: false,
            error: Some(error.to_string()),
            data: None,
        }
    }

    fn error_with_data(request_id: &str, error: &'static str, data: Value) -> Self {
        Self {
            data: Some(data),
            ..Self::error(request_id, error)
        }
    }

    fn ok(request_id: &str) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id: request_id.to_string(),
            ok: true,
            error: None,
            data: None,
        }
    }

    fn ok_with_data(request_id: &str, data: Value) -> Self {
        Self {
            data: Some(data),
            ..Self::ok(request_id)
        }
    }
}

struct App {
    config: Config,
    pool: PgPool,
    allowed_peer_uids: HashMap<u32, String>,
    password_checks: Arc<Semaphore>,
    decoy_password_hash: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EmptyPayload {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthenticateCredentialsPayload {
    policy: Option<password_policy::PasswordPolicy>,
    principal_id: Option<String>,
    username: String,
    password: String,
    #[serde(default)]
    client_ip: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApplyClientRateLimitPayload {
    client_ip: String,
    scope: ClientRateLimitScope,
    outcome: ClientRateLimitOutcome,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum ClientRateLimitScope {
    UsernameProbe,
    Registration,
}

impl ClientRateLimitScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::UsernameProbe => "username_probe",
            Self::Registration => "registration",
        }
    }
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum ClientRateLimitOutcome {
    Check,
    Failure,
    Success,
}

impl ClientRateLimitOutcome {
    fn enforces_existing_lock(self) -> bool {
        !matches!(self, Self::Success)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IssueSessionPayload {
    session_epoch: i64,
    login_proof: String,
    principal_id: String,
    authz_version_snapshot: i64,
    expires_at: i64,
    absolute_expires_at: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionPayload {
    session_id: String,
}

#[derive(Clone, sqlx::FromRow)]
struct SessionRecord {
    tenant_id: uuid::Uuid,
    screen_lock_id: Option<String>,
    lock_password_set: bool,
    login_ip: Option<String>,
    password_changed_at: i64,
    session_epoch: i64,
    session_id: String,
    principal_id: String,
    authz_version_snapshot: i64,
    created_at: i64,
    expires_at: i64,
    absolute_expires_at: i64,
}

trait SessionStore {
    fn find_active_session(
        &mut self,
        session_id: &str,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionRecord>, sqlx::Error>> + Send;
}

impl SessionStore for PgConnection {
    async fn find_active_session(
        &mut self,
        session_id: &str,
        now_ms: i64,
    ) -> Result<Option<SessionRecord>, sqlx::Error> {
        sqlx::query_as(
            "SELECT s.*,identity.password_changed_at(s.principal_id) AS password_changed_at
             FROM identity.validate_session($1,$2) s",
        )
        .bind(session_id)
        .bind(now_ms)
        .fetch_optional(&mut *self)
        .await
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefreshSessionPayload {
    session_id: String,
    authz_version_snapshot: i64,
    expires_at: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IssueTicketPayload {
    session_id: String,
    user_id: String,
    device_id: String,
    protocol: String,
    source_session_id: String,
    #[serde(default = "default_ticket_ttl_seconds")]
    ttl_seconds: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConsumeTicketPayload {
    ticket: String,
    session_id: String,
    device_id: String,
    protocol: String,
    source_session_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TicketPayload {
    ticket: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CleanupPayload {
    #[serde(default)]
    retention_seconds: Option<i64>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let command = parse_command(std::env::args().skip(1))?;
    let config_path = std::env::var("IDENTITY_EXECUTOR_CONFIG")
        .unwrap_or_else(|_| "./Plugins/identityExecutor/config/executor.json".to_string());
    let config: Config = serde_json::from_slice(&tokio::fs::read(&config_path).await?)
        .with_context(|| format!("读取 IdentityExecutor 配置失败：{config_path}"))?;
    validate_config(&config)?;
    if command == Some("bootstrap-credential") {
        return bootstrap_credential(&config).await;
    }
    let password_checks = Arc::new(Semaphore::new(
        config.authentication.max_concurrent_password_checks,
    ));
    let decoy_password_hash = generate_decoy_password_hash()?;
    #[cfg(unix)]
    let allowed_peer_uids = resolve_allowed_peer_uids(&config.server.allowed_users)?;
    #[cfg(not(unix))]
    let allowed_peer_uids = HashMap::new();
    let pool = adms_rdaemon::infrastructure::database::connect_executor_pool(
        &config.database.url,
        "device_manage",
        "adms_auth_app",
        5,
    )
    .await?;
    sqlx::query("SELECT 1")
        .execute(&pool)
        .await
        .context("IdentityExecutor 数据库不可用")?;
    let app = Arc::new(App {
        config,
        pool,
        allowed_peer_uids,
        password_checks,
        decoy_password_hash,
    });
    serve(app).await
}

fn parse_command(arguments: impl Iterator<Item = String>) -> anyhow::Result<Option<&'static str>> {
    let arguments = arguments.collect::<Vec<_>>();
    match arguments.as_slice() {
        [] => Ok(None),
        [command] if command == "bootstrap-credential" => Ok(Some("bootstrap-credential")),
        _ => bail!("IdentityExecutor 命令不在固定 allowlist"),
    }
}

async fn bootstrap_credential(config: &Config) -> anyhow::Result<()> {
    let input = read_bootstrap_credential(std::io::stdin().is_terminal(), std::io::stdin())?;
    validate_bootstrap_credential(&input)?;
    let password_hash = Argon2::default()
        .hash_password(input.password.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|hash| hash.to_string())
        .map_err(|_| anyhow!("无法生成 bootstrap 密码哈希"))?;
    let pool = adms_rdaemon::infrastructure::database::connect_executor_pool(
        &config.database.url,
        "device_manage",
        "adms_auth_app",
        1,
    )
    .await?;
    let status =
        sqlx::query_scalar::<_, String>("SELECT identity.bootstrap_credential($1, $2, $3)")
            .bind(password_hash)
            .bind(now_millis())
            .bind(input.tenant_id)
            .fetch_one(&pool)
            .await
            .context("IdentityExecutor bootstrap 写入失败")?;
    if status != "created" {
        bail!("IdentityExecutor bootstrap 被拒绝：{status}");
    }
    tracing::info!(
        principal_id = BOOTSTRAP_PRINCIPAL_ID,
        "IdentityExecutor bootstrap 已完成"
    );
    Ok(())
}

fn read_bootstrap_credential(
    stdin_is_terminal: bool,
    reader: impl Read,
) -> anyhow::Result<BootstrapCredentialInput> {
    if stdin_is_terminal {
        bail!("IdentityExecutor bootstrap 只接受非终端 stdin");
    }
    let mut body = Vec::new();
    reader
        .take((MAX_BOOTSTRAP_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut body)?;
    if body.is_empty() || body.len() > MAX_BOOTSTRAP_INPUT_BYTES {
        bail!("IdentityExecutor bootstrap 输入大小非法");
    }
    serde_json::from_slice(&body).context("IdentityExecutor bootstrap 输入格式非法")
}

fn validate_bootstrap_credential(input: &BootstrapCredentialInput) -> anyhow::Result<()> {
    if input.tenant_id.is_nil()
        || input.principal_id != BOOTSTRAP_PRINCIPAL_ID
        || input.username != BOOTSTRAP_USERNAME
        || !input.enabled
        || input.credential_version != BOOTSTRAP_CREDENTIAL_VERSION
        || !valid_bootstrap_password(&input.password)
    {
        bail!("IdentityExecutor bootstrap 凭据不符合固定身份合同");
    }
    Ok(())
}

fn default_ticket_ttl_seconds() -> i64 {
    30
}

fn validate_config(config: &Config) -> anyhow::Result<()> {
    if config.server.socket_path != EXPECTED_SOCKET_PATH {
        bail!("IdentityExecutor 必须使用受管 Unix socket 路径");
    }
    if config.server.allowed_users.len() != 2
        || !config
            .server
            .allowed_users
            .iter()
            .any(|user| user == RDAEMON_USER)
        || !config
            .server
            .allowed_users
            .iter()
            .any(|user| user == GATEWAY_USER)
        || config.server.allowed_users.iter().any(|user| {
            user.is_empty()
                || user.len() > 32
                || !user
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        })
    {
        bail!("IdentityExecutor allowedUsers 必须为固定最小集合");
    }
    if config.security.hmac_secret.len() < 32
        || config.security.gateway_hmac_secret.len() < 32
        || config.security.gateway_hmac_secret == config.security.hmac_secret
        || config.security.gateway_hmac_secret == config.security.session_digest_secret
        || config.security.session_digest_secret.len() < 32
        || config.security.hmac_secret == config.security.session_digest_secret
    {
        bail!("IdentityExecutor secret 必须独立且长度不少于 32 字节");
    }
    let auth = &config.authentication;
    if !(1..=16).contains(&auth.max_concurrent_password_checks)
        || !(1..=100).contains(&auth.max_failed_attempts)
        || !(1..=86_400).contains(&auth.failure_window_seconds)
        || !(1..=86_400).contains(&auth.lock_seconds)
        || !(1..=120).contains(&auth.login_proof_ttl_seconds)
        || !(0..=2_592_000).contains(&auth.cleanup_retention_seconds)
    {
        bail!("IdentityExecutor authentication 配置非法");
    }
    Ok(())
}

async fn serve(app: Arc<App>) -> anyhow::Result<()> {
    let path = Path::new(&app.config.server.socket_path);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if let Ok(metadata) = tokio::fs::symlink_metadata(path).await {
        if !metadata.file_type().is_socket() {
            bail!("IdentityExecutor socket 路径不是 Unix socket");
        }
        tokio::fs::remove_file(path).await?;
    }
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    set_socket_mode(path)?;
    tracing::info!(socket_path = %path.display(), "IdentityExecutor 控制 socket 已就绪");

    loop {
        let (stream, _) = listener.accept().await?;
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            if let Err(error) = handle_connection(app, stream).await {
                tracing::warn!(
                    error_kind = "identity_executor_request",
                    "认证执行面请求失败：{error}"
                );
            }
        });
    }
}

#[cfg(unix)]
fn set_socket_mode(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let group = resolve_group_gid(SOCKET_GROUP)?;
    let path_c = std::ffi::CString::new(path.to_string_lossy().as_bytes())?;
    if unsafe { libc::chown(path_c.as_ptr(), u32::MAX, group) } != 0 {
        bail!("IdentityExecutor 无法设置 socket 组");
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(())
}

async fn handle_connection(app: Arc<App>, stream: UnixStream) -> anyhow::Result<()> {
    #[cfg(unix)]
    let peer_name = match app.allowed_peer_uids.get(&stream.peer_cred()?.uid()) {
        Some(peer_name) => peer_name.clone(),
        None => {
            tracing::warn!(reason = "peer_forbidden", "认证执行面拒绝请求");
            write_response(stream, Response::error("", "actor_forbidden")).await?;
            return Ok(());
        }
    };
    #[cfg(not(unix))]
    let peer_name = RDAEMON_USER.to_string();

    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    {
        let mut limited = (&mut reader).take((MAX_LINE_BYTES + 1) as u64);
        limited.read_until(b'\n', &mut line).await?;
    }
    if line.is_empty() || line.len() > MAX_LINE_BYTES || !line.ends_with(b"\n") {
        write_response(reader.into_inner(), Response::error("", "invalid_request")).await?;
        return Ok(());
    }
    let request: Request = match serde_json::from_slice(&line) {
        Ok(request) => request,
        Err(_) => {
            write_response(reader.into_inner(), Response::error("", "invalid_request")).await?;
            return Ok(());
        }
    };
    if request.actor_id.as_deref() != Some(peer_name.as_str()) {
        tracing::warn!(reason = "actor_forbidden", action = %request.action,
            ipc_request_id = %request.request_id, "认证执行面拒绝请求");
        write_response(
            reader.into_inner(),
            Response::error(&request.request_id, "actor_forbidden"),
        )
        .await?;
        return Ok(());
    }
    if !action_allowed_for_peer(&peer_name, &request.action) {
        tracing::warn!(reason = "action_forbidden", action = %request.action,
            ipc_request_id = %request.request_id, "认证执行面拒绝请求");
        write_response(
            reader.into_inner(),
            Response::error(&request.request_id, "actor_forbidden"),
        )
        .await?;
        return Ok(());
    }
    if let Err(error) = verify_request(&app, &request).await {
        tracing::warn!(reason = %error, action = %request.action,
            ipc_request_id = %request.request_id, "认证执行面拒绝请求");
        write_response(
            reader.into_inner(),
            Response::error(&request.request_id, "request_verification_failed"),
        )
        .await?;
        return Ok(());
    }
    let response = dispatch(&app, &request).await;
    write_response(reader.into_inner(), response).await?;
    Ok(())
}

async fn write_response<W>(mut stream: W, response: Response) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut body = serde_json::to_vec(&response)?;
    if body.len() >= MAX_LINE_BYTES {
        bail!("IdentityExecutor 响应超过大小上限");
    }
    body.push(b'\n');
    stream.write_all(&body).await?;
    Ok(())
}

async fn verify_request(app: &App, request: &Request) -> anyhow::Result<()> {
    let security = &app.config.security;
    let secret = match request.actor_id.as_deref() {
        Some(GATEWAY_USER) => &security.gateway_hmac_secret,
        Some(RDAEMON_USER) => &security.hmac_secret,
        _ => bail!("actor_forbidden"),
    };
    verify_request_signature(secret, request, now_seconds())?;
    let inserted = sqlx::query_scalar::<_, bool>("SELECT identity.register_request_nonce($1, $2)")
        .bind(&request.nonce)
        .bind(request.exp.saturating_mul(1_000))
        .fetch_one(&app.pool)
        .await
        .map_err(|_| anyhow!("nonce_storage_error"))?;
    if !inserted {
        bail!("nonce_replay");
    }
    Ok(())
}

fn verify_request_signature(secret: &str, request: &Request, now: i64) -> anyhow::Result<()> {
    if request.version != PROTOCOL_VERSION
        || !is_safe_token(&request.request_id, 128)
        || !is_safe_token(&request.nonce, 128)
        || request.nonce.len() < 16
        || !is_safe_token(&request.action, 64)
        || !request.payload.is_object()
        || request.signature.len() != 43
        || request
            .actor_id
            .as_deref()
            .is_some_and(|value| !is_safe_token(value, 64))
        || !valid_trace_context(
            request.traceparent.as_deref(),
            request.tracestate.as_deref(),
        )
    {
        bail!("metadata_invalid");
    }
    if request.iat > now + MAX_CLOCK_SKEW_SECONDS
        || request.exp <= now
        || request.exp < request.iat
        || request.exp - request.iat > MAX_CLOCK_SKEW_SECONDS
    {
        bail!("time_window_invalid");
    }
    let mut unsigned =
        serde_json::to_value(request).map_err(|_| anyhow!("serialization_failed"))?;
    unsigned
        .as_object_mut()
        .ok_or_else(|| anyhow!("metadata_invalid"))?
        .remove("signature");
    let canonical = canonical_json_bytes(&unsigned).map_err(|_| anyhow!("serialization_failed"))?;
    let supplied = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(request.signature.as_bytes())
        .map_err(|_| anyhow!("signature_encoding_invalid"))?;
    if supplied.len() != 32 {
        bail!("signature_length_invalid");
    }
    let mut verifier = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| anyhow!("signing_key_invalid"))?;
    verifier.update(&canonical);
    verifier
        .verify_slice(&supplied)
        .map_err(|_| anyhow!("signature_mismatch"))?;

    Ok(())
}

async fn dispatch(app: &App, request: &Request) -> Response {
    // 操作 UUID 有唯一约束，重复准备不能覆盖或复用此前的密码材料。
    if request.action == "prepare_credential" {
        return credential_changes::prepare(app, request).await;
    }
    // 入口已校验调用方、签名、时限和 nonce。只读验证必须重新检查撤销状态。
    if matches!(
        request.action.as_str(),
        "validate_session" | "resolve_identity_context"
    ) {
        let mut connection = match app.pool.acquire().await {
            Ok(connection) => connection,
            Err(_) => return Response::error(&request.request_id, "storage_error"),
        };
        return validate_session(request, &mut connection).await;
    }
    let mut transaction = match app.pool.begin().await {
        Ok(transaction) => transaction,
        Err(_) => return Response::error(&request.request_id, "storage_error"),
    };
    if sqlx::query("SELECT identity.set_audit_context($1, $2, $3, $4)")
        .bind(request.actor_id.as_deref())
        .bind(&request.request_id)
        .bind(request.traceparent.as_deref())
        .bind(request.tracestate.as_deref())
        .execute(&mut *transaction)
        .await
        .is_err()
    {
        return Response::error(&request.request_id, "storage_error");
    }

    let now = now_millis();
    let request_hash = match semantic_request_hash(request, &app.config.security.hmac_secret) {
        Ok(request_hash) => request_hash,
        Err(_) => return Response::error(&request.request_id, "storage_error"),
    };
    let reservation = sqlx::query_as::<_, (bool, Option<String>)>(
        "SELECT accepted, response_json::text FROM identity.reserve_idempotent_request($1, $2, $3, $4, $5)",
    )
    .bind(&request.request_id)
    .bind(&request.action)
    .bind(request_hash)
    .bind(now)
    .bind(now.saturating_add(300_000))
    .fetch_optional(&mut *transaction)
    .await;
    match reservation {
        Ok(Some((true, _))) => {}
        Ok(Some((false, Some(serialized)))) => {
            return serde_json::from_str(&serialized)
                .unwrap_or_else(|_| Response::error(&request.request_id, "storage_error"));
        }
        Ok(Some((false, None))) | Ok(None) => {
            return Response::error(&request.request_id, "duplicate_request");
        }
        Err(_) => return Response::error(&request.request_id, "storage_error"),
    }

    let response = dispatch_action(app, request, &mut transaction).await;
    if response.error.as_deref() == Some("storage_error") {
        return response;
    }
    let serialized = if response_contains_secret(&request.action, &response) {
        None
    } else {
        serde_json::to_string(&response).ok()
    };
    let completed = sqlx::query_scalar::<_, bool>(
        "SELECT identity.complete_idempotent_request($1, $2, $3::jsonb, $4)",
    )
    .bind(&request.request_id)
    .bind(&request.action)
    .bind(serialized)
    .bind(now_millis())
    .fetch_one(&mut *transaction)
    .await;
    if !matches!(completed, Ok(true)) {
        return Response::error(&request.request_id, "storage_error");
    }
    if transaction.commit().await.is_err() {
        return Response::error(&request.request_id, "storage_error");
    }
    response
}

async fn dispatch_action(app: &App, request: &Request, connection: &mut PgConnection) -> Response {
    match request.action.as_str() {
        "health" => empty_action(request, |_| Response::ok(&request.request_id)),
        "query_identity_directory" => identity_directory::query(request, connection).await,
        "manage_shadow_session" => shadow::manage(request, connection).await,
        "claim_identity_events" => identity_events::claim(request, connection).await,
        "ack_identity_events" => identity_events::ack(request, connection).await,
        "authenticate_credentials" => authenticate_credentials(app, request, connection).await,
        "apply_client_rate_limit" => apply_client_rate_limit(app, request, connection).await,
        "issue_session" => issue_session(app, request, connection).await,
        "validate_session" | "resolve_identity_context" => {
            validate_session(request, connection).await
        }
        "lock_screen" => screen_lock::lock(app, request, connection).await,
        "set_screen_lock" | "unlock_screen" => screen_lock::handle(app, request, connection).await,
        "refresh_session" => refresh_session(request, connection).await,
        "revoke_session" => revoke_session(request, connection).await,
        "issue_ticket" => issue_ticket(request, connection).await,
        "consume_ticket" | "redeem_ticket_receipt" => consume_ticket(request, connection).await,
        "revoke_ticket" => revoke_ticket(request, connection).await,
        "cleanup_expired" => cleanup_expired(app, request, connection).await,
        _ => Response::error(&request.request_id, "unsupported_action"),
    }
}

fn empty_action<F>(request: &Request, action: F) -> Response
where
    F: FnOnce(EmptyPayload) -> Response,
{
    match parse_payload::<EmptyPayload>(request) {
        Ok(payload) => action(payload),
        Err(_) => Response::error(&request.request_id, "invalid_request"),
    }
}

async fn authenticate_credentials(
    app: &App,
    request: &Request,
    connection: &mut PgConnection,
) -> Response {
    let payload = match parse_payload::<AuthenticateCredentialsPayload>(request) {
        Ok(payload) => payload,
        Err(_) => return Response::error(&request.request_id, "invalid_request"),
    };
    if payload
        .principal_id
        .as_deref()
        .is_some_and(|id| !is_safe_token(id, 64))
    {
        return Response::error(&request.request_id, "invalid_request");
    }
    let policy = payload.policy;
    if policy.is_some_and(|p| !p.valid()) {
        return Response::error(&request.request_id, "invalid_request");
    }
    let normalized_username = match normalize_username(&payload.username) {
        Some(value) => value,
        None => return Response::error(&request.request_id, "invalid_request"),
    };
    if !valid_password_input(&payload.password) {
        return Response::error(&request.request_id, "invalid_request");
    }
    let client_ip = match payload.client_ip.as_deref() {
        Some(value) => match normalize_client_ip(value) {
            Some(address) => Some(address),
            None => return Response::error(&request.request_id, "invalid_request"),
        },
        None => None,
    };
    let username_key = match hmac_digest(
        &app.config.security.hmac_secret,
        "login-rate-limit",
        &format!(
            "{}:{}",
            payload.principal_id.as_deref().unwrap_or("unknown"),
            normalized_username
        ),
    ) {
        Ok(key) => key,
        Err(_) => return Response::error(&request.request_id, "storage_error"),
    };
    let ip_key = match client_ip.as_deref() {
        Some(address) => match hmac_digest(
            &app.config.security.hmac_secret,
            "login-ip-rate-limit",
            address,
        ) {
            Ok(key) => Some(key),
            Err(_) => return Response::error(&request.request_id, "storage_error"),
        },
        None => None,
    };
    let now = now_millis();
    let mut retry_after_ms = if policy.is_some_and(|p| p.lock_count == 0) {
        0
    } else {
        login_lock_until(connection, &username_key, now)
            .await
            .unwrap_or(i64::MAX)
    };
    if let Some(ip_key) = ip_key.as_deref() {
        retry_after_ms = retry_after_ms.max(
            login_lock_until(connection, ip_key, now)
                .await
                .unwrap_or(i64::MAX),
        );
    }
    if retry_after_ms == i64::MAX {
        return Response::error(&request.request_id, "storage_error");
    }
    if retry_after_ms > now {
        return Response::error_with_data(
            &request.request_id,
            "rate_limited",
            serde_json::json!({
                "retryAfterSeconds": (retry_after_ms - now).saturating_add(999) / 1_000
            }),
        );
    }

    let credential = sqlx::query_as::<_, (String, String, String, i64, bool)>(
        "SELECT principal_id, username, password_hash, credential_version, enabled FROM identity.find_principal_credential($1, $2)",
    )
    .bind(payload.principal_id.as_deref())
    .bind(&normalized_username)
    .fetch_optional(&mut *connection)
    .await;
    let credential = match credential {
        Ok(value) => value.filter(|value| valid_password_hash(&value.2)),
        Err(_) => return Response::error(&request.request_id, "storage_error"),
    };
    let password_hash = credential
        .as_ref()
        .map(|value| value.2.as_str())
        .unwrap_or(&app.decoy_password_hash)
        .to_string();
    let supplied_password = payload.password;
    let permit = match Arc::clone(&app.password_checks).acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => return Response::error(&request.request_id, "storage_error"),
    };
    let verified = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_password(&supplied_password, &password_hash)
    })
    .await
    .ok()
    .unwrap_or(false);

    let Some((principal_id, username, _, credential_version, true)) = credential else {
        if record_login_failures(
            app,
            connection,
            &username_key,
            ip_key.as_deref(),
            now,
            policy,
        )
        .await
        .is_err()
        {
            return Response::error(&request.request_id, "storage_error");
        }
        return Response::error(&request.request_id, "credential_unauthorized");
    };
    if !verified {
        if record_login_failures(
            app,
            connection,
            &username_key,
            ip_key.as_deref(),
            now,
            policy,
        )
        .await
        .is_err()
        {
            return Response::error(&request.request_id, "storage_error");
        }
        return Response::error(&request.request_id, "credential_unauthorized");
    }

    let login_proof = generate_secret();
    let expires_at = now.saturating_add(
        app.config
            .authentication
            .login_proof_ttl_seconds
            .saturating_mul(1_000),
    );
    let issued = sqlx::query_scalar::<_, bool>(
        "SELECT identity.issue_login_proof($1, $2, $3, $4, $5, $6::text::inet)",
    )
    .bind(digest_secret(&login_proof))
    .bind(&principal_id)
    .bind(credential_version)
    .bind(expires_at)
    .bind(now)
    .bind(client_ip.as_deref())
    .fetch_one(&mut *connection)
    .await;
    if !matches!(issued, Ok(true))
        || clear_login_attempts(connection, &username_key, ip_key.as_deref())
            .await
            .is_err()
    {
        return Response::error(&request.request_id, "storage_error");
    }
    Response::ok_with_data(
        &request.request_id,
        serde_json::json!({
            "principalId": principal_id,
            "username": username,
            "credentialVersion": credential_version,
            "loginProof": login_proof,
            "expiresAt": expires_at
        }),
    )
}

async fn apply_client_rate_limit(
    app: &App,
    request: &Request,
    connection: &mut PgConnection,
) -> Response {
    let payload = match parse_payload::<ApplyClientRateLimitPayload>(request) {
        Ok(payload) => payload,
        Err(_) => return Response::error(&request.request_id, "invalid_request"),
    };
    let client_ip = match normalize_client_ip(&payload.client_ip) {
        Some(address) => address,
        None => return Response::error(&request.request_id, "invalid_request"),
    };
    let key = match hmac_digest(
        &app.config.security.hmac_secret,
        "login-ip-rate-limit",
        &client_ip,
    ) {
        Ok(key) => key,
        Err(_) => return Response::error(&request.request_id, "storage_error"),
    };
    let now = now_millis();
    if payload.outcome.enforces_existing_lock() {
        let locked_until = match login_lock_until(connection, &key, now).await {
            Ok(value) => value,
            Err(_) => return Response::error(&request.request_id, "storage_error"),
        };
        if locked_until > now {
            return rate_limited_response(request, locked_until, now);
        }
    }

    let result = match payload.outcome {
        ClientRateLimitOutcome::Check => Ok(()),
        ClientRateLimitOutcome::Failure => {
            record_client_rate_limit_failure(app, connection, &key, payload.scope, now).await
        }
        ClientRateLimitOutcome::Success => clear_login_attempts(connection, &key, None).await,
    };
    match result {
        Ok(()) => Response::ok(&request.request_id),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

async fn issue_session(app: &App, request: &Request, connection: &mut PgConnection) -> Response {
    let payload = match parse_payload::<IssueSessionPayload>(request) {
        Ok(payload) => payload,
        Err(_) => return Response::error(&request.request_id, "invalid_request"),
    };
    let now = now_millis();
    // 登录证明使用 32 字节随机数的 base64url 编码，首字符也可能是 - 或 _。
    if !is_session_digest(&payload.login_proof)
        || !is_safe_token(&payload.principal_id, 64)
        || payload.session_epoch < 0
        || payload.authz_version_snapshot < 0
        || payload.expires_at <= now
        || payload.absolute_expires_at < payload.expires_at
        || payload.absolute_expires_at - now > MAX_SESSION_LIFETIME_MS
    {
        return Response::error(&request.request_id, "invalid_request");
    }
    let raw_session_token = generate_secret();
    let session_id = match session_digest(
        &app.config.security.session_digest_secret,
        &raw_session_token,
    ) {
        Ok(session_id) => session_id,
        Err(_) => return Response::error(&request.request_id, "storage_error"),
    };
    let issued = sqlx::query_scalar::<_, bool>(
        "SELECT identity.issue_session($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&session_id)
    .bind(digest_secret(&payload.login_proof))
    .bind(&payload.principal_id)
    .bind(payload.authz_version_snapshot)
    .bind(now)
    .bind(payload.expires_at)
    .bind(payload.absolute_expires_at)
    .bind(payload.session_epoch)
    .fetch_one(&mut *connection)
    .await;
    match issued {
        Ok(true) => Response::ok_with_data(
            &request.request_id,
            serde_json::json!({
                "rawSessionToken": raw_session_token,
                "sessionId": session_id,
                "principalId": payload.principal_id,
                "authzVersionSnapshot": payload.authz_version_snapshot,
                "createdAt": now,
                "expiresAt": payload.expires_at,
                "absoluteExpiresAt": payload.absolute_expires_at
            }),
        ),
        Ok(false) => Response::error(&request.request_id, "unauthorized"),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

async fn validate_session(request: &Request, connection: &mut PgConnection) -> Response {
    validate_session_with_store(request, connection, now_millis()).await
}

async fn validate_session_with_store<S: SessionStore>(
    request: &Request,
    store: &mut S,
    now_ms: i64,
) -> Response {
    let payload = match parse_payload::<SessionPayload>(request) {
        Ok(payload) => payload,
        Err(_) => return Response::error(&request.request_id, "invalid_request"),
    };
    if !is_session_digest(&payload.session_id) {
        return Response::error(&request.request_id, "invalid_request");
    }
    session_response(request, store, &payload.session_id, now_ms).await
}

async fn session_response<S: SessionStore>(
    request: &Request,
    store: &mut S,
    session_id: &str,
    now_ms: i64,
) -> Response {
    match store.find_active_session(session_id, now_ms).await {
        Ok(Some(session)) => Response::ok_with_data(
            &request.request_id,
            serde_json::json!({
                "sessionId": session.session_id,
                "tenantId": session.tenant_id,
                "passwordChangedAt": session.password_changed_at,
                "loginIp": session.login_ip,
                "lockPasswordSet": session.lock_password_set,
                "screenLockId": session.screen_lock_id,
                "principalId": session.principal_id,
                "authzVersionSnapshot": session.authz_version_snapshot,
                "createdAt": session.created_at,
                "sessionEpoch": session.session_epoch,
                "expiresAt": session.expires_at,
                "absoluteExpiresAt": session.absolute_expires_at
            }),
        ),
        Ok(None) => Response::error(&request.request_id, "unauthorized"),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

async fn refresh_session(request: &Request, connection: &mut PgConnection) -> Response {
    let payload = match parse_payload::<RefreshSessionPayload>(request) {
        Ok(payload) => payload,
        Err(_) => return Response::error(&request.request_id, "invalid_request"),
    };
    let now = now_millis();
    if !is_session_digest(&payload.session_id)
        || payload.authz_version_snapshot < 0
        || payload.expires_at <= now
        || payload.expires_at - now > MAX_SESSION_LIFETIME_MS
    {
        return Response::error(&request.request_id, "invalid_request");
    }
    let row = sqlx::query_as::<_, (String, i64, i64)>(
        "SELECT principal_id, expires_at, absolute_expires_at FROM identity.refresh_session($1, $2, $3, $4)",
    )
    .bind(&payload.session_id)
    .bind(payload.authz_version_snapshot)
    .bind(now)
    .bind(payload.expires_at)
    .fetch_optional(&mut *connection)
    .await;
    match row {
        Ok(Some((principal_id, expires_at, absolute_expires_at))) => Response::ok_with_data(
            &request.request_id,
            serde_json::json!({
                "principalId": principal_id,
                "expiresAt": expires_at,
                "absoluteExpiresAt": absolute_expires_at
            }),
        ),
        Ok(None) => Response::error(&request.request_id, "unauthorized"),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

async fn revoke_session(request: &Request, connection: &mut PgConnection) -> Response {
    let payload = match parse_payload::<SessionPayload>(request) {
        Ok(payload) => payload,
        Err(_) => return Response::error(&request.request_id, "invalid_request"),
    };
    if !is_session_digest(&payload.session_id) {
        return Response::error(&request.request_id, "invalid_request");
    }
    let result = sqlx::query_scalar::<_, bool>("SELECT identity.revoke_session($1, $2)")
        .bind(&payload.session_id)
        .bind(now_millis())
        .fetch_one(&mut *connection)
        .await;
    match result {
        Ok(revoked) => Response::ok_with_data(
            &request.request_id,
            serde_json::json!({
                "revoked": revoked
            }),
        ),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

async fn issue_ticket(request: &Request, connection: &mut PgConnection) -> Response {
    let payload = match parse_payload::<IssueTicketPayload>(request) {
        Ok(payload) => payload,
        Err(_) => return Response::error(&request.request_id, "invalid_request"),
    };
    if !is_session_digest(&payload.session_id)
        || !is_safe_token(&payload.user_id, 64)
        || !is_safe_token(&payload.device_id, 64)
        || !is_safe_token(&payload.protocol, 32)
        || !is_safe_token(&payload.source_session_id, 128)
        || !(1..=300).contains(&payload.ttl_seconds)
    {
        return Response::error(&request.request_id, "invalid_request");
    }
    let ticket = generate_secret();
    let now = now_millis();
    let expires_at = now.saturating_add(payload.ttl_seconds.saturating_mul(1_000));
    let result = sqlx::query_scalar::<_, bool>(
        "SELECT identity.issue_ticket($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(digest_secret(&ticket))
    .bind(&payload.session_id)
    .bind(&payload.user_id)
    .bind(&payload.device_id)
    .bind(&payload.protocol)
    .bind(&payload.source_session_id)
    .bind(expires_at)
    .bind(now)
    .fetch_one(&mut *connection)
    .await;
    match result {
        Ok(true) => Response::ok_with_data(
            &request.request_id,
            serde_json::json!({
                "ticket": ticket,
                "sessionId": payload.session_id,
                "principalId": payload.user_id,
                "deviceId": payload.device_id,
                "protocol": payload.protocol,
                "expiresAt": expires_at
            }),
        ),
        Ok(false) => Response::error(&request.request_id, "unauthorized"),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

async fn consume_ticket(request: &Request, connection: &mut PgConnection) -> Response {
    let payload = match parse_payload::<ConsumeTicketPayload>(request) {
        Ok(payload) => payload,
        Err(_) => return Response::error(&request.request_id, "invalid_request"),
    };
    if !is_session_digest(&payload.ticket)
        || !is_session_digest(&payload.session_id)
        || !is_safe_token(&payload.device_id, 64)
        || !is_safe_token(&payload.protocol, 32)
        || !is_safe_token(&payload.source_session_id, 128)
    {
        return Response::error(&request.request_id, "invalid_request");
    }
    let receipt = (request.action == "consume_ticket").then(generate_secret);
    let sql = if receipt.is_some() {
        "SELECT * FROM identity.consume_ticket($1, $7, $2, $3, $4, $5, $6)"
    } else {
        "SELECT * FROM identity.redeem_ticket_receipt($1, $2, $3, $4, $5, $6)"
    };
    let mut query = sqlx::query_as::<_, (String, String, i64, String, String, i64)>(sql)
        .bind(digest_secret(&payload.ticket))
        .bind(now_millis())
        .bind(&payload.session_id)
        .bind(&payload.device_id)
        .bind(&payload.protocol)
        .bind(&payload.source_session_id);
    if let Some(value) = &receipt {
        query = query.bind(digest_secret(value));
    }
    let row = query.fetch_optional(&mut *connection).await;
    match row {
        Ok(Some(_)) if receipt.is_some() => {
            Response::ok_with_data(&request.request_id, serde_json::json!({"receipt": receipt}))
        }
        Ok(Some((session_id, principal_id, authz_version, device_id, protocol, expires_at))) => {
            Response::ok_with_data(
                &request.request_id,
                serde_json::json!({
                    "sessionId": session_id,
                    "principalId": principal_id,
                    "authzVersionSnapshot": authz_version,
                    "deviceId": device_id,
                    "protocol": protocol,
                    "expiresAt": expires_at
                }),
            )
        }
        Ok(None) => Response::error(&request.request_id, "unauthorized"),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

async fn revoke_ticket(request: &Request, connection: &mut PgConnection) -> Response {
    let payload = match parse_payload::<TicketPayload>(request) {
        Ok(payload) => payload,
        Err(_) => return Response::error(&request.request_id, "invalid_request"),
    };
    if !is_session_digest(&payload.ticket) {
        return Response::error(&request.request_id, "invalid_request");
    }
    let result = sqlx::query_scalar::<_, bool>("SELECT identity.revoke_ticket($1, $2)")
        .bind(digest_secret(&payload.ticket))
        .bind(now_millis())
        .fetch_one(&mut *connection)
        .await;
    match result {
        Ok(revoked) => Response::ok_with_data(
            &request.request_id,
            serde_json::json!({
                "revoked": revoked
            }),
        ),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

async fn cleanup_expired(app: &App, request: &Request, connection: &mut PgConnection) -> Response {
    let payload = match parse_payload::<CleanupPayload>(request) {
        Ok(payload) => payload,
        Err(_) => return Response::error(&request.request_id, "invalid_request"),
    };
    let retention_seconds = payload
        .retention_seconds
        .unwrap_or(app.config.authentication.cleanup_retention_seconds);
    if !(0..=2_592_000).contains(&retention_seconds) {
        return Response::error(&request.request_id, "invalid_request");
    }
    let row = sqlx::query_as::<_, (i64, i64, i64, i64, i64, i64)>(
        "SELECT deleted_proofs, deleted_sessions, deleted_tickets, deleted_nonces, deleted_idempotency, deleted_attempts FROM identity.cleanup_expired($1, $2)",
    )
    .bind(now_millis())
    .bind(retention_seconds.saturating_mul(1_000))
    .fetch_one(&mut *connection)
    .await;
    match row {
        Ok((proofs, sessions, tickets, nonces, idempotency, attempts)) => Response::ok_with_data(
            &request.request_id,
            serde_json::json!({
                "deletedProofs": proofs,
                "deletedSessions": sessions,
                "deletedTickets": tickets,
                "deletedNonces": nonces,
                "deletedIdempotency": idempotency,
                "deletedAttempts": attempts
            }),
        ),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

fn parse_payload<T: DeserializeOwned>(request: &Request) -> serde_json::Result<T> {
    serde_json::from_value(request.payload.clone())
}

fn response_contains_secret(action: &str, response: &Response) -> bool {
    response.ok
        && matches!(
            action,
            "authenticate_credentials"
                | "issue_session"
                | "issue_ticket"
                | "consume_ticket"
                | "redeem_ticket_receipt"
        )
}

fn semantic_request_hash(request: &Request, secret: &str) -> anyhow::Result<Vec<u8>> {
    let semantic = serde_json::json!({
        "version": request.version,
        "action": &request.action,
        "payload": &request.payload,
        "actorId": &request.actor_id
    });
    hmac_digest_bytes(
        secret,
        "auth-request-idempotency",
        &serde_json::to_vec(&semantic)?,
    )
}

fn action_allowed_for_peer(peer: &str, action: &str) -> bool {
    match peer {
        RDAEMON_USER => matches!(
            action,
            "health"
                | "prepare_credential"
                | "query_identity_directory"
                | "manage_shadow_session"
                | "claim_identity_events"
                | "ack_identity_events"
                | "authenticate_credentials"
                | "apply_client_rate_limit"
                | "issue_session"
                | "validate_session"
                | "resolve_identity_context"
                | "lock_screen"
                | "set_screen_lock"
                | "unlock_screen"
                | "refresh_session"
                | "revoke_session"
                | "issue_ticket"
                | "redeem_ticket_receipt"
                | "revoke_ticket"
                | "cleanup_expired"
        ),
        GATEWAY_USER => matches!(action, "health" | "consume_ticket"),
        _ => false,
    }
}

fn normalize_client_ip(value: &str) -> Option<String> {
    value
        .parse::<IpAddr>()
        .ok()
        .map(|address| address.to_string())
}

fn normalize_username(username: &str) -> Option<String> {
    if username.chars().any(|character| character.is_control()) {
        return None;
    }
    let trimmed = username.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase();
    (normalized.len() <= 128).then_some(normalized)
}

fn valid_password_input(password: &str) -> bool {
    !password.is_empty()
        && password.len() <= MAX_PASSWORD_BYTES
        && !password.chars().any(|character| character.is_control())
}

fn valid_bootstrap_password(password: &str) -> bool {
    if !(16..=MAX_PASSWORD_BYTES).contains(&password.len())
        || password.chars().any(char::is_control)
    {
        return false;
    }
    let classes = [
        password.chars().any(char::is_lowercase),
        password.chars().any(char::is_uppercase),
        password.chars().any(|character| character.is_ascii_digit()),
        password
            .chars()
            .any(|character| !character.is_alphanumeric()),
    ];
    classes.into_iter().filter(|present| *present).count() >= 3
}

fn is_safe_token(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.chars().enumerate().all(|(index, character)| {
            character.is_ascii_alphanumeric()
                || index > 0 && matches!(character, '.' | '_' | ':' | '-')
        })
}

fn is_session_digest(value: &str) -> bool {
    value.len() == 43
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
}

fn valid_trace_context(traceparent: Option<&str>, tracestate: Option<&str>) -> bool {
    TraceContext {
        traceparent: traceparent.map(str::to_owned),
        tracestate: tracestate.map(str::to_owned),
    }
    .validate()
    .is_ok()
}

fn hmac_digest(secret: &str, context: &str, value: &str) -> anyhow::Result<Vec<u8>> {
    hmac_digest_bytes(secret, context, value.as_bytes())
}

fn hmac_digest_bytes(secret: &str, context: &str, value: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())?;
    mac.update(context.as_bytes());
    mac.update(b":");
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn verify_password(password: &str, password_hash: &str) -> bool {
    let Ok(parsed_hash) = PasswordHash::new(password_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok()
}

async fn hash_password_with_budget(
    app: &App,
    password: String,
    previous: Vec<String>,
) -> anyhow::Result<Option<String>> {
    let permit = Arc::clone(&app.password_checks)
        .acquire_owned()
        .await
        .map_err(|_| anyhow!("密码工作预算已关闭"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if previous.iter().any(|hash| verify_password(&password, hash)) {
            return Ok(None);
        }
        Argon2::default()
            .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .map(|hash| Some(hash.to_string()))
            .map_err(|_| anyhow!("无法生成密码哈希"))
    })
    .await
    .map_err(|_| anyhow!("密码哈希任务失败"))?
}

fn valid_password_hash(password_hash: &str) -> bool {
    let Ok(parsed_hash) = PasswordHash::new(password_hash) else {
        return false;
    };
    parsed_hash.algorithm.as_str() == "argon2id"
        && parsed_hash.version == Some(19)
        && parsed_hash
            .params
            .get_decimal("m")
            .is_some_and(|value| (19_456..=65_536).contains(&value))
        && parsed_hash
            .params
            .get_decimal("t")
            .is_some_and(|value| (2..=5).contains(&value))
        && parsed_hash
            .params
            .get_decimal("p")
            .is_some_and(|value| (1..=4).contains(&value))
}

fn generate_decoy_password_hash() -> anyhow::Result<String> {
    let decoy_secret = generate_secret();
    Argon2::default()
        .hash_password(decoy_secret.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|hash| hash.to_string())
        .map_err(|_| anyhow!("无法生成 decoy password hash"))
}

async fn login_lock_until(
    connection: &mut PgConnection,
    key_hash: &[u8],
    now: i64,
) -> anyhow::Result<i64> {
    Ok(
        sqlx::query_scalar::<_, Option<i64>>("SELECT identity.get_login_lock($1, $2)")
            .bind(key_hash)
            .bind(now)
            .fetch_one(&mut *connection)
            .await?
            .unwrap_or(0),
    )
}

async fn record_login_failures(
    app: &App,
    connection: &mut PgConnection,
    username_key: &[u8],
    ip_key: Option<&[u8]>,
    now: i64,
    policy: Option<password_policy::PasswordPolicy>,
) -> anyhow::Result<()> {
    if !policy.is_some_and(|p| p.lock_count == 0) {
        record_login_failure(app, connection, username_key, "username", now, policy).await?;
    }
    if let Some(ip_key) = ip_key {
        record_login_failure(app, connection, ip_key, "client_ip", now, None).await?;
    }
    Ok(())
}

async fn record_login_failure(
    app: &App,
    connection: &mut PgConnection,
    key_hash: &[u8],
    dimension: &str,
    now: i64,
    policy: Option<password_policy::PasswordPolicy>,
) -> anyhow::Result<()> {
    sqlx::query(
        "SELECT failed_count, locked_until FROM identity.record_login_failure($1, $2, $3, $4, $5, $6)",
    )
    .bind(key_hash)
    .bind(dimension)
    .bind(now)
    .bind(
        app.config
            .authentication
            .failure_window_seconds
            .saturating_mul(1_000),
    )
    .bind(
        policy.map_or(app.config.authentication.lock_seconds, |p| {
            i64::from(p.lock_minutes) * 60
        }) * 1000,
    )
    .bind(
        policy.map_or(app.config.authentication.max_failed_attempts, |p| {
            p.lock_count as i32
        }),
    )
    .execute(&mut *connection)
    .await?;
    Ok(())
}

async fn record_client_rate_limit_failure(
    app: &App,
    connection: &mut PgConnection,
    key_hash: &[u8],
    scope: ClientRateLimitScope,
    now: i64,
) -> anyhow::Result<()> {
    sqlx::query(
        "SELECT failed_count, locked_until FROM identity.record_client_rate_limit_failure($1, $2, $3, $4, $5, $6)",
    )
    .bind(key_hash)
    .bind(scope.as_str())
    .bind(now)
    .bind(
        app.config
            .authentication
            .failure_window_seconds
            .saturating_mul(1_000),
    )
    .bind(app.config.authentication.lock_seconds.saturating_mul(1_000))
    .bind(app.config.authentication.max_failed_attempts)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

fn rate_limited_response(request: &Request, locked_until: i64, now: i64) -> Response {
    Response::error_with_data(
        &request.request_id,
        "rate_limited",
        serde_json::json!({
            "retryAfterSeconds": (locked_until - now).saturating_add(999) / 1_000
        }),
    )
}

async fn clear_login_attempts(
    connection: &mut PgConnection,
    username_key: &[u8],
    ip_key: Option<&[u8]>,
) -> anyhow::Result<()> {
    if let Some(ip_key) = ip_key {
        sqlx::query("SELECT identity.clear_login_attempts(ARRAY[$1::bytea, $2::bytea])")
            .bind(username_key)
            .bind(ip_key)
            .execute(&mut *connection)
            .await?;
    } else {
        sqlx::query("SELECT identity.clear_login_attempts(ARRAY[$1::bytea])")
            .bind(username_key)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

fn generate_secret() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn digest_secret(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.as_bytes()).to_vec()
}

fn session_digest(secret: &str, raw_session_token: &str) -> anyhow::Result<String> {
    let digest = hmac_digest(secret, "main-session", raw_session_token)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest))
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(i64::MAX)
}

#[cfg(unix)]
fn resolve_allowed_peer_uids(allowed_users: &[String]) -> anyhow::Result<HashMap<u32, String>> {
    let mut allowed_peer_uids = HashMap::with_capacity(allowed_users.len());
    for username in allowed_users {
        let uid = resolve_user_uid(username)?;
        if allowed_peer_uids.insert(uid, username.clone()).is_some() {
            bail!("IdentityExecutor allowedUsers 必须映射到不同系统账户");
        }
    }
    Ok(allowed_peer_uids)
}

#[cfg(unix)]
fn resolve_user_uid(username: &str) -> anyhow::Result<u32> {
    use std::ffi::CString;
    let name = CString::new(username)?;
    let passwd = unsafe { libc::getpwnam(name.as_ptr()) };
    if passwd.is_null() {
        bail!("系统用户不存在")
    }
    Ok(unsafe { (*passwd).pw_uid })
}

#[cfg(unix)]
fn resolve_group_gid(group_name: &str) -> anyhow::Result<u32> {
    use std::ffi::CString;
    let name = CString::new(group_name)?;
    let group = unsafe { libc::getgrnam(name.as_ptr()) };
    if group.is_null() {
        bail!("系统用户组不存在")
    }
    Ok(unsafe { (*group).gr_gid })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn client_json_signature_survives_executor_deserialization() {
        let secret = "a".repeat(48);
        let mut value = serde_json::json!({
            "version": 1, "requestId": "request-1234567890", "nonce": "nonce-1234567890123456",
            "iat": 1000, "exp": 1030, "action": "health", "payload": {}, "actorId": "adms-rdaemon"
        });
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(&canonical_json_bytes(&value).unwrap());
        value["signature"] = Value::String(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()),
        );
        let request: Request = serde_json::from_value(value).unwrap();
        verify_request_signature(&secret, &request, 1000).unwrap();
        assert_eq!(
            verify_request_signature(&"b".repeat(48), &request, 1000)
                .unwrap_err()
                .to_string(),
            "signature_mismatch"
        );
        assert_eq!(
            verify_request_signature(&secret, &request, 1031)
                .unwrap_err()
                .to_string(),
            "time_window_invalid"
        );
        let mut invalid = request.clone();
        invalid.nonce.clear();
        assert_eq!(
            verify_request_signature(&secret, &invalid, 1000)
                .unwrap_err()
                .to_string(),
            "metadata_invalid"
        );
    }

    #[derive(Default)]
    struct FakeSessionStore {
        sessions: HashMap<String, SessionRecord>,
        calls: Vec<(String, i64)>,
    }

    impl SessionStore for FakeSessionStore {
        async fn find_active_session(
            &mut self,
            session_id: &str,
            now_ms: i64,
        ) -> Result<Option<SessionRecord>, sqlx::Error> {
            self.calls.push((session_id.to_string(), now_ms));
            Ok(self.sessions.get(session_id).cloned())
        }
    }

    fn request_with_payload(action: &str, payload: Value) -> Request {
        Request {
            version: PROTOCOL_VERSION,
            request_id: "request-1".to_string(),
            nonce: "0123456789abcdef".to_string(),
            iat: 1,
            exp: 2,
            signature: "signature".to_string(),
            action: action.to_string(),
            payload,
            actor_id: None,
            traceparent: None,
            tracestate: None,
        }
    }

    #[test]
    fn versioned_request_rejects_unknown_outer_fields() {
        let request = serde_json::from_value::<Request>(serde_json::json!({
            "version": 1,
            "requestId": "request-1",
            "nonce": "0123456789abcdef",
            "iat": 1,
            "exp": 2,
            "signature": "signature",
            "action": "health",
            "payload": {},
            "unexpected": true
        }));
        assert!(request.is_err());
    }

    #[test]
    fn action_payload_rejects_unknown_fields() {
        let payload = serde_json::from_value::<AuthenticateCredentialsPayload>(serde_json::json!({
            "username": "operator",
            "password": "Passw0rd",
            "unexpected": true
        }));
        assert!(payload.is_err());
    }

    #[test]
    fn credential_payloads_reject_hashes_unknown_fields_and_version_skips() {
        let create = serde_json::from_value::<credential_changes::Prepare>(serde_json::json!({
            "principalId": "principal-1",
            "username": "operator",
            "passwordHash": "$argon2id$caller-controlled",
            "enabled": true,
            "credentialVersion": 0
        }));
        assert!(create.is_err());

        let advance = serde_json::from_value::<credential_changes::Prepare>(serde_json::json!({
            "principalId": "principal-1",
            "username": "operator",
            "password": "Passw0rd",
            "enabled": true,
            "expectedCredentialVersion": 2,
            "credentialVersion": 4,
            "unexpected": true
        }));
        assert!(advance.is_err());
    }

    #[test]
    fn bootstrap_reader_rejects_terminal_unknown_fields_and_oversized_input() {
        let valid = serde_json::json!({
            "principalId": BOOTSTRAP_PRINCIPAL_ID,
            "tenantId": uuid::Uuid::new_v4(),
            "username": BOOTSTRAP_USERNAME,
            "password": "Strong-Bootstrap-Password-2026",
            "enabled": true,
            "credentialVersion": BOOTSTRAP_CREDENTIAL_VERSION
        });
        let serialized = serde_json::to_vec(&valid).expect("serialize bootstrap input");
        assert!(read_bootstrap_credential(true, Cursor::new(&serialized)).is_err());

        let mut unknown = valid;
        unknown["unexpected"] = Value::Bool(true);
        assert!(
            read_bootstrap_credential(
                false,
                Cursor::new(serde_json::to_vec(&unknown).expect("serialize unknown input")),
            )
            .is_err()
        );
        assert!(
            read_bootstrap_credential(
                false,
                Cursor::new(vec![b'x'; MAX_BOOTSTRAP_INPUT_BYTES + 1]),
            )
            .is_err()
        );
    }

    #[test]
    fn bootstrap_validation_requires_fixed_identity_and_strong_password() {
        let valid = BootstrapCredentialInput {
            tenant_id: uuid::Uuid::new_v4(),
            principal_id: BOOTSTRAP_PRINCIPAL_ID.to_string(),
            username: BOOTSTRAP_USERNAME.to_string(),
            password: "Strong-Bootstrap-Password-2026".to_string(),
            enabled: true,
            credential_version: BOOTSTRAP_CREDENTIAL_VERSION,
        };
        assert!(validate_bootstrap_credential(&valid).is_ok());

        for invalid in [
            BootstrapCredentialInput {
                tenant_id: uuid::Uuid::nil(),
                ..valid.clone()
            },
            BootstrapCredentialInput {
                principal_id: "user-attacker".to_string(),
                ..valid.clone()
            },
            BootstrapCredentialInput {
                username: "root".to_string(),
                ..valid.clone()
            },
            BootstrapCredentialInput {
                enabled: false,
                ..valid.clone()
            },
            BootstrapCredentialInput {
                credential_version: BOOTSTRAP_CREDENTIAL_VERSION + 1,
                ..valid.clone()
            },
            BootstrapCredentialInput {
                password: "alllowercase".to_string(),
                ..valid.clone()
            },
        ] {
            assert!(validate_bootstrap_credential(&invalid).is_err());
        }
    }

    #[test]
    fn client_rate_limit_payload_rejects_unknown_fields_and_enums() {
        let unknown_field =
            serde_json::from_value::<ApplyClientRateLimitPayload>(serde_json::json!({
                "clientIp": "203.0.113.7",
                "scope": "registration",
                "outcome": "check",
                "unexpected": true
            }));
        assert!(unknown_field.is_err());

        for (scope, outcome) in [("password_reset", "check"), ("registration", "allow")] {
            let payload =
                serde_json::from_value::<ApplyClientRateLimitPayload>(serde_json::json!({
                    "clientIp": "203.0.113.7",
                    "scope": scope,
                    "outcome": outcome
                }));
            assert!(payload.is_err());
        }
    }

    #[test]
    fn client_rate_limit_ip_is_canonical_and_bounded_by_ip_parser() {
        assert_eq!(
            normalize_client_ip("203.0.113.7").as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            normalize_client_ip("0:0:0:0:0:0:0:1").as_deref(),
            Some("::1")
        );
        assert!(normalize_client_ip(" 203.0.113.7 ").is_none());
        assert!(normalize_client_ip("not-an-ip").is_none());
        assert!(normalize_client_ip(&"1".repeat(256)).is_none());
    }

    #[test]
    fn successful_client_operation_can_clear_an_existing_lock() {
        assert!(ClientRateLimitOutcome::Check.enforces_existing_lock());
        assert!(ClientRateLimitOutcome::Failure.enforces_existing_lock());
        assert!(!ClientRateLimitOutcome::Success.enforces_existing_lock());
    }

    #[test]
    fn invalid_action_payload_maps_to_stable_protocol_error() {
        let request = Request {
            version: PROTOCOL_VERSION,
            request_id: "request-invalid-payload".to_string(),
            nonce: "0123456789abcdef".to_string(),
            iat: 1,
            exp: 2,
            signature: "signature".to_string(),
            action: "health".to_string(),
            payload: serde_json::json!({"unexpected": true}),
            actor_id: None,
            traceparent: None,
            tracestate: None,
        };

        let response = empty_action(&request, |_| Response::ok(&request.request_id));

        assert!(!response.ok);
        assert_eq!(response.request_id, request.request_id);
        assert_eq!(response.error.as_deref(), Some("invalid_request"));
    }

    #[test]
    fn issue_session_rejects_caller_supplied_token_and_created_at() {
        let payload = serde_json::from_value::<IssueSessionPayload>(serde_json::json!({
            "loginProof": "proof-token",
            "principalId": "principal-1",
            "authzVersionSnapshot": 1,
            "expiresAt": 2,
            "absoluteExpiresAt": 3,
            "sessionEpoch": 1,
            "sessionId": "caller-controlled",
            "createdAt": 1
        }));
        assert!(payload.is_err());
    }

    #[test]
    fn username_normalization_is_stable_and_bounded() {
        assert_eq!(
            normalize_username("  Operator  ").as_deref(),
            Some("operator")
        );
        assert!(normalize_username("\noperator").is_none());
        assert!(normalize_username("operator\nname").is_none());
        assert!(normalize_username(&"a".repeat(129)).is_none());
    }

    #[test]
    fn peer_actions_are_default_deny() {
        for action in [
            "prepare_credential",
            "manage_shadow_session",
            "claim_identity_events",
            "ack_identity_events",
        ] {
            assert!(action_allowed_for_peer(RDAEMON_USER, action));
            assert!(!action_allowed_for_peer(GATEWAY_USER, action));
        }
        assert!(!action_allowed_for_peer(RDAEMON_USER, "create_credential"));
        assert!(action_allowed_for_peer(GATEWAY_USER, "consume_ticket"));
        assert!(!action_allowed_for_peer(RDAEMON_USER, "consume_ticket"));
        assert!(!action_allowed_for_peer(
            GATEWAY_USER,
            "redeem_ticket_receipt"
        ));
        assert!(action_allowed_for_peer(
            RDAEMON_USER,
            "redeem_ticket_receipt"
        ));
        assert!(!action_allowed_for_peer(
            GATEWAY_USER,
            "resolve_identity_context"
        ));
        assert!(!action_allowed_for_peer(GATEWAY_USER, "issue_session"));
        let directory = "query_identity_directory";
        assert!(action_allowed_for_peer(RDAEMON_USER, directory));
        assert!(!action_allowed_for_peer(GATEWAY_USER, directory));
        assert!(!action_allowed_for_peer("unknown", "health"));
    }

    #[test]
    fn password_hash_contract_rejects_unbounded_argon2_cost() {
        assert!(valid_password_hash(
            "$argon2id$v=19$m=19456,t=2,p=1$Hof+1p0uOu9Lf0Q0eX2TXg$7M1C5zhDReUnM2H2vCXFNxHgAVRK2/vVO3B9ee3WPs8"
        ));
        assert!(!valid_password_hash(
            "$argon2id$v=19$m=1048576,t=2,p=1$Hof+1p0uOu9Lf0Q0eX2TXg$7M1C5zhDReUnM2H2vCXFNxHgAVRK2/vVO3B9ee3WPs8"
        ));
        assert!(!valid_password_hash(
            "$argon2i$v=19$m=19456,t=2,p=1$Hof+1p0uOu9Lf0Q0eX2TXg$7M1C5zhDReUnM2H2vCXFNxHgAVRK2/vVO3B9ee3WPs8"
        ));
    }

    #[test]
    fn trace_context_validation_rejects_malformed_values() {
        assert!(valid_trace_context(
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            Some("vendor=value"),
        ));
        assert!(!valid_trace_context(
            Some("00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            None,
        ));
        assert!(!valid_trace_context(
            Some("00-00000000000000000000000000000000-0000000000000000-01"),
            None,
        ));
        assert!(!valid_trace_context(None, Some("vendor=value\nsecret")));
    }

    #[test]
    fn ticket_accepts_entire_generated_base64url_alphabet() {
        for prefix in ["-", "_", "a", "0"] {
            let ticket = format!("{prefix}{}", "a".repeat(42));
            assert!(is_session_digest(&ticket));
        }
        for ticket in [
            "".to_string(),
            "a".repeat(42),
            "a".repeat(44),
            format!(".{}", "a".repeat(42)),
        ] {
            assert!(!is_session_digest(&ticket));
        }
    }

    #[test]
    fn session_digest_is_stable_domain_separated_and_safe() {
        let digest = session_digest(
            "session-digest-secret-change-before-production-32-bytes",
            "raw-session-token",
        )
        .expect("session digest");
        assert!(is_session_digest(&digest));
        assert_eq!(digest.len(), 43);
    }

    #[tokio::test]
    async fn rebuilt_session_digest_is_rejected_by_validate_session_action() {
        let raw_token = "raw-session-token";
        let old_digest = session_digest(
            "old-session-digest-secret-change-before-production-32-bytes",
            raw_token,
        )
        .expect("old session digest");
        let rebuilt_digest = session_digest(
            "rebuilt-session-digest-secret-change-before-production-32-bytes",
            raw_token,
        )
        .expect("rebuilt session digest");

        assert_ne!(old_digest, rebuilt_digest);
        let tenant_id = uuid::Uuid::new_v4();
        let mut store = FakeSessionStore::default();
        store.sessions.insert(
            old_digest.clone(),
            SessionRecord {
                tenant_id,
                screen_lock_id: None,
                lock_password_set: false,
                login_ip: None,
                password_changed_at: 1,
                session_epoch: 1,
                session_id: "old-session-record".to_string(),
                principal_id: "user-1".to_string(),
                authz_version_snapshot: 1,
                created_at: 1,
                expires_at: 10_000,
                absolute_expires_at: 20_000,
            },
        );
        let request = request_with_payload(
            "validate_session",
            serde_json::json!({"sessionId": rebuilt_digest.clone()}),
        );

        let response = validate_session_with_store(&request, &mut store, 2).await;

        assert!(!response.ok);
        assert_eq!(response.error.as_deref(), Some("unauthorized"));
        assert_eq!(store.calls, [(rebuilt_digest, 2)]);
        let request = request_with_payload(
            "resolve_identity_context",
            serde_json::json!({"sessionId": old_digest}),
        );
        let response = validate_session_with_store(&request, &mut store, 2).await;
        assert!(response.ok);
        assert_eq!(response.data.unwrap()["tenantId"], tenant_id.to_string());
    }
}
