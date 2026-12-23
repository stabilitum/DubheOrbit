//! ADMS 统一通知执行面。
//!
//! RDaemon 和 SNMP-Watcher 只通过受限 Unix socket 提交通知意图；
//! 本进程持有 SMTP/Webhook/SMS 适配器配置，执行 endpoint allowlist、幂等、重试分类和签名。
//! 外发件箱仍由产生事件的执行面持有，本服务不访问其他执行面的数据库。

mod receipt;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use hmac::{Hmac, Mac};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};

type HmacSha256 = Hmac<Sha256>;
const SOCKET_PATH: &str = "/run/devicemanage/notification-executor/control.sock";
const SOCKET_GROUP: &str = "adms-notify-client";
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_CLOCK_SKEW_SECONDS: i64 = 30;
const RECEIPTS: &str = "/var/lib/adms-notification-receipts";
/// 入站读取期限。对齐 StorageExecutor 的 5s；无此期限时，已通过 UID 校验的调用方
/// 只要连上后不发送任何字节，就能让该连接的任务与缓冲无限期驻留。
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// 整条连接（读 + 验签 + 外发 + 写响应）的总期限上界。
/// 外发侧 HTTP 客户端自身超时为 15s，故此处取更大的值以避免误杀正常投递。
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
/// 在途连接上限。超过即直接拒绝，避免无限 spawn 放大内存与下游并发。
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    server: ServerConfig,
    security: SecurityConfig,
    #[serde(default)]
    smtp: Option<SmtpConfig>,
    #[serde(default)]
    webhooks: Vec<HttpAdapterConfig>,
    #[serde(default)]
    sms: Vec<HttpAdapterConfig>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServerConfig {
    socket_path: String,
    #[serde(default = "default_allowed_users")]
    allowed_users: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecurityConfig {
    caller_secrets: HashMap<String, String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SmtpConfig {
    host: String,
    port: u16,
    username: String,
    password_file: PathBuf,
    from: String,
    #[serde(default = "default_true")]
    starttls: bool,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HttpAdapterConfig {
    name: String,
    endpoint: String,
    secret_file: PathBuf,
    #[serde(default = "default_signature_header")]
    signature_header: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    request_id: String,
    nonce: String,
    iat: i64,
    exp: i64,
    signature: String,
    action: String,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    body: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delivery_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retryable: Option<bool>,
}

impl Response {
    fn error(error: &'static str, retryable: bool) -> Self {
        Self {
            ok: false,
            error: Some(error.to_string()),
            delivery_id: None,
            retryable: Some(retryable),
        }
    }
    fn ok(delivery_id: String) -> Self {
        Self {
            ok: true,
            error: None,
            delivery_id: Some(delivery_id),
            retryable: Some(false),
        }
    }
}

#[derive(Debug)]
struct App {
    config: Config,
    http: Client,
    used_nonces: Mutex<HashMap<String, i64>>,
    /// 在途连接许可。`accept` 之后、处理之前获取，覆盖到写响应完成。
    connection_slots: Arc<Semaphore>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let path = std::env::var("NOTIFICATION_EXECUTOR_CONFIG")
        .unwrap_or_else(|_| "./Plugins/notificationExecutor/config/executor.json".to_string());
    let config: Config = serde_json::from_slice(&tokio::fs::read(&path).await?)
        .with_context(|| format!("读取 NotificationExecutor 配置失败：{path}"))?;
    validate_config(&config)?;
    let app = Arc::new(App {
        config,
        http: Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()?,
        used_nonces: Mutex::new(HashMap::new()),
        connection_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
    });
    serve(app).await
}

fn default_allowed_users() -> Vec<String> {
    vec![
        "adms-rdaemon".to_string(),
        "adms-snmp".to_string(),
        "adms-idcl".to_string(),
    ]
}
fn default_true() -> bool {
    true
}
fn default_signature_header() -> String {
    "X-ADMS-Signature".to_string()
}

fn validate_config(config: &Config) -> anyhow::Result<()> {
    if config.server.socket_path != SOCKET_PATH {
        bail!("NotificationExecutor 必须使用受管 Unix socket 路径");
    }
    if config.security.caller_secrets.is_empty()
        || config.security.caller_secrets.iter().any(|(user, secret)| {
            !is_name(user)
                || secret.len() < 32
                || secret.bytes().any(|byte| byte.is_ascii_whitespace())
        })
    {
        bail!("通知调用方 HMAC secret 非法");
    }
    if config.server.allowed_users.is_empty()
        || config.server.allowed_users.iter().any(|v| !is_name(v))
        || config.server.allowed_users.len() != config.security.caller_secrets.len()
        || config
            .server
            .allowed_users
            .iter()
            .any(|user| !config.security.caller_secrets.contains_key(user))
    {
        bail!("通知 allowedUsers 非法");
    }
    for adapter in config.webhooks.iter().chain(config.sms.iter()) {
        validate_adapter(adapter)?;
    }
    if let Some(smtp) = &config.smtp
        && (smtp.host.is_empty()
            || smtp.port == 0
            || !smtp.starttls
            || !smtp.password_file.is_absolute()
            || smtp.from.parse::<lettre::Address>().is_err())
    {
        bail!("SMTP 配置非法");
    }
    Ok(())
}

fn validate_adapter(adapter: &HttpAdapterConfig) -> anyhow::Result<()> {
    if !is_name(&adapter.name)
        || reqwest::header::HeaderName::from_bytes(adapter.signature_header.as_bytes()).is_err()
        || !adapter.secret_file.is_absolute()
    {
        bail!("通知 adapter 名称或签名头非法");
    }
    let url = Url::parse(&adapter.endpoint).map_err(|_| anyhow!("通知 endpoint 非法"))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.username() != ""
        || url.password().is_some()
    {
        bail!("通知 endpoint 必须是无凭据 HTTPS URL");
    }
    Ok(())
}

fn is_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn is_phone_number(value: &str) -> bool {
    let digits = value.strip_prefix('+').unwrap_or(value);
    (7..=32).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
}
fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn delivery_id(request_id: &str) -> String {
    format!("notify-{request_id}")
}
async fn serve(app: Arc<App>) -> anyhow::Result<()> {
    let path = Path::new(&app.config.server.socket_path);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if tokio::fs::try_exists(path).await? {
        tokio::fs::remove_file(path).await?;
    }
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    set_socket_mode(path)?;
    tracing::info!(socket_path = %path.display(), "NotificationExecutor 控制 socket 已就绪");
    loop {
        let (stream, _) = listener.accept().await?;
        // 在途连接上限：超限直接拒绝，不做排队，避免无限 spawn 放大内存与下游并发。
        let slot = match Arc::clone(&app.connection_slots).try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                drop(stream);
                tracing::warn!(
                    error_kind = "notification_busy",
                    "通知执行面连接数已达上限，拒绝新连接"
                );
                continue;
            }
        };
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            let _slot = slot;
            // 整条连接设总期限：读、验签、外发与写响应都必须在此之内完成，
            // 否则空闲连接可长期驻留。
            match tokio::time::timeout(CONNECTION_TIMEOUT, handle_connection(app, stream)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::warn!(error_kind = "notification_request", "通知请求失败：{error}");
                }
                Err(_) => {
                    tracing::warn!(
                        error_kind = "notification_timeout",
                        "通知请求超过连接期限，已放弃"
                    );
                }
            }
        });
    }
}

async fn handle_connection(app: Arc<App>, mut stream: UnixStream) -> anyhow::Result<()> {
    #[cfg(unix)]
    let caller = match resolve_caller(&app.config, &stream) {
        Ok(caller) => caller,
        Err(_) => {
            write_response(&mut stream, Response::error("forbidden", false)).await?;
            return Ok(());
        }
    };
    #[cfg(not(unix))]
    let caller = "unsupported".to_string();
    let (read_half, mut write_half) = stream.into_split();
    // 有界读取：`take` 把最多 MAX_LINE_BYTES + 1 字节交给 read_line，
    // 因此超长输入不会无限制地累积到内存里。缺换行符即视为截断请求。
    let mut reader = BufReader::new(read_half).take((MAX_LINE_BYTES + 1) as u64);
    let mut line = String::new();
    let size = tokio::time::timeout(READ_TIMEOUT, reader.read_line(&mut line)).await??;
    if size == 0 || size > MAX_LINE_BYTES || !line.ends_with('\n') {
        write_response(&mut write_half, Response::error("invalid_request", false)).await?;
        return Ok(());
    }
    let request: Request = match serde_json::from_str(&line) {
        Ok(value) => value,
        Err(_) => {
            write_response(&mut write_half, Response::error("invalid_request", false)).await?;
            return Ok(());
        }
    };
    let response = match verify_request(&app, &request, &caller).await {
        Ok(()) => dispatch(&app, &request, &caller).await,
        Err(_) => Response::error("unauthorized", false),
    };
    write_response(&mut write_half, response).await
}

/// 写回一条响应。
///
/// Contract:
/// - 接受任意 `AsyncWrite` 目标，因此握手前的拒绝路径可复用同一个 stream，
///   无需为了写一条错误响应而提前拆分连接。
/// - 写完后显式 shutdown，使调用方能观察到响应结束。
/// - Complexity: O(b)，其中 b 为响应体字节数。
async fn write_response<W>(stream: &mut W, response: Response) -> anyhow::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    let mut body = serde_json::to_vec(&response)?;
    body.push(b'\n');
    stream.write_all(&body).await?;
    stream.shutdown().await?;
    Ok(())
}

/// 校验一条控制面请求：字段形状 → 时间窗 → HMAC → nonce 去重。
///
/// **`action = health` 不再是免签路径（FIX-11 收尾）**。此前它在 HMAC 之前直接返回 `Ok`，
/// 于是存在一条不受签名约束的控制面路径。之所以移除：
/// - 仓库内**没有任何生产者**：RDaemon 的 notification 客户端只发送 `action = send`；
///   固定 Bash adapter 的健康检查只确认 socket 文件存在且不对外开放，并不发送 `health` 请求；
/// - 即便保留也**没有收益**：`resolve_caller` 要求 peer UID ∈ `allowed_users` **且**该用户
///   已配置 caller secret——换言之，能连上来的调用方本来就有密钥，给它签名不增加任何成本；
/// - 按"安全默认值"原则，控制面不应存在跳过认证的路径。
///
/// 影响：外部的**未签名** health 探测现在会收到 `unauthorized`。需要探活时按正常信封签名
/// （`action = health` 的业务处理仍然保留，见 [`dispatch`]）。
async fn verify_request(app: &App, request: &Request, caller: &str) -> anyhow::Result<()> {
    let now = now_seconds();
    if request.request_id.len() < 8
        || request.request_id.len() > 128
        || !request
            .request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        || request.nonce.len() < 16
        || request.nonce.len() > 128
        || request.exp <= request.iat
        || request.exp <= now
        || request.exp - request.iat > MAX_CLOCK_SKEW_SECONDS
        || request.iat > now + MAX_CLOCK_SKEW_SECONDS
    {
        bail!("请求时间窗非法");
    }
    // 注意：这里**曾经**对 health 动作免签（在 HMAC 校验之前直接返回 Ok），形成一条不受
    // 签名约束的控制面通道。已按 FIX-11 移除——现在任何 action（含 health）都必须通过下面的
    // HMAC 校验；`verify:ci` 会断言本文件里该动作只在 dispatch 的业务分支出现一次。
    let mut unsigned = serde_json::to_value(request)?;
    unsigned
        .as_object_mut()
        .ok_or_else(|| anyhow!("请求不是对象"))?
        .remove("signature");
    let secret = app
        .config
        .security
        .caller_secrets
        .get(caller)
        .ok_or_else(|| anyhow!("调用方没有 HMAC 凭据"))?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())?;
    mac.update(&serde_json::to_vec(&unsigned)?);
    let provided = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(request.signature.as_bytes())
        .map_err(|_| anyhow!("签名编码非法"))?;
    mac.verify_slice(&provided)
        .map_err(|_| anyhow!("签名不匹配"))?;
    let mut nonces = app.used_nonces.lock().await;
    nonces.retain(|_, expiry| *expiry > now);
    if nonces.contains_key(&request.nonce) {
        bail!("nonce 重放");
    }
    nonces.insert(request.nonce.clone(), request.exp);
    Ok(())
}

async fn dispatch(app: &App, request: &Request, caller: &str) -> Response {
    if request.action == "health" {
        return Response::ok("health".to_string());
    }
    if request.action != "send" {
        return Response::error("unsupported_action", false);
    }
    let key = request
        .idempotency_key
        .as_deref()
        .unwrap_or(&request.request_id);
    if key.len() < 8 || key.len() > 128 || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Response::error("invalid_request", false);
    }
    let Ok((receipt_id, fingerprint)) = receipt::identity(caller, key, request) else {
        return Response::error("invalid_request", false);
    };
    let delivery = delivery_id(&receipt_id);
    let claimed = tokio::task::spawn_blocking(move || {
        receipt::Receipt::claim(Path::new(RECEIPTS), &receipt_id, fingerprint)
    })
    .await;
    let receipt = match claimed {
        Ok(Ok(receipt::Claim::Acquired(receipt))) => receipt,
        Ok(Ok(receipt::Claim::Reply(response))) => return response,
        _ => return Response::error("receipt_unavailable", true),
    };
    let response = match send_notification(app, request).await {
        Ok(()) => Response::ok(delivery),
        Err((code, retryable)) => Response::error(code, retryable),
    };
    let result = response.clone();
    if !matches!(
        tokio::task::spawn_blocking(move || receipt.finish(&result)).await,
        Ok(Ok(()))
    ) {
        return Response::error("receipt_unavailable", true);
    }
    response
}

async fn send_notification(app: &App, request: &Request) -> Result<(), (&'static str, bool)> {
    let channel = request
        .channel
        .as_deref()
        .ok_or(("invalid_request", false))?;
    let profile = request
        .profile
        .as_deref()
        .ok_or(("invalid_request", false))?;
    let target = request
        .target
        .as_deref()
        .ok_or(("invalid_request", false))?;
    let body = request.body.as_deref().ok_or(("invalid_request", false))?;
    if body.is_empty() || body.len() > MAX_BODY_BYTES || target.is_empty() || target.len() > 512 {
        return Err(("invalid_request", false));
    }
    match channel {
        "webhook" => {
            send_http(
                app,
                &app.config.webhooks,
                profile,
                target,
                body,
                request,
                false,
            )
            .await
        }
        "sms" => send_http(app, &app.config.sms, profile, target, body, request, true).await,
        "email" => {
            send_email(
                app,
                profile,
                target,
                request.subject.as_deref().unwrap_or("ADMS 通知"),
                body,
            )
            .await
        }
        _ => Err(("unsupported_channel", false)),
    }
}

async fn send_http(
    app: &App,
    adapters: &[HttpAdapterConfig],
    name: &str,
    target: &str,
    body: &str,
    request: &Request,
    sms: bool,
) -> Result<(), (&'static str, bool)> {
    let adapter = adapters
        .iter()
        .find(|a| a.name == name)
        .ok_or(("adapter_not_found", false))?;
    let secret = std::fs::read_to_string(&adapter.secret_file)
        .map_err(|_| ("credential_unavailable", true))?;
    if secret.trim().len() < 32 {
        return Err(("credential_invalid", false));
    }
    if sms && !is_phone_number(target) {
        return Err(("invalid_request", false));
    }
    let key = request
        .idempotency_key
        .as_deref()
        .unwrap_or(&request.request_id);
    let payload = if sms {
        serde_json::json!({"to": target, "message": body, "idempotencyKey": key})
    } else {
        serde_json::json!({"target": target, "message": body, "requestId": key})
    };
    let serialized = serde_json::to_vec(&payload).map_err(|_| ("serialization_error", false))?;
    let mut mac = HmacSha256::new_from_slice(secret.trim().as_bytes())
        .map_err(|_| ("credential_invalid", false))?;
    mac.update(&serialized);
    let signature = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    let response = app
        .http
        .post(&adapter.endpoint)
        .header("Content-Type", "application/json")
        .header("Idempotency-Key", key)
        .header(&adapter.signature_header, signature)
        .body(serialized)
        .send()
        .await
        .map_err(|error| {
            if error.is_connect() {
                ("connect_failed", true)
            } else {
                ("delivery_unknown", false)
            }
        })?;
    if response.status().is_success() {
        Ok(())
    } else if response.status().is_server_error() {
        Err(("delivery_unknown", false))
    } else if response.status().as_u16() == 429 {
        Err(("remote_retryable", true))
    } else {
        Err(("remote_rejected", false))
    }
}

async fn send_email(
    app: &App,
    profile: &str,
    target: &str,
    subject: &str,
    body: &str,
) -> Result<(), (&'static str, bool)> {
    let config = app
        .config
        .smtp
        .as_ref()
        .ok_or(("adapter_not_found", false))?;
    if profile != "default" || target.parse::<lettre::Address>().is_err() || subject.len() > 256 {
        return Err(("invalid_request", false));
    }
    let password = std::fs::read_to_string(&config.password_file)
        .map_err(|_| ("credential_unavailable", true))?;
    if password.trim().is_empty() {
        return Err(("credential_invalid", false));
    }
    let message = Message::builder()
        .from(config.from.parse().map_err(|_| ("config_invalid", false))?)
        .to(target.parse().map_err(|_| ("invalid_request", false))?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())
        .map_err(|_| ("message_invalid", false))?;
    let transport = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)
        .map_err(|_| ("smtp_config_invalid", false))?
        .port(config.port)
        .credentials(Credentials::new(
            config.username.clone(),
            password.trim().to_string(),
        ))
        .build();
    transport.send(message).await.map(|_| ()).map_err(|error| {
        if error.is_transient() {
            ("smtp_rejected_temporarily", true)
        } else if error.is_permanent() {
            ("smtp_rejected", false)
        } else {
            ("delivery_unknown", false)
        }
    })
}

#[cfg(unix)]
fn set_socket_mode(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let group = resolve_gid(SOCKET_GROUP)?;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    if unsafe { libc::chown(c.as_ptr(), u32::MAX, group) } != 0 {
        bail!("无法设置通知 socket 组");
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(())
}
#[cfg(unix)]
fn resolve_uid(name: &str) -> anyhow::Result<u32> {
    use std::ffi::CString;
    let c = CString::new(name)?;
    let p = unsafe { libc::getpwnam(c.as_ptr()) };
    if p.is_null() {
        bail!("用户不存在")
    }
    Ok(unsafe { (*p).pw_uid })
}

#[cfg(unix)]
fn resolve_caller(config: &Config, stream: &UnixStream) -> anyhow::Result<String> {
    let peer_uid = stream.peer_cred()?.uid();
    config
        .server
        .allowed_users
        .iter()
        .find(|user| resolve_uid(user).ok() == Some(peer_uid))
        .filter(|user| config.security.caller_secrets.contains_key(*user))
        .cloned()
        .ok_or_else(|| anyhow!("调用方身份不受信任"))
}
#[cfg(unix)]
fn resolve_gid(name: &str) -> anyhow::Result<u32> {
    use std::ffi::CString;
    let c = CString::new(name)?;
    let p = unsafe { libc::getgrnam(c.as_ptr()) };
    if p.is_null() {
        bail!("组不存在")
    }
    Ok(unsafe { (*p).gr_gid })
}
