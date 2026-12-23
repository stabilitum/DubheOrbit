//! Base-Connection Gateway 数据面进程。
//!
//! 浏览器只能经本机反向代理访问该进程；它不读取数据库、不持有 IAM 密钥，也不信任浏览器
//! 提交的连接参数。Gateway 向 IdentityExecutor 直接兑换首帧 ticket，RDaemon 核销回执后
//! 下发连接计划，随后 Gateway 才连接同机 guacd Unix socket 并转发 Guacamole 字节流。

use std::env;
use std::sync::Arc;
use std::time::Duration;

use adms_rdaemon::gateway_lifecycle::{AdmissionError, GatewayLifecycle, GatewaySession};
use adms_rdaemon::gateway_protocol::{
    GatewayTickets, GuacdConnection, GuacdConnectionParams, PUBLIC_WEBSOCKET_PATH, TicketTarget,
    encode_instruction,
};
use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::header::{COOKIE, HOST, ORIGIN, RETRY_AFTER};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router, serve};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use uuid::Uuid;

const GUACAMOLE_SUBPROTOCOL: &str = "guacamole";
const CONTROL_PROTOCOL_VERSION: u8 = 1;
const GATEWAY_SOCKET_PATH: &str = "/run/devicemanage/gateway/gateway.sock";
const GATEWAY_SOCKET_DIRECTORY: &str = "/run/devicemanage/gateway";
const GATEWAY_CONTROL_SOCKET_PATH: &str = "/run/devicemanage/gateway/control.sock";
const GATEWAY_WEB_GROUP: &str = "adms-gateway-web";
const MAX_COOKIE_BYTES: usize = 8 * 1024;
const MAX_HELLO_BYTES: usize = 16 * 1024;
const MAX_FRAME_BYTES: usize = 1024 * 1024 - 32;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
// 兑换串行执行授权、最长五秒的地址解析、凭据读取和强制录像分配。活动复验仍走短超时。
const PREPARE_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_CONTROL_RESPONSE_BYTES: usize = 64 * 1024;
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN_RETRY_AFTER_SECONDS: u8 = 5;
const MAX_LIFECYCLE_CONTROL_LINE_BYTES: usize = 4096;
const MAX_CONTROL_CONCURRENT_REQUESTS: usize = 8;
const MAX_DRAIN_GRACE_SECONDS: u64 = 3600;

/// 只有绘制后的同步帧和至少一秒会话才能形成可回放录像；协议错误不影响透明转发。
#[derive(Default)]
struct RecordingVisibility {
    decoder: adms_rdaemon::gateway_protocol::Decoder,
    drawing: bool,
    synchronized: bool,
    invalid: bool,
}

impl RecordingVisibility {
    fn observe(&mut self, bytes: &[u8]) {
        if self.invalid {
            return;
        }
        self.decoder.push_bytes(bytes);
        loop {
            match self.decoder.next_instruction() {
                Ok(Some(instruction)) => {
                    self.drawing |= matches!(
                        instruction.opcode.as_str(),
                        "img" | "copy" | "cfill" | "transfer"
                    );
                    self.synchronized |= instruction.opcode == "sync" && self.drawing;
                }
                Ok(None) => break,
                Err(_) => {
                    self.invalid = true;
                    break;
                }
            }
        }
    }

    fn playable(&self, elapsed: Duration) -> bool {
        !self.invalid && self.synchronized && elapsed >= Duration::from_secs(1)
    }
}

#[derive(Clone)]
struct GatewayConfig {
    tickets: GatewayTickets,
    control_socket_path: String,
    lifecycle: Arc<GatewayLifecycle>,
}

/// FIX-01：只带 `origin` / `host` 的准入询问，不含任何浏览器凭据。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct OriginControlRequest<'a> {
    version: u8,
    action: &'a str,
    origin: &'a str,
    host: &'a str,
}

#[derive(Serialize)]
struct GatewayDrainingResponse {
    code: &'static str,
    message: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
struct LifecycleControlRequest {
    version: u8,
    request_id: String,
    action: String,
    #[serde(default)]
    grace_seconds: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
struct LifecycleControlResponse {
    ok: bool,
    request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot: Option<adms_rdaemon::gateway_lifecycle::GatewaySnapshot>,
}

impl GatewayConfig {
    fn from_environment() -> anyhow::Result<Self> {
        let control_socket_path = env::var("BASE_CONNECTION_GATEWAY_CONTROL_SOCKET")
            .unwrap_or_else(|_| "/run/devicemanage/rdaemon/gateway-control.sock".to_string());
        let release_id = env::var("BASE_CONNECTION_GATEWAY_RELEASE_ID")
            .map_err(|_| anyhow::anyhow!("缺少 Gateway immutable release id"))?;
        let dir = env::var("CREDENTIALS_DIRECTORY")?;
        let secret = std::fs::read_to_string(std::path::Path::new(&dir).join("auth.hmac"))?;
        if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
            anyhow::bail!("Gateway 身份通道配置无效");
        }
        Ok(Self {
            tickets: GatewayTickets::new(secret),
            control_socket_path,
            lifecycle: Arc::new(GatewayLifecycle::new(release_id)?),
        })
    }
}

fn bind_gateway_listener() -> anyhow::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::Path;

    let directory = Path::new(GATEWAY_SOCKET_DIRECTORY);
    let directory_metadata = std::fs::symlink_metadata(directory)?;
    let gateway_group_gid = resolve_group_gid(GATEWAY_WEB_GROUP)?;
    let gateway_uid = unsafe { libc::geteuid() };
    let directory_mode = directory_metadata.permissions().mode() & 0o777;
    if !directory_metadata.file_type().is_dir()
        || !gateway_socket_directory_is_secure(
            directory_metadata.uid(),
            directory_metadata.gid(),
            directory_mode,
            gateway_uid,
            gateway_group_gid,
        )
    {
        anyhow::bail!("Gateway socket 目录所有权或权限不安全");
    }

    let socket_path = Path::new(GATEWAY_SOCKET_PATH);
    if socket_path.exists() {
        let socket_metadata = std::fs::symlink_metadata(socket_path)?;
        if !socket_metadata.file_type().is_socket() {
            anyhow::bail!("Gateway socket 路径不是 Unix socket");
        }
        std::fs::remove_file(socket_path)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    assign_group(socket_path, resolve_group_gid(GATEWAY_WEB_GROUP)?)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

fn gateway_socket_directory_is_secure(
    owner_uid: u32,
    group_gid: u32,
    mode: u32,
    expected_owner_uid: u32,
    expected_group_gid: u32,
) -> bool {
    owner_uid == expected_owner_uid && group_gid == expected_group_gid && mode == 0o750
}

fn resolve_group_gid(group_name: &str) -> anyhow::Result<u32> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::ptr;

    let group_name = CString::new(group_name)?;
    let mut buffer_size = 16 * 1024;
    loop {
        let mut buffer = vec![0_u8; buffer_size];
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
        if error == libc::ERANGE {
            buffer_size = buffer_size
                .checked_mul(2)
                .filter(|size| *size <= 1024 * 1024)
                .ok_or_else(|| anyhow::anyhow!("系统用户组信息缓冲区过大"))?;
            continue;
        }
        if error != 0 || result.is_null() {
            anyhow::bail!("无法解析 Gateway socket 用户组");
        }
        return Ok(unsafe { (*result).gr_gid });
    }
}

fn assign_group(path: &std::path::Path, group_gid: u32) -> anyhow::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes())?;
    if unsafe { libc::chown(path.as_ptr(), u32::MAX, group_gid) } != 0 {
        anyhow::bail!("无法设置 Gateway socket 的 Unix 组");
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HelloFrame {
    r#type: String,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    connection_token: String,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    dpi: Option<u32>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ControlRequest<'a> {
    version: u8,
    action: &'a str,
    session_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<&'a str>,
    cookie: &'a str,
    width: u32,
    height: u32,
    dpi: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StateControlRequest<'a> {
    execution_owner: &'a adms_rdaemon::gateway_protocol::ExecutionOwner,
    version: u8,
    action: &'a str,
    session_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recording_completed: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ControlResponse {
    target: Option<TicketTarget>,
    execution_owner: Option<adms_rdaemon::gateway_protocol::ExecutionOwner>,
    ok: bool,
    socket_path: Option<String>,
    connect_timeout_ms: Option<u64>,
    params: Option<GuacdConnectionParams>,
    recording_id: Option<String>,
    recording_capability: Option<String>,
    recording_ingest_limits: Option<adms_rdaemon::gateway_tap::IngestLimits>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let config = GatewayConfig::from_environment()?;
    let listener = bind_gateway_listener()?;
    let control_listener = bind_lifecycle_control_listener()?;
    // A3 试连通道：只有能解析出 RDaemon uid 时才启用。**fail-closed**——
    // 解析失败则整条通道不启用，绝不退化成"放行任意 peer"。
    let rdaemon_uid = std::env::var("ADMS_RDAEMON_UID")
        .ok()
        .and_then(|raw| raw.trim().parse::<u32>().ok());
    if let Some(uid) = rdaemon_uid {
        let test_listener = bind_test_control_listener()?;
        tokio::spawn(async move {
            if let Err(error) = serve_test_control(test_listener, uid).await {
                tracing::error!(error_kind = "gateway_test_control", "试连通道退出：{error}");
            }
        });
        tracing::info!(socket_path = TEST_CONTROL_SOCKET_PATH, "试连通道已就绪");
    } else {
        tracing::error!(
            error_kind = "gateway_test_control",
            "ADMS_RDAEMON_UID 缺失或非法，试连通道不启用（fail-closed）"
        );
    }
    let lifecycle = Arc::clone(&config.lifecycle);
    let snapshot = config.lifecycle.snapshot();
    tracing::info!(
        socket_path = GATEWAY_SOCKET_PATH,
        instance_id = %snapshot.instance_id,
        release_id = %snapshot.release_id,
        protocol_version = snapshot.protocol_version,
        "Base-Connection Gateway 已就绪"
    );
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route(PUBLIC_WEBSOCKET_PATH, get(websocket))
        .with_state(config);
    tokio::try_join!(
        async {
            serve(listener, app.into_make_service())
                .await
                .map_err(anyhow::Error::from)
        },
        serve_lifecycle_control(control_listener, lifecycle),
    )?;
    Ok(())
}

async fn healthz() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn websocket(
    State(config): State<GatewayConfig>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> impl IntoResponse {
    if !config.lifecycle.snapshot().accepting_connections {
        return gateway_draining_response();
    }
    let Some(cookie) = headers.get(COOKIE).and_then(|value| value.to_str().ok()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if cookie.is_empty()
        || cookie.len() > MAX_COOKIE_BYTES
        || !origin_is_allowed(&headers, &config).await
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !requested_guacamole_subprotocol(&headers) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let session = match admit_gateway_session(&config) {
        Ok(session) => session,
        Err(_) => return gateway_draining_response(),
    };

    let cookie = cookie.to_owned();
    let response = upgrade
        .protocols([GUACAMOLE_SUBPROTOCOL])
        .max_frame_size(MAX_FRAME_BYTES)
        .max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| drive_socket(config, socket, cookie, session))
        .into_response();
    secure_upgrade_response(response)
}

fn secure_upgrade_response(mut response: Response) -> Response {
    const POLICY: &[(&str, &str)] = include!("policy/websocket_headers.inc");
    for &(name, value) in POLICY {
        response
            .headers_mut()
            .insert(name, axum::http::HeaderValue::from_static(value));
    }
    response
}

fn admit_gateway_session(config: &GatewayConfig) -> Result<GatewaySession, AdmissionError> {
    config.lifecycle.try_acquire_session()
}

fn gateway_draining_response() -> Response {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(GatewayDrainingResponse {
            code: "gateway_draining",
            message: "Gateway 正在排空，暂不接受新连接",
        }),
    )
        .into_response();
    response.headers_mut().insert(
        RETRY_AFTER,
        DRAIN_RETRY_AFTER_SECONDS
            .to_string()
            .parse()
            .expect("bounded Retry-After header"),
    );
    response
}

/// 设备连通性试连（A3）：RDaemon 发起，Gateway 执行 guacd 真握手并回结果。
///
/// 设计要点（与 A3 台账一致）：
/// - 握手能力**留在 Gateway**（它是唯一持有 guacd 访问权的组件）；
/// - guacd socket 路径由 Gateway **自己决定**，请求里不接受该字段——
///   否则等于允许调用方指定任意 Unix socket；
/// - 超时上限**硬编码**，忽略请求中更大的值；
/// - 只回 `{ ok, errorKind }`，**不回 guacd 原始错误文本**。
const TEST_CONTROL_SOCKET_PATH: &str = "/run/devicemanage/gateway-test/test-control.sock";
const MAX_TEST_CONTROL_LINE_BYTES: usize = 64 * 1024;
const GUACD_SOCKET_PATH: &str = "/run/devicemanage/guacd/guacd.sock";
const TEST_CONNECT_TIMEOUT_MS: u64 = 3_000;
const MAX_TEST_CONCURRENT_REQUESTS: usize = 4;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TestConnectionRequest {
    request_id: String,
    #[serde(default)]
    params: Option<GuacdConnectionParams>,
    #[serde(default)]
    probe: Option<adms_rdaemon::device_probe::ProbeRequest>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TestConnectionResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe: Option<adms_rdaemon::device_probe::ProbeResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_kind: Option<&'static str>,
}

impl TestConnectionResponse {
    fn ok() -> Self {
        Self {
            ok: true,
            probe: None,
            error_kind: None,
        }
    }

    fn failed(error_kind: &'static str) -> Self {
        Self {
            ok: false,
            probe: None,
            error_kind: Some(error_kind),
        }
    }
}

fn bind_test_control_listener() -> anyhow::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::Path;

    let path = Path::new(TEST_CONTROL_SOCKET_PATH);
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.file_type().is_socket() {
            anyhow::bail!("Gateway 试连通道路径不是 Unix socket");
        }
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    // 0660：属主（adms-gateway）与属组（adms-gateway-test-client）可连，其余账户无权限。
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

async fn serve_test_control(listener: UnixListener, expected_uid: u32) -> anyhow::Result<()> {
    let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_TEST_CONCURRENT_REQUESTS));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = limiter.clone().try_acquire_owned() else {
            // 并发已满时直接丢弃，不排队，避免形成可被利用的等待队列。
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = handle_test_control_connection(stream, expected_uid).await {
                tracing::warn!(error_kind = "gateway_test_control", "试连请求失败：{error}");
            }
        });
    }
}

async fn handle_test_control_connection(
    stream: UnixStream,
    expected_uid: u32,
) -> anyhow::Result<()> {
    // fail-closed：只有预期的 RDaemon uid 可以发起试连。
    if stream.peer_cred()?.uid() != expected_uid {
        anyhow::bail!("试连 socket 只接受 RDaemon peer");
    }
    let (mut reader, mut writer) = stream.into_split();
    let mut request_bytes = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 512];
    loop {
        let read = tokio::time::timeout(CONTROL_TIMEOUT, reader.read(&mut chunk)).await??;
        if read == 0 {
            anyhow::bail!("试连请求在完整读取前关闭");
        }
        request_bytes.extend_from_slice(&chunk[..read]);
        if request_bytes.len() > MAX_TEST_CONTROL_LINE_BYTES {
            anyhow::bail!("试连请求超过长度上限");
        }
        if let Some(newline) = request_bytes.iter().position(|byte| *byte == b'\n') {
            request_bytes.truncate(newline);
            break;
        }
    }
    let request: TestConnectionRequest = serde_json::from_slice(&request_bytes)?;
    if request.request_id.is_empty() || request.request_id.len() > 64 {
        anyhow::bail!("试连 requestId 非法");
    }
    if let Some(probe) = request.probe {
        if request.params.is_some() {
            anyhow::bail!("探测不能携带会话参数");
        }
        if !adms_rdaemon::device_probe::target_is_safe(probe.target.ip())
            || probe.target.port() == 0
        {
            anyhow::bail!("探测目标不安全");
        }
        let result = adms_rdaemon::device_probe::execute(&probe).await;
        let mut payload = serde_json::to_vec(&TestConnectionResponse {
            ok: true,
            probe: Some(result),
            error_kind: None,
        })?;
        payload.push(b'\n');
        writer.write_all(&payload).await?;
        writer.flush().await?;
        return Ok(());
    }
    let params = request
        .params
        .ok_or_else(|| anyhow::anyhow!("缺少试连参数"))?;
    // 超时由 Gateway 决定：取请求值与硬上限的较小者，且不小于 1 秒。
    let timeout_ms = request
        .timeout_ms
        .unwrap_or(TEST_CONNECT_TIMEOUT_MS)
        .clamp(1_000, TEST_CONNECT_TIMEOUT_MS);
    let response = match GuacdConnection::connect(
        GUACD_SOCKET_PATH,
        &params,
        Duration::from_millis(timeout_ms),
    )
    .await
    {
        Ok(connection) => {
            // 握手成功即代表目标可达且被接受；立即断开，不建立任何可复用会话。
            drop(connection);
            TestConnectionResponse::ok()
        }
        Err(_) => TestConnectionResponse::failed("handshake_failed"),
    };
    let mut payload = serde_json::to_vec(&response)?;
    payload.push(b'\n');
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

fn bind_lifecycle_control_listener() -> anyhow::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::Path;

    let path = Path::new(GATEWAY_CONTROL_SOCKET_PATH);
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.file_type().is_socket() {
            anyhow::bail!("Gateway lifecycle control socket 路径不是 Unix socket");
        }
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

async fn serve_lifecycle_control(
    listener: UnixListener,
    lifecycle: Arc<GatewayLifecycle>,
) -> anyhow::Result<()> {
    let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_CONCURRENT_REQUESTS));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = limiter.clone().try_acquire_owned() else {
            continue;
        };
        let lifecycle = Arc::clone(&lifecycle);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = handle_lifecycle_control_connection(stream, lifecycle).await {
                tracing::warn!(
                    error_kind = "gateway_lifecycle_control",
                    "生命周期控制请求失败：{error}"
                );
            }
        });
    }
}

async fn handle_lifecycle_control_connection(
    stream: UnixStream,
    lifecycle: Arc<GatewayLifecycle>,
) -> anyhow::Result<()> {
    if !is_root_lifecycle_peer(stream.peer_cred()?.uid()) {
        anyhow::bail!("生命周期控制 socket 只接受 root peer");
    }
    let (reader, mut writer) = stream.into_split();
    let mut reader = reader;
    let mut request_bytes = Vec::with_capacity(MAX_LIFECYCLE_CONTROL_LINE_BYTES);
    let mut chunk = [0_u8; 512];
    let mut invalid_length = false;
    let mut complete = false;
    loop {
        let read = tokio::time::timeout(CONTROL_TIMEOUT, reader.read(&mut chunk)).await??;
        if read == 0 {
            break;
        }
        if request_bytes.len().saturating_add(read) > MAX_LIFECYCLE_CONTROL_LINE_BYTES {
            invalid_length = true;
            break;
        }
        request_bytes.extend_from_slice(&chunk[..read]);
        if let Some(newline) = request_bytes.iter().position(|byte| *byte == b'\n') {
            complete = newline + 1 == request_bytes.len();
            break;
        }
    }
    let response = if invalid_length || !complete {
        LifecycleControlResponse::error(None, "invalid_request")
    } else {
        match serde_json::from_slice::<LifecycleControlRequest>(&request_bytes) {
            Ok(request) => dispatch_lifecycle_control(request, lifecycle),
            Err(_) => LifecycleControlResponse::error(None, "invalid_request"),
        }
    };
    let payload = serde_json::to_vec(&response)?;
    writer.write_all(&payload).await?;
    writer.write_all(b"\n").await?;
    writer.shutdown().await?;
    Ok(())
}

fn is_root_lifecycle_peer(uid: u32) -> bool {
    uid == 0
}

impl LifecycleControlResponse {
    fn error(request_id: Option<String>, error: &'static str) -> Self {
        Self {
            ok: false,
            request_id,
            error: Some(error),
            snapshot: None,
        }
    }

    fn success(
        request_id: String,
        snapshot: adms_rdaemon::gateway_lifecycle::GatewaySnapshot,
    ) -> Self {
        Self {
            ok: true,
            request_id: Some(request_id),
            error: None,
            snapshot: Some(snapshot),
        }
    }
}

fn dispatch_lifecycle_control(
    request: LifecycleControlRequest,
    lifecycle: Arc<GatewayLifecycle>,
) -> LifecycleControlResponse {
    let request_id = match Uuid::parse_str(&request.request_id) {
        Ok(_) if request.request_id.len() <= 64 => request.request_id,
        _ => return LifecycleControlResponse::error(None, "invalid_request_id"),
    };
    if request.version != 1 {
        return LifecycleControlResponse::error(Some(request_id), "unsupported_version");
    }
    match request.action.as_str() {
        "status" if request.grace_seconds.is_none() => {
            LifecycleControlResponse::success(request_id, lifecycle.snapshot())
        }
        "begin_drain" => {
            let Some(grace_seconds) = request.grace_seconds else {
                return LifecycleControlResponse::error(Some(request_id), "invalid_grace_seconds");
            };
            if !(1..=MAX_DRAIN_GRACE_SECONDS).contains(&grace_seconds) {
                return LifecycleControlResponse::error(Some(request_id), "invalid_grace_seconds");
            }
            LifecycleControlResponse::success(
                request_id,
                lifecycle.begin_drain_with_grace(grace_seconds),
            )
        }
        "status" => LifecycleControlResponse::error(Some(request_id), "invalid_grace_seconds"),
        _ => LifecycleControlResponse::error(Some(request_id), "unknown_action"),
    }
}

fn requested_guacamole_subprotocol(headers: &HeaderMap) -> bool {
    headers
        .get("sec-websocket-protocol")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .map(str::trim)
                .any(|protocol| protocol == GUACAMOLE_SUBPROTOCOL)
        })
}

/// WebSocket 升级前的 origin 强制点（FIX-01）。
///
/// 白名单是 `system_settings` 中 `panel.access.whitelist` 的唯一事实源，而本进程不读取
/// 数据库，因此每次升级都向 RDaemon 控制面换取裁决。这里不能只信浏览器或反向代理传来的
/// 头部：控制面不可达、超时或响应异常时一律拒绝（fail-closed），绝不退化成放行。
async fn origin_is_allowed(headers: &HeaderMap, config: &GatewayConfig) -> bool {
    let Some(origin) = headers.get(ORIGIN).and_then(|value| value.to_str().ok()) else {
        return false;
    };
    let host = headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let request = OriginControlRequest {
        version: CONTROL_PROTOCOL_VERSION,
        action: "authorize_origin",
        origin,
        host,
    };
    matches!(
        send_control_request(config, &request).await,
        Some(response) if response.ok
    )
}

async fn drive_socket(
    config: GatewayConfig,
    mut socket: WebSocket,
    cookie: String,
    _session: GatewaySession,
) {
    let Some(hello) = read_hello(&mut socket).await else {
        close_socket(&mut socket, "未收到有效的连接请求").await;
        return;
    };
    let started = std::time::Instant::now();
    let Some(plan) = redeem_ticket(&config, &hello, &cookie).await else {
        tracing::warn!(elapsed_ms = ?started.elapsed().as_millis(), "连接准备失败");
        close_socket(&mut socket, "会话授权或连接准备失败，请重新连接").await;
        return;
    };

    let timeout = Duration::from_millis(plan.connect_timeout_ms.max(1000));
    let guacd = GuacdConnection::connect(&plan.socket_path, &plan.params, timeout).await;
    let Ok(mut guacd) = guacd else {
        let _ = update_recording_state(&config, &plan.owner, false, "guacd handshake failed").await;
        let _ = update_session_state(
            &config,
            &plan.owner,
            "mark_failed",
            Some("guacd handshake failed"),
        )
        .await;
        close_socket(&mut socket, "远程协议握手失败").await;
        return;
    };
    if !update_session_state(&config, &plan.owner, "mark_active", None).await {
        let _ = update_recording_state(
            &config,
            &plan.owner,
            false,
            "failed to persist active state",
        )
        .await;
        let _ = update_session_state(
            &config,
            &plan.owner,
            "mark_failed",
            Some("failed to persist active state"),
        )
        .await;
        close_socket(&mut socket, "无法确认会话状态，请重新连接").await;
        return;
    }
    tracing::debug!(session_id = %hello.session_id, "Gateway 已连接 guacd");
    let context = guacd.recording_context().clone();
    let session = hello
        .session_id
        .strip_prefix("rs-")
        .and_then(|value| Uuid::parse_str(value).ok());
    let recording = match session {
        Some(session) => {
            adms_rdaemon::gateway_tap::TapSender::connect(
                session,
                context,
                plan.recording_capability,
                plan.recording_ingest_limits,
            )
            .await
        }
        None => Err(anyhow::anyhow!("录像会话标识无效")),
    };
    let recording = match recording {
        Ok(recording) => recording,
        Err(error) => {
            let io_error = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<std::io::Error>());
            tracing::warn!(
                session_id = %hello.session_id,
                reason_code = "RECORDING_INGEST_UNAVAILABLE",
                io_kind = ?io_error.map(std::io::Error::kind),
                os_error = ?io_error.and_then(std::io::Error::raw_os_error),
                "录像入口不可用，拒绝启动远控"
            );
            let _ =
                update_recording_state(&config, &plan.owner, false, "recording_ingest_unavailable")
                    .await;
            let _ = update_session_state(
                &config,
                &plan.owner,
                "mark_failed",
                Some("recording_ingest_unavailable"),
            )
            .await;
            close_socket(&mut socket, "录像服务不可用，连接已停止").await;
            return;
        }
    };

    let (mut ws_tx, mut ws_rx) = socket.split();
    if ws_tx
        .send(Message::Text(
            uuid_frame(&Uuid::new_v4().to_string()).into(),
        ))
        .await
        .is_err()
    {
        let finished = recording.finish(false).await;
        let _ = update_recording_state(
            &config,
            &plan.owner,
            false,
            if finished {
                "browser closed before tunnel start"
            } else {
                "recording cleanup failed before tunnel start"
            },
        )
        .await;
        let _ = update_session_state(
            &config,
            &plan.owner,
            "mark_closed",
            Some("browser closed before tunnel start"),
        )
        .await;
        return;
    }

    let mut guacd_buffer = [0_u8; 8192];
    let mut recording_ok = true;
    let mut visibility = RecordingVisibility::default();
    let tunnel_started = std::time::Instant::now();
    {
        // 每方向最多保留一个来源包；背压只暂停该方向读取，另一方向继续参与 select。
        let mut client_pending: Option<futures_util::future::BoxFuture<'_, bool>> = None;
        let mut server_pending: Option<futures_util::future::BoxFuture<'_, bool>> = None;
        let mut revalidate = tokio::time::interval(Duration::from_secs(5));
        revalidate.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        revalidate.tick().await;
        loop {
            tokio::select! {
                _ = revalidate.tick() => {
                    if !update_session_state(&config, &plan.owner, "check_active", None).await { break; }
                },
                inbound = ws_rx.next(), if client_pending.is_none() => match inbound {
                    Some(Ok(Message::Text(frame))) => {
                        if frame.len() > MAX_FRAME_BYTES { break; }
                        if !matches!(tokio::time::timeout(CONTROL_TIMEOUT, guacd.write_raw(frame.as_bytes())).await, Ok(Ok(_))) { break; }
                        client_pending = Some(Box::pin(recording.send(adms_rdaemon::recording_contract::Direction::ClientToServer, axum::body::Bytes::copy_from_slice(frame.as_bytes()))));
                    }
                    Some(Ok(Message::Binary(frame))) => {
                        if frame.len() > MAX_FRAME_BYTES { break; }
                        if !matches!(tokio::time::timeout(CONTROL_TIMEOUT, guacd.write_raw(&frame)).await, Ok(Ok(_))) { break; }
                        client_pending = Some(Box::pin(recording.send(adms_rdaemon::recording_contract::Direction::ClientToServer, frame)));
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if !matches!(tokio::time::timeout(CONTROL_TIMEOUT, ws_tx.send(Message::Pong(payload))).await, Ok(Ok(_))) {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(Message::Pong(_))) => {}
                },
                read = guacd.read_raw(&mut guacd_buffer), if server_pending.is_none() => match read {
                    Ok(0) | Err(_) => break,
                    Ok(size) => {
                        // Unix read 边界可以截断 UTF-8；浏览器使用流式解码，禁止逐块转 String。
                        let frame = axum::body::Bytes::copy_from_slice(&guacd_buffer[..size]);
                        visibility.observe(&frame);
                        let sent = tokio::time::timeout(CONTROL_TIMEOUT, ws_tx.send(Message::Binary(frame.clone()))).await;
                        server_pending = Some(Box::pin(recording.send(adms_rdaemon::recording_contract::Direction::ServerToClient, frame)));
                        if !matches!(sent, Ok(Ok(_))) { break; }
                    }
                },
                ok = async { client_pending.as_mut().expect("待入队客户端包").await }, if client_pending.is_some() => {
                    client_pending = None;
                    if !ok { recording_ok = false; break; }
                },
                ok = async { server_pending.as_mut().expect("待入队服务端包").await }, if server_pending.is_some() => {
                    server_pending = None;
                    if !ok { recording_ok = false; break; }
                },
                _ = recording.failed() => {
                    recording_ok = false;
                    break;
                },
            }
        }
        // 正常断开仍要接纳已转发的最后一包；失败则取消等待并由 RAII 归还预算。
        if recording_ok {
            let (client_ok, server_ok) = tokio::join!(
                async {
                    if let Some(pending) = client_pending {
                        pending.await
                    } else {
                        true
                    }
                },
                async {
                    if let Some(pending) = server_pending {
                        pending.await
                    } else {
                        true
                    }
                }
            );
            recording_ok = client_ok && server_ok;
        }
    }
    drop(guacd);
    let _ = tokio::time::timeout(CONTROL_TIMEOUT, ws_tx.send(Message::Close(None))).await;
    let has_renderable_content = visibility.playable(tunnel_started.elapsed());
    let recording_completed = recording
        .finish(recording_ok && has_renderable_content)
        .await
        && recording_ok
        && has_renderable_content;
    let _ = update_recording_state(
        &config,
        &plan.owner,
        recording_completed,
        if !has_renderable_content {
            "no_renderable_content"
        } else if recording_completed {
            "gateway tunnel closed"
        } else {
            "recording write or finish failed"
        },
    )
    .await;
    let _ = update_session_state(
        &config,
        &plan.owner,
        "mark_closed",
        Some("gateway tunnel closed"),
    )
    .await;
}

async fn read_hello(socket: &mut WebSocket) -> Option<HelloFrame> {
    let frame = tokio::time::timeout(HELLO_TIMEOUT, socket.recv())
        .await
        .ok()??
        .ok()?;
    let Message::Text(text) = frame else {
        return None;
    };
    if text.len() > MAX_HELLO_BYTES {
        return None;
    }
    let hello = serde_json::from_str::<HelloFrame>(&text).ok()?;
    match hello.r#type.as_str() {
        "hello"
            if !hello.session_id.is_empty()
                && hello.session_id.len() <= 128
                && !hello.connection_token.is_empty()
                && hello.connection_token.len() <= 4096 =>
        {
            Some(hello)
        }
        _ => None,
    }
}

struct GatewayPlan {
    owner: adms_rdaemon::gateway_protocol::ExecutionOwner,
    socket_path: String,
    connect_timeout_ms: u64,
    params: GuacdConnectionParams,
    recording_capability: String,
    recording_ingest_limits: adms_rdaemon::gateway_tap::IngestLimits,
}

async fn redeem_ticket(
    config: &GatewayConfig,
    hello: &HelloFrame,
    cookie: &str,
) -> Option<GatewayPlan> {
    let mut request = ControlRequest {
        version: CONTROL_PROTOCOL_VERSION,
        action: "ticket_target",
        session_id: &hello.session_id,
        receipt: None,
        cookie,
        width: hello.width.unwrap_or(1024).clamp(1, 8192),
        height: hello.height.unwrap_or(768).clamp(1, 8192),
        dpi: hello.dpi.unwrap_or(96).clamp(48, 384),
    };
    let lookup = send_control_request(config, &request).await?;
    if !lookup.ok {
        tracing::warn!(stage = "ticket_target", "远程会话校验未通过");
        return None;
    }
    let target = lookup.target?;
    let receipt = config
        .tickets
        .consume_ticket(&hello.connection_token, &hello.session_id, &target)
        .await
        .ok()?;
    request.action = "redeem";
    request.receipt = Some(&receipt);
    let response = control_exchange(config, &request, PREPARE_TIMEOUT).await?;
    if !response.ok {
        tracing::warn!(stage = "redeem", "连接准备被拒绝");
        return None;
    }
    let _recording_id = response.recording_id?;
    let owner = response.execution_owner?;
    if owner.session_id != hello.session_id {
        return None;
    }
    let recording_ingest_limits = response.recording_ingest_limits?;
    recording_ingest_limits.validate().ok()?;
    Some(GatewayPlan {
        owner,
        socket_path: response.socket_path?,
        connect_timeout_ms: response.connect_timeout_ms?,
        params: response.params?,
        recording_capability: response.recording_capability?,
        recording_ingest_limits,
    })
}

async fn update_session_state(
    config: &GatewayConfig,
    owner: &adms_rdaemon::gateway_protocol::ExecutionOwner,
    action: &str,
    reason: Option<&str>,
) -> bool {
    let request = StateControlRequest {
        version: CONTROL_PROTOCOL_VERSION,
        action,
        session_id: &owner.session_id,
        execution_owner: owner,
        reason,
        recording_completed: None,
    };
    send_control_request(config, &request)
        .await
        .is_some_and(|response| response.ok)
}

async fn update_recording_state(
    config: &GatewayConfig,
    owner: &adms_rdaemon::gateway_protocol::ExecutionOwner,
    completed: bool,
    reason: &str,
) -> bool {
    let request = StateControlRequest {
        version: CONTROL_PROTOCOL_VERSION,
        action: "finish_recording",
        session_id: &owner.session_id,
        execution_owner: owner,
        reason: Some(reason),
        recording_completed: Some(completed),
    };
    // 状态回执可幂等重试，避免短暂控制面异常使已封存录像一直显示录制中。
    for _ in 0..3 {
        if send_control_request(config, &request)
            .await
            .is_some_and(|response| response.ok)
        {
            return true;
        }
    }
    tracing::error!(session_id = %owner.session_id, "录像已收尾但状态回执失败");
    false
}

async fn send_control_request<T: Serialize>(
    config: &GatewayConfig,
    request: &T,
) -> Option<ControlResponse> {
    control_exchange(config, request, CONTROL_TIMEOUT).await
}

async fn control_exchange<T: Serialize>(
    config: &GatewayConfig,
    request: &T,
    timeout: Duration,
) -> Option<ControlResponse> {
    let result = tokio::time::timeout(timeout, async {
        let stream = UnixStream::connect(&config.control_socket_path)
            .await
            .ok()?;
        let (reader, mut writer) = stream.into_split();
        let encoded = serde_json::to_vec(&request).ok()?;
        writer.write_all(&encoded).await.ok()?;
        writer.write_all(b"\n").await.ok()?;
        writer.shutdown().await.ok()?;
        let mut reader = BufReader::new(reader.take((MAX_CONTROL_RESPONSE_BYTES + 1) as u64));
        let mut line = String::new();
        let read = reader.read_line(&mut line).await.ok()?;
        if read > MAX_CONTROL_RESPONSE_BYTES || !line.ends_with('\n') {
            return None;
        }
        serde_json::from_str::<ControlResponse>(&line).ok()
    })
    .await;
    match result {
        Ok(Some(response)) => Some(response),
        Ok(None) => {
            tracing::warn!(stage = "control_io", "控制通道不可用或响应无效");
            None
        }
        Err(_) => {
            tracing::warn!(?timeout, "等待控制面响应超时");
            None
        }
    }
}

async fn close_socket(socket: &mut WebSocket, reason: &'static str) {
    let frame = CloseFrame {
        code: 1011,
        reason: reason.into(),
    };
    let _ = socket.send(Message::Close(Some(frame))).await;
}

fn uuid_frame(uuid: &str) -> String {
    encode_instruction("", &[uuid])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgraded_session_has_private_headers_and_retains_handshake() {
        let response = Response::builder()
            .status(101)
            .header("upgrade", "websocket")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = secure_upgrade_response(response);
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        for (name, expected) in [
            ("upgrade", "websocket"),
            ("x-frame-options", "DENY"),
            ("cache-control", "private, no-store"),
        ] {
            assert_eq!(response.headers()[name], expected);
        }
    }

    #[test]
    fn failed_handshake_and_zero_second_sessions_do_not_publish_recordings() {
        let mut visibility = RecordingVisibility::default();
        visibility.observe(encode_instruction("sync", &["1794934247244", "0"]).as_bytes());
        assert!(!visibility.playable(Duration::from_secs(2)));
        let drawing = encode_instruction("cfill", &["14", "0", "0", "0", "0", "255"]);
        for chunk in drawing.as_bytes().chunks(3) {
            visibility.observe(chunk);
        }
        assert!(!visibility.playable(Duration::from_secs(2)));
        visibility.observe(encode_instruction("sync", &["1794934248244", "1"]).as_bytes());
        assert!(!visibility.playable(Duration::from_millis(999)));
        assert!(visibility.playable(Duration::from_secs(1)));
        visibility.observe(b"not-a-protocol-frame;");
        assert!(!visibility.playable(Duration::from_secs(2)));
    }

    const TEST_RELEASE_ID: &str = "e76c371d1da5642995ef3bb462b6d8556124f4b9-180";

    fn test_config() -> GatewayConfig {
        GatewayConfig {
            tickets: GatewayTickets::new(String::new()),
            control_socket_path: "/tmp/control.sock".to_string(),
            lifecycle: Arc::new(GatewayLifecycle::new(TEST_RELEASE_ID).expect("lifecycle")),
        }
    }

    #[tokio::test]
    async fn control_response_limits_are_independent_of_browser_hello() {
        let mut config = test_config();
        config.control_socket_path = format!("/tmp/adms-{}.sock", Uuid::new_v4());
        let listener = UnixListener::bind(&config.control_socket_path).unwrap();
        let request = serde_json::json!({"action":"redeem"});
        let server = tokio::spawn(async move {
            for length in [MAX_HELLO_BYTES, MAX_CONTROL_RESPONSE_BYTES] {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.read_to_end(&mut Vec::new()).await.unwrap();
                let padding = "a".repeat(length);
                let data = serde_json::json!({"ok":true,"recordingCapability":padding});
                let _ = stream.write_all(format!("{data}\n").as_bytes()).await;
            }
            let (_stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let response = control_exchange(&config, &request, PREPARE_TIMEOUT).await;
        assert!(response.is_some_and(|value| value.ok));
        assert!(send_control_request(&config, &request).await.is_none());
        let stalled = control_exchange(&config, &request, Duration::from_millis(50)).await;
        assert!(stalled.is_none());
        server.abort();
        std::fs::remove_file(config.control_socket_path).unwrap();
    }

    // FIX-01：origin 强制点已下沉到 RDaemon 控制面（白名单是 system_settings 的唯一事实源），
    // 因此 Gateway 侧只保留"询问失败必须拒绝"的 fail-closed 断言，匹配语义由
    // `adms_rdaemon::security::panel_origin` 的单测覆盖。
    #[tokio::test]
    async fn origin_gate_denies_when_the_control_plane_is_unreachable() {
        let config = test_config();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "adms.test:443".parse().expect("host"));
        headers.insert(ORIGIN, "https://adms.test:443".parse().expect("origin"));
        assert!(!origin_is_allowed(&headers, &config).await);
    }

    #[tokio::test]
    async fn origin_gate_denies_without_an_origin_header() {
        let config = test_config();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "adms.test:443".parse().expect("host"));
        assert!(!origin_is_allowed(&headers, &config).await);
    }

    #[test]
    fn subprotocol_must_explicitly_include_guacamole() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "sec-websocket-protocol",
            "json, guacamole".parse().expect("protocol"),
        );
        assert!(requested_guacamole_subprotocol(&headers));
        headers.insert("sec-websocket-protocol", "json".parse().expect("protocol"));
        assert!(!requested_guacamole_subprotocol(&headers));
    }

    #[test]
    fn gateway_socket_directory_rejects_wrong_owner_or_group_write() {
        assert!(gateway_socket_directory_is_secure(
            1001, 2001, 0o750, 1001, 2001
        ));
        assert!(!gateway_socket_directory_is_secure(
            1000, 2001, 0o750, 1001, 2001
        ));
        assert!(!gateway_socket_directory_is_secure(
            1001, 2002, 0o750, 1001, 2001
        ));
        assert!(!gateway_socket_directory_is_secure(
            1001, 2001, 0o770, 1001, 2001
        ));
        assert!(!gateway_socket_directory_is_secure(
            1001, 2001, 0o755, 1001, 2001
        ));
    }

    #[tokio::test]
    async fn draining_response_is_bounded_and_machine_readable() {
        let response = gateway_draining_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("5")
        );
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("draining response body");
        let payload = serde_json::from_slice::<serde_json::Value>(&body)
            .expect("draining response must be JSON");
        assert_eq!(payload["code"], "gateway_draining");
    }

    #[test]
    fn gateway_admission_rejects_new_sessions_while_draining() {
        let config = test_config();
        let Ok(session) = admit_gateway_session(&config) else {
            panic!("running admission");
        };
        assert_eq!(config.lifecycle.snapshot().active_sessions, 1);
        assert_eq!(
            config.lifecycle.begin_drain().state,
            adms_rdaemon::gateway_lifecycle::GatewayState::Draining
        );

        let Err(error) = admit_gateway_session(&config) else {
            panic!("draining admission must fail");
        };
        assert_eq!(error, AdmissionError::NotAccepting);
        drop(session);
        assert!(config.lifecycle.snapshot().drained);
    }

    #[test]
    fn lifecycle_control_dispatch_validates_version_action_and_grace() {
        let lifecycle = Arc::new(GatewayLifecycle::new(TEST_RELEASE_ID).expect("lifecycle"));
        let request_id = Uuid::new_v4().to_string();
        let status = dispatch_lifecycle_control(
            LifecycleControlRequest {
                version: 1,
                request_id: request_id.clone(),
                action: "status".to_string(),
                grace_seconds: None,
            },
            Arc::clone(&lifecycle),
        );
        assert!(status.ok);
        assert_eq!(status.request_id.as_deref(), Some(request_id.as_str()));
        assert_eq!(
            status.snapshot.expect("status snapshot").state,
            adms_rdaemon::gateway_lifecycle::GatewayState::Running
        );

        let unsupported = dispatch_lifecycle_control(
            LifecycleControlRequest {
                version: 2,
                request_id: Uuid::new_v4().to_string(),
                action: "status".to_string(),
                grace_seconds: None,
            },
            Arc::clone(&lifecycle),
        );
        assert_eq!(unsupported.error, Some("unsupported_version"));

        let invalid_grace = dispatch_lifecycle_control(
            LifecycleControlRequest {
                version: 1,
                request_id: Uuid::new_v4().to_string(),
                action: "begin_drain".to_string(),
                grace_seconds: Some(0),
            },
            Arc::clone(&lifecycle),
        );
        assert_eq!(invalid_grace.error, Some("invalid_grace_seconds"));

        let excessive_grace = dispatch_lifecycle_control(
            LifecycleControlRequest {
                version: 1,
                request_id: Uuid::new_v4().to_string(),
                action: "begin_drain".to_string(),
                grace_seconds: Some(3601),
            },
            Arc::clone(&lifecycle),
        );
        assert_eq!(excessive_grace.error, Some("invalid_grace_seconds"));

        let status_with_grace = dispatch_lifecycle_control(
            LifecycleControlRequest {
                version: 1,
                request_id: Uuid::new_v4().to_string(),
                action: "status".to_string(),
                grace_seconds: Some(1),
            },
            Arc::clone(&lifecycle),
        );
        assert_eq!(status_with_grace.error, Some("invalid_grace_seconds"));

        let unknown = dispatch_lifecycle_control(
            LifecycleControlRequest {
                version: 1,
                request_id: Uuid::new_v4().to_string(),
                action: "reload".to_string(),
                grace_seconds: None,
            },
            lifecycle,
        );
        assert_eq!(unknown.error, Some("unknown_action"));
    }

    #[test]
    fn lifecycle_control_dispatch_rejects_invalid_request_id() {
        let lifecycle = Arc::new(GatewayLifecycle::new(TEST_RELEASE_ID).expect("lifecycle"));
        let response = dispatch_lifecycle_control(
            LifecycleControlRequest {
                version: 1,
                request_id: "not-a-uuid".to_string(),
                action: "status".to_string(),
                grace_seconds: None,
            },
            lifecycle,
        );
        assert_eq!(response.error, Some("invalid_request_id"));
        assert!(response.request_id.is_none());
    }

    #[test]
    fn lifecycle_control_request_rejects_unknown_fields() {
        let payload = format!(
            r#"{{"version":1,"request_id":"{}","action":"status","extra":true}}"#,
            Uuid::new_v4()
        );
        assert!(serde_json::from_str::<LifecycleControlRequest>(&payload).is_err());
    }

    #[test]
    fn lifecycle_control_begin_drain_returns_bounded_deadline() {
        let lifecycle = Arc::new(GatewayLifecycle::new(TEST_RELEASE_ID).expect("lifecycle"));
        let response = dispatch_lifecycle_control(
            LifecycleControlRequest {
                version: 1,
                request_id: Uuid::new_v4().to_string(),
                action: "begin_drain".to_string(),
                grace_seconds: Some(3600),
            },
            lifecycle,
        );
        let snapshot = response.snapshot.expect("begin_drain snapshot");
        assert!(response.ok);
        assert_eq!(
            snapshot.drain_deadline_at_ms,
            snapshot
                .drain_started_at_ms
                .map(|started_at_ms| started_at_ms + 3_600_000)
        );
    }

    #[test]
    fn lifecycle_control_only_accepts_root_peer() {
        assert!(is_root_lifecycle_peer(0));
        assert!(!is_root_lifecycle_peer(1));
        assert!(!is_root_lifecycle_peer(u32::MAX));
    }
}
