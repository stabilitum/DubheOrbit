//! RDaemon 与 Base-Connection Gateway 的内部控制 interface。
//!
//! 该 Unix socket 只承担控制面，绝不转发远程会话字节流。Gateway 提交浏览器 WebSocket 升级中的
//! Cookie 和一次性回执。RDaemon 验证当前主会话并原子核销回执后，才返回仅供
//! Gateway 使用的 `GuacdConnectionParams`。设备凭据不会穿越浏览器边界。

use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, header::COOKIE};
use serde::{Deserialize, Serialize};

use crate::plugin::guacd::GuacdConnectionParams;
#[cfg(unix)]
use crate::security::panel_origin;
use crate::service::auth::AuthService;
use crate::service::remote::{RemoteService, TunnelViewport};
#[cfg(unix)]
use crate::service::system::SystemService;
use crate::state::AppState;

const CONTROL_PROTOCOL_VERSION: u8 = 1;
const MAX_CONTROL_LINE_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 32;
const GATEWAY_PEER_USER: &str = "adms-gateway";
const GATEWAY_CONTROL_GROUP: &str = "adms-gateway-rdaemon";
const EXPECTED_CONTROL_SOCKET_PATH: &str = "/run/devicemanage/rdaemon/gateway-control.sock";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GatewayControlRequest {
    #[serde(default)]
    execution_owner: Option<crate::gateway_protocol::ExecutionOwner>,
    version: u8,
    action: String,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    receipt: Option<String>,
    #[serde(default)]
    cookie: String,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    dpi: Option<u32>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    recording_completed: Option<bool>,
    /// 浏览器 `Origin` 头，仅 `authorize_origin` 动作使用（FIX-01 强制点输入）。
    #[serde(default)]
    origin: String,
    /// 反向代理传入的 `Host` 头，仅在白名单为空时参与同源回退比较。
    #[serde(default)]
    host: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GatewayControlResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<crate::gateway_protocol::TicketTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_owner: Option<crate::gateway_protocol::ExecutionOwner>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    socket_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connect_timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<GuacdConnectionParams>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recording_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recording_capability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg(unix)]
    recording_ingest_limits: Option<crate::gateway_tap::IngestLimits>,
}

impl GatewayControlResponse {
    /// 放行响应：`ok = true` 且不携带任何会话参数，避免控制面泄漏无关字段。
    #[cfg(unix)]
    fn allowed() -> Self {
        let mut response = Self::denied();
        response.ok = true;
        response
    }

    fn denied() -> Self {
        Self {
            target: None,
            execution_owner: None,
            ok: false,
            session_id: None,
            socket_path: None,
            connect_timeout_ms: None,
            params: None,
            recording_id: None,
            recording_capability: None,
            #[cfg(unix)]
            recording_ingest_limits: None,
        }
    }
}

/// 启动仅供 Gateway 使用的控制 socket。Windows 只编译 RDaemon，不暴露包含临时凭据的 IPC。
pub fn spawn(state: AppState) {
    #[cfg(unix)]
    {
        tokio::spawn(async move {
            if let Err(error) = serve(state).await {
                tracing::error!(
                    error_kind = "gateway_control",
                    "Gateway 控制 socket 已停止：{error}"
                );
            }
        });
    }

    #[cfg(not(unix))]
    {
        let _ = state;
    }
}

#[cfg(unix)]
async fn serve(state: AppState) -> anyhow::Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use tokio::net::UnixListener;

    let path = state
        .config
        .plugins
        .base_connection
        .control_socket_path
        .clone();
    if path != EXPECTED_CONTROL_SOCKET_PATH {
        anyhow::bail!("Gateway 控制 socket 必须使用受管路径");
    }
    if std::path::Path::new(&path).exists() {
        let metadata = std::fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_socket() {
            anyhow::bail!("Gateway 控制 socket 路径不是 Unix socket");
        }
        tokio::fs::remove_file(&path).await?;
    }
    let gateway_group_gid = resolve_group_gid(GATEWAY_CONTROL_GROUP)?;
    if let Some(parent) = std::path::Path::new(&path).parent() {
        tokio::fs::create_dir_all(parent).await?;
        assign_group(parent, gateway_group_gid)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750))?;
        let mode = std::fs::metadata(parent)?.permissions().mode() & 0o777;
        if mode & 0o027 != 0 {
            anyhow::bail!("Gateway 控制 socket 目录权限过宽");
        }
    }
    let gateway_uid = resolve_user_uid(GATEWAY_PEER_USER)?;
    let listener = UnixListener::bind(&path)?;
    assign_group(std::path::Path::new(&path), gateway_group_gid)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
    let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_REQUESTS));
    tracing::info!(socket_path = %path, "Base-Connection Gateway 控制 socket 已就绪");

    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = limiter.clone().try_acquire_owned() else {
            tracing::warn!(
                error_kind = "gateway_control",
                "Gateway 控制请求超过并发上限"
            );
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = handle_connection(state, stream, gateway_uid).await {
                tracing::warn!(
                    error_kind = "gateway_control",
                    "Gateway 控制请求失败：{error}"
                );
            }
        });
    }
}

#[cfg(unix)]
async fn handle_connection(
    state: AppState,
    stream: tokio::net::UnixStream,
    gateway_uid: u32,
) -> anyhow::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    // Unix peer credential 由内核提供；只接受固定 Gateway UID，拒绝同组的其他进程。
    let peer = stream.peer_cred()?;
    if !is_trusted_gateway_peer(peer.uid(), gateway_uid) {
        anyhow::bail!("Gateway 控制调用方 UID 不受信任");
    }

    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader.take((MAX_CONTROL_LINE_BYTES + 1) as u64));
    let mut line = String::new();
    let size = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reader.read_line(&mut line),
    )
    .await??;
    let response = if size > MAX_CONTROL_LINE_BYTES || !line.ends_with('\n') {
        GatewayControlResponse::denied()
    } else {
        match serde_json::from_str::<GatewayControlRequest>(&line) {
            Ok(request) => dispatch(state, request).await,
            Err(_) => GatewayControlResponse::denied(),
        }
    };
    let payload = serde_json::to_vec(&response)?;
    writer.write_all(&payload).await?;
    writer.write_all(b"\n").await?;
    writer.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
fn is_trusted_gateway_peer(peer_uid: u32, gateway_uid: u32) -> bool {
    peer_uid == gateway_uid
}

#[cfg(unix)]
pub(crate) fn resolve_user_uid(username: &str) -> anyhow::Result<u32> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::ptr;

    let username = CString::new(username)?;
    let mut buffer_size = 16 * 1024;
    loop {
        let mut buffer = vec![0_u8; buffer_size];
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
        if error == libc::ERANGE {
            buffer_size = buffer_size
                .checked_mul(2)
                .filter(|size| *size <= 1024 * 1024)
                .ok_or_else(|| anyhow::anyhow!("系统账户信息缓冲区过大"))?;
            continue;
        }
        if error != 0 {
            anyhow::bail!("无法解析 Gateway 系统账户");
        }
        if result.is_null() {
            anyhow::bail!("Gateway 系统账户不存在");
        }
        return Ok(unsafe { (*result).pw_uid });
    }
}

#[cfg(unix)]
pub(crate) fn resolve_group_gid(group_name: &str) -> anyhow::Result<u32> {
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
            anyhow::bail!("无法解析 Gateway 控制 socket 用户组");
        }
        return Ok(unsafe { (*result).gr_gid });
    }
}

#[cfg(unix)]
pub(crate) fn assign_group(path: &std::path::Path, group_gid: u32) -> anyhow::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes())?;
    if unsafe { libc::chown(path.as_ptr(), u32::MAX, group_gid) } != 0 {
        anyhow::bail!("无法设置 Gateway 控制 socket 的 Unix 组");
    }
    Ok(())
}

#[cfg(unix)]
async fn dispatch(state: AppState, request: GatewayControlRequest) -> GatewayControlResponse {
    if request.version != CONTROL_PROTOCOL_VERSION {
        return GatewayControlResponse::denied();
    }
    let action = request.action.clone();
    match action.as_str() {
        "ticket_target" | "redeem" => {
            if request.session_id.is_empty() || request.session_id.len() > 128 {
                return GatewayControlResponse::denied();
            }
            redeem(state, request).await
        }
        "mark_active" | "mark_failed" | "mark_closed" | "finish_recording" | "check_active" => {
            if request.session_id.is_empty() || request.session_id.len() > 128 {
                GatewayControlResponse::denied()
            } else {
                mark_state(state, request).await
            }
        }
        // FIX-01：白名单是 `system_settings` 的唯一事实源，Gateway 每次升级都必须换取裁决。
        "authorize_origin" => authorize_origin(state, request).await,
        _ => GatewayControlResponse::denied(),
    }
}

/// 面板访问白名单的强制点：返回 `ok = true` 表示该 `Origin` 可建立 Base-Connection 会话。
///
/// Gateway 是"不读取数据库"的数据面进程，只能通过本 socket 换取裁决；这里不消费浏览器
/// 凭据（浏览器 Cookie 与首帧 ticket 只在 `redeem` 路径上使用），因此该动作本身不构成
/// 会话准入——最终准入仍由 `redeem` 与 `admit_gateway_session` 决定。
///
/// 白名单为空时保持 Gateway 既有语义：只接受与代理传入 `Host` 同源的 `Origin`。
#[cfg(unix)]
async fn authorize_origin(
    state: AppState,
    request: GatewayControlRequest,
) -> GatewayControlResponse {
    let Some(origin) = panel_origin::normalize_origin(&request.origin) else {
        return GatewayControlResponse::denied();
    };
    let Ok(view) = SystemService::new(state).get_panel_whitelist().await else {
        // 读取失败一律拒绝：白名单不可用时不能退化成"全部放行"。
        return GatewayControlResponse::denied();
    };
    // 面板 IP 的来源网段已由唯一公开入口校验，浏览器仍须与本次握手同源。
    let ip_panel = request
        .host
        .trim_end_matches(":443")
        .parse::<std::net::Ipv4Addr>()
        .is_ok();
    let allowed = panel_origin::origin_authority_matches_host(&origin, &request.host)
        && (ip_panel || panel_origin::origin_matches_any(&view.effective_origin_patterns, &origin));
    if !allowed {
        tracing::warn!(
            error_kind = "panel_access_whitelist",
            origin = %origin,
            "面板访问白名单拒绝该 Origin"
        );
        return GatewayControlResponse::denied();
    }
    GatewayControlResponse::allowed()
}

#[cfg(unix)]
async fn redeem(state: AppState, request: GatewayControlRequest) -> GatewayControlResponse {
    if request.cookie.is_empty() || request.cookie.len() > 8 * 1024 {
        return GatewayControlResponse::denied();
    }
    let Ok(cookie) = HeaderValue::from_str(&request.cookie) else {
        return GatewayControlResponse::denied();
    };
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, cookie);
    let Ok(main_session) = AuthService::new(state.clone())
        .current_session(&headers)
        .await
    else {
        return GatewayControlResponse::denied();
    };
    let viewport = TunnelViewport {
        width: request.width.unwrap_or(1024).clamp(1, 8_192),
        height: request.height.unwrap_or(768).clamp(1, 8_192),
        dpi: request.dpi.unwrap_or(96).clamp(48, 384),
    };
    let recording_ingest_limits =
        crate::gateway_tap::IngestLimits::from_policy(&state.config.recordings_manager.policy);
    let Some(tenant_id) = main_session.tenant_id else {
        return GatewayControlResponse::denied();
    };
    let context = crate::security::audit_context::AuditContext {
        tenant_id: Some(tenant_id),
        actor_id: main_session.user_id.clone(),
        request_id: None,
        platform_scope: false,
    };
    let service = RemoteService::new(state);
    if request.action == "ticket_target" && request.receipt.is_none() {
        let target = crate::security::audit_context::scope(
            context,
            service.ticket_target(&request.session_id, &main_session.session_id),
        )
        .await;
        return match target {
            Ok(target) => GatewayControlResponse {
                target: Some(target),
                ..GatewayControlResponse::allowed()
            },
            Err(_) => GatewayControlResponse::denied(),
        };
    }
    let Some(receipt) = request.receipt else {
        return GatewayControlResponse::denied();
    };
    if request.action != "redeem" || receipt.len() != 43 {
        return GatewayControlResponse::denied();
    }
    let Ok(plan) = crate::security::audit_context::scope(
        context,
        service.prepare_guacd_tunnel(
            &request.session_id,
            &receipt,
            &main_session.session_id,
            main_session.authz_version_snapshot,
            viewport,
        ),
    )
    .await
    else {
        return GatewayControlResponse::denied();
    };
    GatewayControlResponse {
        target: None,
        execution_owner: Some(crate::gateway_protocol::ExecutionOwner {
            tenant_id,
            embedded_files: plan.embedded_files,
            actor_id: main_session.user_id,
            session_id: request.session_id.clone(),
        }),
        ok: true,
        session_id: Some(request.session_id),
        socket_path: Some(plan.socket_path),
        connect_timeout_ms: Some(plan.connect_timeout_ms),
        params: Some(plan.params),
        recording_id: Some(plan.recording_id),
        recording_capability: Some(plan.recording_capability),
        recording_ingest_limits: Some(recording_ingest_limits),
    }
}

#[cfg(unix)]
async fn mark_state(state: AppState, request: GatewayControlRequest) -> GatewayControlResponse {
    let Some(owner) = &request.execution_owner else {
        return GatewayControlResponse::denied();
    };
    if owner.session_id != request.session_id
        || owner.actor_id.is_empty()
        || owner.actor_id.len() > 64
    {
        return GatewayControlResponse::denied();
    }
    let context = crate::security::audit_context::AuditContext {
        tenant_id: Some(owner.tenant_id),
        actor_id: owner.actor_id.clone(),
        request_id: None,
        platform_scope: false,
    };
    crate::security::audit_context::scope(context, apply_state(state, request)).await
}

#[cfg(unix)]
async fn apply_state(state: AppState, request: GatewayControlRequest) -> GatewayControlResponse {
    let service = RemoteService::new(state);
    let live = matches!(request.action.as_str(), "mark_active" | "check_active");
    if service
        .verify_gateway_owner(
            &request.session_id,
            live,
            request
                .execution_owner
                .as_ref()
                .is_some_and(|o| o.embedded_files),
        )
        .await
        .is_err()
    {
        return GatewayControlResponse::denied();
    }
    let reason = request.reason.as_deref().unwrap_or("gateway tunnel ended");
    let result = match request.action.as_str() {
        "check_active" => Ok(()),
        "mark_active" => service.mark_active(&request.session_id).await,
        "mark_failed" => service.mark_failed(&request.session_id, reason).await,
        "mark_closed" => service.mark_closed(&request.session_id, reason).await,
        "finish_recording" => {
            service
                .finish_recording(
                    &request.session_id,
                    request.recording_completed.unwrap_or(false),
                    request.reason.as_deref(),
                )
                .await
        }
        _ => return GatewayControlResponse::denied(),
    };
    if result.is_err() {
        return GatewayControlResponse::denied();
    }
    GatewayControlResponse {
        target: None,
        execution_owner: None,
        ok: true,
        session_id: Some(request.session_id),
        socket_path: None,
        connect_timeout_ms: None,
        params: None,
        recording_id: None,
        recording_capability: None,
        recording_ingest_limits: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_never_serializes_an_internal_error_detail() {
        let encoded = serde_json::to_string(&GatewayControlResponse::denied()).expect("serialize");
        assert_eq!(encoded, r#"{"ok":false}"#);
    }

    #[cfg(unix)]
    #[test]
    fn control_response_carries_managed_ingest_limits_without_cache_policy() {
        let mut response = GatewayControlResponse::allowed();
        response.recording_ingest_limits = Some(crate::gateway_tap::IngestLimits::from_policy(
            &Default::default(),
        ));
        let encoded = serde_json::to_value(response).unwrap();
        assert_eq!(encoded["recordingIngestLimits"]["sessionBytes"], 5242880);
        assert_eq!(encoded["recordingIngestLimits"]["queuePackets"], 1024);
        assert!(encoded.get("policy").is_none());
    }

    #[test]
    fn request_rejects_unknown_fields_at_the_control_seam() {
        let result = serde_json::from_str::<GatewayControlRequest>(
            r#"{"version":1,"action":"redeem","sessionId":"rs-1","connectionToken":"x","cookie":"a=b","extra":true}"#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn authorize_origin_request_carries_no_browser_credentials() {
        let request = serde_json::from_str::<GatewayControlRequest>(
            r#"{"version":1,"action":"authorize_origin","origin":"https://adms.test","host":"adms.test:443"}"#,
        )
        .expect("origin request");
        assert!(request.session_id.is_empty());
        assert!(request.cookie.is_empty());
        assert_eq!(request.origin, "https://adms.test");
        assert_eq!(request.host, "adms.test:443");
    }

    #[test]
    fn state_request_does_not_require_browser_credentials() {
        let request = serde_json::from_str::<GatewayControlRequest>(
            r#"{"version":1,"action":"mark_closed","sessionId":"rs-1","reason":"client closed"}"#,
        )
        .expect("state request");
        assert!(request.receipt.is_none());
        assert!(request.cookie.is_empty());
        assert_eq!(request.reason.as_deref(), Some("client closed"));
    }

    #[cfg(unix)]
    #[test]
    fn peer_policy_accepts_only_the_resolved_gateway_uid() {
        assert!(is_trusted_gateway_peer(1001, 1001));
        assert!(!is_trusted_gateway_peer(1000, 1001));
    }
}
