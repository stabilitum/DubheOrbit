use axum::http::HeaderMap;
use base64::Engine;
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use std::net::IpAddr;
use uuid::Uuid;

use crate::domain::iam::AuthorizedPrincipal;
use crate::domain::remote::{
    RECORDING_STATE_COMPLETED, RECORDING_STATE_FAILED, RECORDING_STATE_PENDING_REPLICATION,
    RECORDING_STATE_RECORDING, RECORDING_STATE_STARTING, RecordingListView,
    RecordingPlaybackOpenView, RemoteDeviceSummaryView, RemoteRecordingRecord, RemoteRecordingView,
    RemoteSessionOpenRequest, RemoteSessionOpenView, RemoteSessionRecord, RemoteSessionStateView,
    STATE_ACTIVE, STATE_CLOSED, STATE_CONNECTING, STATE_CREATED, STATE_FAILED,
};
use crate::error::AppError;
use crate::gateway_protocol::PUBLIC_WEBSOCKET_PATH;
use crate::plugin::guacd::GuacdConnectionParams;
use crate::plugin::identity_executor::IdentityExecutorClient;
use crate::repository::assets::AssetsRepository;
use crate::repository::iam::IamRepository;
use crate::repository::remote::{
    RemoteRecordingWriteValues, RemoteRepository, RemoteSessionWriteValues,
};
use crate::security::PLAYBACK_TOKEN_CONTEXT;
use crate::security::connection_target::ConnectionTargetPolicy;
use crate::security::crypto::{hmac_token_hash, session_token};
use crate::security::input::normalize_identifier;
use crate::service::audit::AuditService;
use crate::service::auth::AuthService;
use crate::service::iam::IamService;
use crate::service::storage_executor::StorageExecutorService;
use crate::state::AppState;
use crate::time::now_epoch_millis;

const MAX_DEVICE_ID_BYTES: usize = 64;
const MAX_SESSION_ID_BYTES: usize = 128;
const REMOTE_PROTOCOLS: [&str; 5] = ["ssh", "rdp", "vnc", "telnet", "sftp"];

const SESSION_OPENED_EVENT: &str = "remote.session.opened";
const SESSION_CLOSED_EVENT: &str = "remote.session.closed";
const BASE_CONNECTION_TRANSPORT: &str = "base-connection";
const MAX_RECORDING_LIST_ITEMS: i64 = 200;

/// Viewport hints from the WebSocket hello, used for the guacd `size` instruction. Consumed by the
/// Unix-only WebSocket tunnel; the fields are read there and on the real Linux binary.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, Copy)]
pub struct TunnelViewport {
    pub width: u32,
    pub height: u32,
    pub dpi: u32,
}

impl Default for TunnelViewport {
    fn default() -> Self {
        Self {
            width: 1024,
            height: 768,
            dpi: 96,
        }
    }
}

/// Everything the WebSocket handler needs to drive a guacd connection after hello validation.
/// Consumed by the Unix-only tunnel pump.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct GuacdTunnelPlan {
    pub embedded_files: bool,
    pub socket_path: String,
    pub connect_timeout_ms: u64,
    pub params: GuacdConnectionParams,
    pub recording_id: String,
    pub recording_capability: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RemoteAuditDetail<'a> {
    action: &'static str,
    session_id: &'a str,
    device_id: &'a str,
    protocol: &'a str,
    close_reason: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordingAuditDetail<'a> {
    action: &'static str,
    recording_id: &'a str,
    session_id: &'a str,
}

#[derive(Clone)]
pub struct RemoteService {
    state: AppState,
    repository: RemoteRepository,
    assets: AssetsRepository,
    iam_repository: IamRepository,
}

impl RemoteService {
    /// 视频片段读取始终重新验证会话、归属及短期票据；票据只通过请求头传递。
    pub async fn authorize_media(
        &self,
        headers: &HeaderMap,
        recording_id: &str,
    ) -> Result<String, AppError> {
        let principal = IamService::new(self.state.clone())
            .authenticate(headers)
            .await?;
        let session = AuthService::new(self.state.clone())
            .current_session(headers)
            .await?;
        let token = headers
            .get("x-recording-ticket")
            .and_then(|value| value.to_str().ok())
            .filter(|value| value.len() <= 512)
            .ok_or(AppError::Unauthorized)?;
        let hash = self.playback_token_hash(token)?;
        let allowed = self
            .state
            .data_access
            .database()
            .in_context(async |conn| {
                sqlx::query_scalar::<_, bool>(
                    "SELECT api.recordings_v2_authorize_playback($1,$2,$3,$4,$5,$6,$7)",
                )
                .bind(recording_id)
                .bind(hash)
                .bind(&session.session_id)
                .bind(&principal.user_id)
                .bind(now_epoch_millis())
                .bind(
                    i64::from(
                        self.state
                            .config
                            .recordings_manager
                            .policy
                            .playback_grant_seconds,
                    ) * 1000,
                )
                .bind(
                    self.state
                        .config
                        .backend
                        .session
                        .terminal_ticket_ttl_seconds as i64
                        * 1000,
                )
                .fetch_one(conn)
                .await
                .map_err(AppError::from)
            })
            .await?;
        if !allowed {
            return Err(AppError::Unauthorized);
        }
        Ok(principal.user_id)
    }
    pub fn new(state: AppState) -> Self {
        let database = state.data_access.database().clone();
        Self {
            repository: RemoteRepository::new(database.clone()),
            assets: AssetsRepository::new(database.clone()),
            iam_repository: IamRepository::new(database),
            state,
        }
    }

    /// 打开远程会话：校验交互式 op-token、解析设备、创建 `CREATED` 业务会话，并请求
    /// IdentityExecutor 签发绑定主 Session、远程 Session、设备和协议的一次性 Ticket。原始 Ticket
    /// 只在 WebSocket hello 响应中返回一次。
    ///
    /// 副作用：消费 op-token、写入 `remote_sessions`、签发 IdentityExecutor Ticket 并记录审计事件。
    pub async fn open_session(
        &self,
        headers: &HeaderMap,
        request: RemoteSessionOpenRequest,
    ) -> Result<RemoteSessionOpenView, AppError> {
        let device_id = normalize_identifier(&request.device_id, "device id", MAX_DEVICE_ID_BYTES)?;

        // Authenticate and resolve the acting principal + bound main session.
        let iam = IamService::new(self.state.clone());
        let principal = iam.authenticate(headers).await?;
        let auth = AuthService::new(self.state.clone());
        let session = auth.current_session(headers).await?;
        if session.tenant_id.is_none()
            || session.tenant_id != principal.tenant_id
            || session.user_id != principal.user_id
        {
            return Err(AppError::Unauthorized);
        }

        // Opening a remote session requires a DIALOG-authorized op-token scoped to this device.
        let scope = format!("remote.session.open:{device_id}");
        let op_token = request
            .authorization_token
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or(AppError::Unauthorized)?;
        auth.consume_op_token(headers, op_token, &scope).await?;

        // 查找设备与写入会话共享可信租户上下文；写入时再次检查设备及协议授权。
        let mut tx = self.state.data_access.database().begin().await?;
        let (protocol, port) = self
            .repository
            .connect_method(
                &mut tx,
                &device_id,
                normalize_protocol(request.protocol.as_deref())?,
            )
            .await?
            .ok_or_else(|| AppError::NotFound("远程设备不可用".into()))?;
        let device = self
            .assets
            .find_device_in_tx(&mut tx, &device_id)
            .await?
            .ok_or_else(|| AppError::NotFound("远程设备不可用".into()))?;

        let now = now_epoch_millis();
        let session_ttl_millis = ttl_millis(
            self.state
                .config
                .backend
                .session
                .terminal_session_ttl_seconds,
        )?;
        let token_ttl_millis = ttl_millis(
            self.state
                .config
                .backend
                .session
                .terminal_ticket_ttl_seconds,
        )?;
        let session_expires_at = now.saturating_add(session_ttl_millis);
        let token_expires_at = now.saturating_add(token_ttl_millis);
        let remote_session_id = format!("rs-{}", Uuid::new_v4());

        let file_browser = self
            .repository
            .allows_file_access(&mut tx, &device_id, &protocol)
            .await?;

        // Create the session row in CREATED state.
        self.repository
            .create_session(
                &mut tx,
                &RemoteSessionWriteValues {
                    session_id: &remote_session_id,
                    main_session_id: &session.session_id,
                    user_id: &principal.user_id,
                    device_id: &device_id,
                    protocol: &protocol,
                    state: STATE_CREATED,
                    created_at: now,
                    expires_at: session_expires_at,
                },
            )
            .await?;
        tx.commit().await?;

        // IdentityExecutor 是 Ticket 的唯一权威；主库只保存远程业务会话，不保存第二份 Ticket 摘要或认证上下文。
        let ticket_result = self
            .identity_executor()
            .issue_ticket(
                &session.session_id,
                &principal.user_id,
                &device_id,
                &protocol,
                &remote_session_id,
                i64::try_from(
                    self.state
                        .config
                        .backend
                        .session
                        .terminal_ticket_ttl_seconds,
                )
                .map_err(AppError::internal_from)?,
            )
            .await;
        let raw_token = match ticket_result {
            Ok(ticket) => ticket,
            Err(error) => {
                self.mark_failed(
                    &remote_session_id,
                    "IdentityExecutor ticket issuance failed",
                )
                .await?;
                return Err(error);
            }
        };
        self.record_audit(
            &principal,
            SESSION_OPENED_EVENT,
            "remote session opened",
            &remote_session_id,
            &device_id,
            &protocol,
            None,
        )
        .await?;

        Ok(RemoteSessionOpenView {
            session_id: remote_session_id,
            expires_at: millis_to_rfc3339(session_expires_at),
            protocol: protocol.clone(),
            transport: BASE_CONNECTION_TRANSPORT.to_string(),
            websocket_path: PUBLIC_WEBSOCKET_PATH.to_string(),
            file_browser,
            device: RemoteDeviceSummaryView {
                id: device.id,
                name: device.name,
                host: device.ip.unwrap_or_default(),
                port: port.unwrap_or(0),
            },
            connection_token: raw_token,
            connection_token_expires_at: millis_to_rfc3339(token_expires_at),
        })
    }

    /// 在 Gateway 消费前核验远程会话。核销回执时再次读取，防止两次请求之间状态变化。
    pub(crate) async fn ticket_target(
        &self,
        session_id: &str,
        expected_main_session_id: &str,
    ) -> Result<crate::gateway_protocol::TicketTarget, AppError> {
        let session_id = normalize_identifier(session_id, "session id", MAX_SESSION_ID_BYTES)?;
        let session = self
            .repository
            .find_session(&session_id)
            .await?
            .ok_or(AppError::Unauthorized)?;
        if session.state != STATE_CREATED
            || session.expires_at <= now_epoch_millis()
            || session.main_session_id != expected_main_session_id
        {
            return Err(AppError::Unauthorized);
        }
        Ok(crate::gateway_protocol::TicketTarget {
            session_id: session.main_session_id,
            device_id: session.device_id,
            protocol: session.protocol,
        })
    }

    /// 校验 Gateway 回执并准备 guacd 隧道参数。
    ///
    /// 参数：`session_id`、`receipt`、已认证的 `expected_main_session_id`、该主会话的
    /// `expected_authz_version` 快照与客户端可视区。返回值：成功时返回 guacd socket 路径和连接参数。
    /// 前置条件：调用方已经通过 Gateway 控制 socket 验证主会话；远程会话必须处于 `CREATED`，
    /// Ticket 快照和消费后重新读取的当前 IAM 用户都必须仍与该授权版本一致且用户处于启用状态。
    /// 副作用：原子消费同时绑定远程会话和主会话的一次性令牌，在内存中解密设备凭据，并把会话
    /// 从 `CREATED` 迁移到 `CONNECTING`。任一校验、数据库或凭据处理失败均返回 `AppError`。
    /// 原始连接令牌绝不记录日志，解密后的机密只存在于返回参数，并会在握手后释放。
    #[cfg_attr(not(unix), allow(dead_code))]
    pub async fn prepare_guacd_tunnel(
        &self,
        session_id: &str,
        receipt: &str,
        expected_main_session_id: &str,
        expected_authz_version: i64,
        viewport: TunnelViewport,
    ) -> Result<GuacdTunnelPlan, AppError> {
        let session_id = normalize_identifier(session_id, "session id", MAX_SESSION_ID_BYTES)?;
        let now = now_epoch_millis();

        // 回执不能跨会话使用，业务会话被关闭时直接拒绝。
        let session = self
            .repository
            .find_session(&session_id)
            .await?
            .ok_or(AppError::Unauthorized)?;
        if session.state != STATE_CREATED
            || session.expires_at <= now
            || session.main_session_id != expected_main_session_id
        {
            return Err(AppError::Unauthorized);
        }
        let binding = self
            .identity_executor()
            .redeem_ticket_receipt(
                receipt,
                expected_main_session_id,
                &session.device_id,
                &session.protocol,
                &session_id,
            )
            .await?;
        if !ticket_binding_matches_session(&binding, &session, expected_authz_version, now) {
            return Err(AppError::Unauthorized);
        }
        let current_user = self
            .iam_repository
            .find_user_by_id(&binding.user_id)
            .await?
            .ok_or(AppError::Unauthorized)?;
        if !current_iam_allows_ticket(&current_user, &binding) {
            return Err(AppError::Unauthorized);
        }
        // Base-Connection 是唯一远程数据面。浏览器永远不能指定目标；只有一次性 ticket 原子消费后
        // 才能组装连接计划。
        if transport_for(&session.protocol) != RemoteTransport::BaseConnection {
            self.mark_failed(
                &session_id,
                &format!("protocol {} is not served by guacd", session.protocol),
            )
            .await?;
            return Err(AppError::NotImplemented(
                "this protocol has no Base-Connection transport",
            ));
        }

        // Resolve device + credential and assemble guacd params.
        let mut tx = self.state.data_access.database().begin().await?;
        let method = self
            .repository
            .guacd_method(&mut tx, &session.device_id, &session.protocol)
            .await?
            .ok_or(AppError::Unauthorized)?;
        let device = self
            .assets
            .find_device_in_tx(&mut tx, &session.device_id)
            .await?
            .ok_or(AppError::Unauthorized)?;
        tx.commit().await?;
        let mut target = GuacdTarget::from_device(&device);
        target.ssh_port = method.port;
        let secondary = device
            .protocol
            .as_deref()
            .is_some_and(|p| p != session.protocol);
        if method.credential_id.is_some() || secondary {
            target.ssh_username = None;
        }
        target.credential_id = method.credential_id;
        let policy = crate::service::system::SystemService::new(self.state.clone())
            .get_connection_target_policy()
            .await?
            .policy;
        let target = validate_connection_target(&target, &session.protocol, &policy).await?;
        let mut params = self
            .assemble_guacd_params(
                &target,
                &session.protocol,
                viewport,
                Some(&session.device_id),
            )
            .await?;
        if method.embedded_files && session.protocol == "ssh" {
            params.values.insert("enable-sftp".into(), "true".into());
        }
        if method.embedded_files {
            enable_rdp_drive(
                &mut params,
                &self.state.config.plugins.base_connection.socket_path,
            )?;
        }

        let (recording_id, recording_capability) = self.start_recording(&session).await?;

        // Transition CREATED -> CONNECTING only after the mandatory encrypted recording has been
        // allocated. This prevents an unrecorded remote tunnel from being opened by accident.
        if let Err(error) = self
            .repository
            .update_session_state(&session_id, STATE_CONNECTING, Some(now), None, None, None)
            .await
        {
            let _ = StorageExecutorService::abort_recording(&recording_capability).await;
            return Err(error);
        }

        Ok(GuacdTunnelPlan {
            embedded_files: method.embedded_files,
            socket_path: self
                .state
                .config
                .plugins
                .base_connection
                .socket_path
                .clone(),
            connect_timeout_ms: self.state.config.plugins.base_connection.connect_timeout_ms,
            params,
            recording_id,
            recording_capability,
        })
    }

    /// 状态回执先核对持久化会话归属。活动连接另需主登录、期限和设备授权仍有效；
    /// 允许撤权后在原归属内收尾，避免丢失已经录制的内容。
    #[cfg(unix)]
    pub async fn verify_gateway_owner(
        &self,
        session_id: &str,
        live: bool,
        embedded_files: bool,
    ) -> Result<(), AppError> {
        let Some(session) = self.repository.find_session(session_id).await? else {
            // 撤权或删除设备后仍可按持久录像归属封存；不得借此恢复连接。
            return if !live
                && self
                    .repository
                    .find_recording_by_session(session_id)
                    .await?
                    .is_some()
            {
                Ok(())
            } else {
                Err(AppError::Unauthorized)
            };
        };
        if live {
            if session.expires_at <= now_epoch_millis()
                || !matches!(session.state.as_str(), STATE_CONNECTING | STATE_ACTIVE)
            {
                return Err(AppError::Unauthorized);
            }
            let main = AuthService::new(self.state.clone())
                .current_session_by_hash(&session.main_session_id)
                .await?;
            let owner = crate::security::audit_context::current().ok_or(AppError::Unauthorized)?;
            if main.tenant_id.is_none()
                || main.tenant_id != owner.tenant_id
                || main.user_id != session.user_id
            {
                return Err(AppError::Unauthorized);
            }
            let mut tx = self.state.data_access.database().begin().await?;
            let method = self
                .repository
                .guacd_method(&mut tx, &session.device_id, &session.protocol)
                .await?
                .ok_or(AppError::Unauthorized)?;
            if embedded_files && !method.embedded_files {
                return Err(AppError::Unauthorized);
            }
            tx.commit().await?;
        }
        Ok(())
    }

    /// Marks a prepared session ACTIVE once the guacd handshake succeeds.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub async fn mark_active(&self, session_id: &str) -> Result<(), AppError> {
        self.repository
            .update_session_state(
                session_id,
                STATE_ACTIVE,
                None,
                Some(now_epoch_millis()),
                None,
                None,
            )
            .await?;
        if let Some(recording_id) = self
            .repository
            .find_recording_by_session(session_id)
            .await?
        {
            self.repository
                .update_recording_state(
                    &recording_id,
                    RECORDING_STATE_RECORDING,
                    Some(now_epoch_millis()),
                    None,
                    None,
                )
                .await?;
        }
        Ok(())
    }

    /// Marks a session FAILED with a reason (guacd handshake or tunnel error).
    pub async fn mark_failed(&self, session_id: &str, reason: &str) -> Result<(), AppError> {
        let reason: String = reason.chars().take(255).collect();
        self.repository
            .update_session_state(
                session_id,
                STATE_FAILED,
                None,
                None,
                Some(now_epoch_millis()),
                Some(&reason),
            )
            .await
    }

    /// Marks a session CLOSED when the tunnel ends normally.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub async fn mark_closed(&self, session_id: &str, reason: &str) -> Result<(), AppError> {
        let reason: String = reason.chars().take(255).collect();
        self.repository
            .update_session_state(
                session_id,
                STATE_CLOSED,
                None,
                None,
                Some(now_epoch_millis()),
                Some(&reason),
            )
            .await
    }

    /// 完成 Gateway 已安全收尾的录像。StorageExecutor 的复制状态对控制面表现为
    /// `PENDING_REPLICATION`；任何写入或收尾异常均永久标为 `FAILED`，绝不伪造完成。
    pub async fn finish_recording(
        &self,
        session_id: &str,
        completed: bool,
        reason: Option<&str>,
    ) -> Result<(), AppError> {
        let Some(recording_id) = self
            .repository
            .find_recording_by_session(session_id)
            .await?
        else {
            return Err(AppError::NotFound(
                "remote recording does not exist".to_string(),
            ));
        };
        let now = now_epoch_millis();
        let state = if completed {
            RECORDING_STATE_PENDING_REPLICATION
        } else {
            RECORDING_STATE_FAILED
        };
        let operation = self.repository.recording_operation(&recording_id).await?;
        if completed {
            StorageExecutorService::sealed_recording_info(operation).await?;
        } else {
            StorageExecutorService::abort_raw(operation).await?;
        }
        self.repository
            .update_recording_state(&recording_id, state, None, Some(now), reason)
            .await?;
        // 持久扫描会补登任务；派生失败不改变已经封存的权威 raw。
        if completed
            && crate::service::recordings::enqueue_finished(&self.state)
                .await
                .is_err()
        {
            tracing::warn!(
                reason_code = "recordings_enqueue_retry",
                "录像任务等待控制面扫描补登"
            );
        }
        Ok(())
    }

    async fn start_recording(
        &self,
        session: &RemoteSessionRecord,
    ) -> Result<(String, String), AppError> {
        let recording_id = format!("rr-{}", Uuid::new_v4());
        let storage_operation_id = Uuid::new_v4();
        let mut dek = [0_u8; 32];
        OsRng.fill_bytes(&mut dek);
        let capability = StorageExecutorService::start_recording(
            storage_operation_id,
            &dek,
            self.state.config.recordings_manager.policy.raw_days,
        )
        .await?;
        let dek_base64 = base64::engine::general_purpose::STANDARD.encode(dek);
        let wrapped_dek = match self.state.credential_cipher.encrypt(&dek_base64) {
            Ok(value) => value,
            Err(error) => {
                let _ = StorageExecutorService::abort_recording(&capability).await;
                return Err(AppError::from(error));
            }
        };
        let write = RemoteRecordingWriteValues {
            recording_id: &recording_id,
            session_id: &session.session_id,
            user_id: &session.user_id,
            device_id: &session.device_id,
            protocol: &session.protocol,
            storage_operation_id,
            wrapped_dek: &wrapped_dek,
            state: RECORDING_STATE_STARTING,
            created_at: now_epoch_millis(),
        };
        if let Err(error) = self.repository.create_recording(&write).await {
            let _ = StorageExecutorService::abort_recording(&capability).await;
            return Err(error);
        }
        Ok((recording_id, capability))
    }

    /// 设备连通性试连（A3）：把请求交给 Gateway，由它执行 guacd 真握手并回结果。
    ///
    /// 复用 [`Self::assemble_guacd_params`]，因此凭据解密与 SSH 主机密钥校验与开会话路径**同源**；
    /// 只回布尔结果，失败细节留在 Gateway，避免把目标内部信息带到前端。
    ///
    /// 约束：**同一用户同一时刻只允许 1 个试连**（否则该端点可被当作内网扫描器），
    /// 并发超限返回 429；每次尝试都记一条自助审计事件（成功与失败都记）。
    #[cfg_attr(not(unix), allow(dead_code))]
    pub async fn test_connection(
        &self,
        principal: &AuthorizedPrincipal,
        target: &GuacdTarget,
        protocol: &str,
    ) -> Result<bool, AppError> {
        let slot = acquire_test_slot(&principal.user_id)?;
        let policy = crate::service::system::SystemService::new(self.state.clone())
            .get_connection_target_policy()
            .await?
            .policy;
        let target = validate_connection_target(target, protocol, &policy).await?;
        // 并发槽覆盖 DNS 与参数装配，避免试连接口被用作并发解析和内网扫描器。
        let params = self
            .assemble_guacd_params(&target, protocol, TunnelViewport::default(), None)
            .await?;
        let outcome = request_gateway_test_handshake(&params).await;
        let success = matches!(outcome, Ok(true));
        self.record_test_connection_audit(principal, protocol, success, None)
            .await?;
        drop(slot);
        outcome
    }

    /// 未登记的非终端设备只检查单个已批准端口，不向草稿地址发送保存的凭据。
    pub(crate) async fn test_port(
        &self,
        principal: &AuthorizedPrincipal,
        target: &GuacdTarget,
        protocol: &str,
    ) -> Result<bool, AppError> {
        let _slot = acquire_test_slot(&principal.user_id)?;
        let policy = crate::service::system::SystemService::new(self.state.clone())
            .get_connection_target_policy()
            .await?
            .policy;
        let checked = validate_connection_target(target, protocol, &policy).await?;
        let ip: IpAddr = checked
            .ip
            .ok_or(AppError::Internal)?
            .parse()
            .map_err(AppError::internal_from)?;
        let port = checked.ssh_port.ok_or(AppError::Internal)? as u16;
        let success = matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::net::TcpStream::connect((ip, port))
            )
            .await,
            Ok(Ok(_))
        );
        self.record_test_connection_audit(principal, protocol, success, None)
            .await?;
        Ok(success)
    }

    /// 记录一次试连审计事件（成功与失败都记，便于事后追溯"谁在扫哪"）。
    async fn record_test_connection_audit(
        &self,
        principal: &AuthorizedPrincipal,
        protocol: &str,
        success: bool,
        device_id: Option<&str>,
    ) -> Result<(), AppError> {
        // 事务由 DatabaseStore 开启：`RemoteRepository` 未暴露 `begin()`。
        let mut transaction = self.state.data_access.database().begin().await?;
        AuditService::new(self.state.clone())
            .record_self_service_event_in_transaction(
                &mut transaction,
                "remote.device.test_connection",
                "设备连通性试连",
                &principal.username,
                device_id.unwrap_or(protocol),
                &serde_json::json!({ "protocol": protocol, "success": success, "deviceId": device_id }),
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Assembles guacd connection parameters from a connection target and (optionally) its
    /// decrypted credential. Maps target/credential fields to guacd parameter names per protocol.
    ///
    /// 入参从"设备行"改为 `GuacdTarget`：开会话时设备已持久化，而**试连时设备尚未创建**。
    /// 两条路径必须共用这一份装配逻辑，否则凭据解密与 SSH 主机密钥校验会出现两份实现并分叉
    /// （安全敏感路径）。本重构**不改变任何行为**。
    #[cfg_attr(not(unix), allow(dead_code))]
    async fn assemble_guacd_params(
        &self,
        target: &GuacdTarget,
        protocol: &str,
        viewport: TunnelViewport,
        device_id: Option<&str>,
    ) -> Result<GuacdConnectionParams, AppError> {
        let mut values: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        if let Some(host) = target.ip.as_deref().filter(|value| !value.is_empty()) {
            values.insert("hostname".to_string(), host.to_string());
            if protocol == "rdp"
                && let Some(name) = target.address.as_ref()
            {
                values.insert("cert-name".to_string(), name.clone());
            }
        } else if let Some(address) = target.address.as_deref() {
            values.insert("hostname".to_string(), address.to_string());
        }
        if let Some(port) = target.ssh_port {
            values.insert("port".to_string(), port.to_string());
        }
        if let Some(username) = target
            .ssh_username
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            values.insert("username".to_string(), username.to_string());
        }

        // When the target references a credential, decrypt its secrets and map them in.
        if let Some(credential_id) = target
            .credential_id
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            let (username, auth_type, enc_password, enc_private_key) = self
                .assets
                .find_credential_secrets(device_id, credential_id, protocol)
                .await?
                .ok_or_else(|| AppError::BadRequest("连接凭据不可用或协议不匹配".into()))?;
            if !username.is_empty() && !values.contains_key("username") {
                values.insert("username".to_string(), username);
            }
            if matches!(auth_type.as_str(), "certificate" | "negotiate") {
                if protocol != "rdp" {
                    return Err(AppError::BadRequest("该域登录凭据仅适用于 RDP".into()));
                }
                values.insert("security".into(), "nla".into());
            }
            if let Some(enc) = enc_password {
                let password = self
                    .state
                    .credential_cipher
                    .decrypt(&enc)
                    .map_err(AppError::from)?;
                values.insert("password".to_string(), password);
            }
            if let Some(enc) = enc_private_key {
                let private_key = self
                    .state
                    .credential_cipher
                    .decrypt(&enc)
                    .map_err(AppError::from)?;
                if auth_type == "certificate" {
                    let (certificate, key): (String, String) =
                        serde_json::from_str(&private_key).map_err(AppError::internal_from)?;
                    values.insert("smartcard-certificate".into(), certificate);
                    values.insert("smartcard-private-key".into(), key);
                    // 软件卡在本次会话使用随机 PIN；不把证书文件口令发送到设备。
                    values.insert(
                        "password".into(),
                        format!("{:08}", Uuid::new_v4().as_u128() % 100_000_000),
                    );
                } else if auth_type == "private_key" {
                    values.insert("private-key".to_string(), private_key);
                }
            } else if auth_type == "certificate" {
                return Err(AppError::BadRequest("域登录证书缺少私钥".into()));
            }
        }

        // 试连可用表单里的内联密码：仅在凭据未提供 `password` 时生效（凭据优先）。
        if !values.contains_key("password")
            && let Some(password) = target
                .ssh_password
                .as_deref()
                .filter(|value| !value.is_empty())
        {
            values.insert("password".to_string(), password.to_string());
        }

        // guacd 侧的 host-key 校验是 fail-open，故未登记公钥行的 SSH 设备必须在此拒绝。
        apply_ssh_host_key(&mut values, protocol, target.ssh_host_key_line.as_deref())?;
        // 开发环境使用 FreeRDP 原生 TOFU 保存首次证书并拒绝变更；其他环境严格校验。
        // 设备显式关闭校验时保持原有的 ignore-cert 语义。
        apply_rdp_settings(
            &mut values,
            protocol,
            target.rdp_validate_certificate,
            self.state.config.app.env == "dev",
        );
        normalize_rdp_username(&mut values, protocol);

        Ok(GuacdConnectionParams {
            protocol: protocol.to_string(),
            values,
            width: viewport.width,
            height: viewport.height,
            dpi: viewport.dpi,
        })
    }

    /// Returns the state view for a session the caller owns (same main session).
    pub async fn session_state(
        &self,
        headers: &HeaderMap,
        session_id: &str,
    ) -> Result<RemoteSessionStateView, AppError> {
        let session_id = normalize_identifier(session_id, "session id", MAX_SESSION_ID_BYTES)?;
        let record = self.authorize_session_owner(headers, &session_id).await?;
        Ok(session_record_to_view(record))
    }

    /// Closes a session the caller owns, transitioning it to CLOSED.
    pub async fn close_session(
        &self,
        headers: &HeaderMap,
        session_id: &str,
    ) -> Result<RemoteSessionStateView, AppError> {
        let session_id = normalize_identifier(session_id, "session id", MAX_SESSION_ID_BYTES)?;
        let record = self.authorize_session_owner(headers, &session_id).await?;
        let principal = IamService::new(self.state.clone())
            .authenticate(headers)
            .await?;

        if record.state != STATE_CLOSED {
            self.repository
                .update_session_state(
                    &session_id,
                    STATE_CLOSED,
                    None,
                    None,
                    Some(now_epoch_millis()),
                    Some("closed by user"),
                )
                .await?;
            self.record_audit(
                &principal,
                SESSION_CLOSED_EVENT,
                "remote session closed",
                &session_id,
                &record.device_id,
                &record.protocol,
                Some("closed by user"),
            )
            .await?;
        }

        let updated = self.authorize_session_owner(headers, &session_id).await?;
        Ok(session_record_to_view(updated))
    }

    /// 返回当前主体拥有的最近录像。录像业务元数据永远不返回 Wrapped DEK、存储 capability 或路径。
    pub async fn list_recordings(
        &self,
        headers: &HeaderMap,
        query: crate::domain::remote::RecordingListQuery,
    ) -> Result<RecordingListView, AppError> {
        let principal = IamService::new(self.state.clone())
            .authenticate(headers)
            .await?;
        let keyword = query.keyword.as_deref().unwrap_or("").trim();
        if keyword.len() > 256
            || query.started_after.is_some_and(|value| value < 0)
            || query.started_before.is_some_and(|value| value < 0)
            || matches!((query.started_after, query.started_before), (Some(start), Some(end)) if start > end)
        {
            return Err(AppError::BadRequest("录像查询条件无效".to_string()));
        }
        let (limit, offset, paged) = match (query.page, query.page_size) {
            (None, None) => (MAX_RECORDING_LIST_ITEMS, 0, false),
            (Some(page), Some(size @ 1..=200)) if page > 0 => {
                (i64::from(size), i64::from(page - 1) * i64::from(size), true)
            }
            _ => return Err(AppError::BadRequest("录像分页参数无效".to_string())),
        };
        let (total, records) = self
            .repository
            .list_recordings_for_user(
                &principal.user_id,
                limit,
                offset,
                keyword,
                query.started_after,
                query.started_before,
            )
            .await?;
        let list = records.into_iter().map(recording_record_to_view).collect();
        Ok(if paged {
            RecordingListView::Page { list, total }
        } else {
            RecordingListView::Legacy(list)
        })
    }

    /// 校验主会话、用户归属和专属 op-token 后签发短时视频票据；每次分段读取重新验证。
    pub async fn open_recording_playback(
        &self,
        headers: &HeaderMap,
        recording_id: &str,
        request: crate::domain::remote::RecordingPlaybackOpenRequest,
    ) -> Result<RecordingPlaybackOpenView, AppError> {
        let recording_id =
            normalize_identifier(recording_id, "recording id", MAX_SESSION_ID_BYTES)?;
        let principal = IamService::new(self.state.clone())
            .authenticate(headers)
            .await?;
        let auth = AuthService::new(self.state.clone());
        let main_session = auth.current_session(headers).await?;
        let scope = format!("remote.recording.playback:{recording_id}");
        let op_token = request
            .authorization_token
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or(AppError::Unauthorized)?;
        auth.consume_op_token(headers, op_token, &scope).await?;

        let recording = self
            .repository
            .find_recording_for_user(&recording_id, &principal.user_id)
            .await?
            .ok_or_else(|| AppError::NotFound("remote recording does not exist".to_string()))?;
        if !recording_is_playable(&recording) {
            return Err(AppError::BadRequest(
                "remote recording is not available for playback".to_string(),
            ));
        }
        let now = now_epoch_millis();
        let expires_at = now.saturating_add(ttl_millis(
            self.state
                .config
                .backend
                .session
                .terminal_ticket_ttl_seconds,
        )?);
        let raw_token = session_token().map_err(AppError::from)?;
        let token_hash = self.playback_token_hash(&raw_token)?;
        self.repository
            .create_playback_token(
                &format!("rpt-{}", Uuid::new_v4()),
                &token_hash,
                &main_session.session_id,
                &principal.user_id,
                &recording_id,
                expires_at,
                now,
            )
            .await?;
        self.record_recording_audit(
            &principal,
            "remote.recording.playback_issued",
            "remote recording playback ticket issued",
            &recording,
        )
        .await?;
        Ok(RecordingPlaybackOpenView {
            recording_id,
            playback_token: raw_token,
            playback_token_expires_at: millis_to_rfc3339(expires_at),
        })
    }

    #[cfg(unix)]
    pub(crate) async fn test_registered_database(
        &self,
        principal: &AuthorizedPrincipal,
        device_id: &str,
        protocol: &str,
    ) -> Result<(), AppError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let device_id = normalize_identifier(device_id, "device id", MAX_DEVICE_ID_BYTES)?;
        let policy = crate::database_catalog::policy(&self.state).await?;
        if !policy.allows(protocol) {
            return Err(AppError::Forbidden("数据库连接或驱动未启用".into()));
        }
        if !crate::database_catalog::supports(protocol, "test_connection") {
            return Err(AppError::BadRequest("该预设未安装可试连的驱动".into()));
        }
        let _slot = acquire_test_slot(&principal.user_id)?;
        let plan = self
            .database_plan(&device_id, protocol, "database_test")
            .await?;
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(u64::from(policy.connect_timeout_seconds)),
            async {
                let mut socket =
                    tokio::net::UnixStream::connect("/run/devicemanage/extra-connection.sock")
                        .await?;
                let bytes = serde_json::to_vec(&plan)?;
                socket.write_u32(bytes.len() as u32).await?;
                socket.write_all(&bytes).await?;
                socket.shutdown().await?;
                let mut bytes = Vec::new();
                socket.take(1025).read_to_end(&mut bytes).await?;
                Ok::<_, std::io::Error>(
                    bytes.len() <= 1024
                        && serde_json::from_slice::<serde_json::Value>(&bytes)?["ok"] == true,
                )
            },
        )
        .await;
        let success = matches!(outcome, Ok(Ok(true)));
        self.record_test_connection_audit(principal, protocol, success, Some(&device_id))
            .await?;
        match outcome {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err(AppError::BadRequest("数据库认证或服务连接失败".into())),
            _ => Err(AppError::ServiceUnavailable),
        }
    }

    #[cfg(unix)]
    pub(crate) async fn database_plan(
        &self,
        device_id: &str,
        protocol: &str,
        action: &str,
    ) -> Result<serde_json::Value, AppError> {
        if !crate::database_catalog::supports(protocol, "test_connection")
            || !matches!(action, "database_test" | "database_open")
        {
            return Err(AppError::BadRequest("该驱动尚未适配".into()));
        }
        #[derive(sqlx::FromRow)]
        struct Method {
            ip: Option<String>,
            address: Option<String>,
            port: i32,
            options: String,
            username: Option<String>,
            encrypted_password: Option<String>,
        }
        let method = self
            .state
            .data_access
            .database()
            .in_context(async |conn| {
                sqlx::query_as::<_, Method>(include_str!(
                    "../repository/remote-database-method.sql"
                ))
                .bind(device_id)
                .bind(protocol)
                .bind(action == "database_test")
                .fetch_optional(conn)
                .await
                .map_err(AppError::from)
            })
            .await?
            .ok_or_else(|| AppError::NotFound("设备连接方式不可用".into()))?;
        let options: std::collections::BTreeMap<String, String> =
            serde_json::from_str(&method.options).map_err(AppError::internal_from)?;
        let service = if protocol == "db:oracle" {
            options
                .get("serviceName")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::BadRequest("请先保存 Oracle 服务名".into()))?
        } else {
            options.get("database").map_or("", String::as_str)
        };
        let target_policy = crate::service::system::SystemService::new(self.state.clone())
            .get_connection_target_policy()
            .await?
            .policy;
        let target = GuacdTarget {
            ip: method.ip,
            address: method.address,
            ssh_port: Some(method.port),
            ..Default::default()
        };
        let checked = validate_connection_target(&target, protocol, &target_policy).await?;
        let (username, encrypted) = method
            .username
            .zip(method.encrypted_password)
            .ok_or_else(|| AppError::BadRequest("请先为此连接方式绑定密码凭据".into()))?;
        let password = self
            .state
            .credential_cipher
            .decrypt(&encrypted)
            .map_err(AppError::from)?;
        let mut plan = serde_json::json!({"Action":action, "Protocol":protocol, "IP":checked.ip, "Port":method.port, "Database":service, "AuthSource":options.get("authSource").map_or("",String::as_str), "Username":username, "Password":password});
        if let Some(name) = checked.address.as_deref() {
            plan["ServerName"] = serde_json::json!(name.to_ascii_lowercase());
        } else if protocol == "db:snowflake" {
            return Err(AppError::BadRequest(
                "Snowflake 设备需要登记租户域名".into(),
            ));
        }
        if protocol == "db:snowflake" {
            for (key, field) in [
                ("Account", "account"),
                ("Warehouse", "warehouse"),
                ("Schema", "schema"),
            ] {
                plan[key] = serde_json::json!(options.get(field).map_or("", String::as_str));
            }
        }
        Ok(plan)
    }

    /// 只接受已登记设备上附加的 FTP 连接方式；不接受客户端提供主机、端口或凭据。
    #[cfg(unix)]
    pub(crate) async fn ftp_plan(
        &self,
        headers: &HeaderMap,
        session_id: &str,
    ) -> Result<serde_json::Value, AppError> {
        let session = self.active_file_session(headers, session_id).await?;
        #[derive(sqlx::FromRow)]
        struct FtpMethod {
            ip: Option<String>,
            address: Option<String>,
            port: i32,
            username: String,
            encrypted_password: String,
        }
        let method = self
            .state
            .data_access
            .database()
            .in_context(async |conn| {
                sqlx::query_as::<_, FtpMethod>(include_str!("../repository/remote-ftp-method.sql"))
                    .bind(&session.device_id)
                    .bind(&session.protocol)
                    .fetch_optional(conn)
                    .await
                    .map_err(AppError::from)
            })
            .await?
            .ok_or_else(|| AppError::BadRequest("设备没有可用的 FTP 密码凭据".into()))?;
        let policy = crate::service::system::SystemService::new(self.state.clone())
            .get_connection_target_policy()
            .await?
            .policy;
        let target = GuacdTarget {
            ip: method.ip,
            address: method.address,
            ssh_port: Some(method.port),
            ..Default::default()
        };
        let target = validate_connection_target(&target, "ftp", &policy).await?;
        let password = self
            .state
            .credential_cipher
            .decrypt(&method.encrypted_password)
            .map_err(AppError::from)?;
        Ok(serde_json::json!({
            "Protocol": "ftp", "IP": target.ip, "Port": method.port,
            "Username": method.username, "Password": password
        }))
    }

    #[cfg(unix)]
    pub(crate) async fn active_file_session(
        &self,
        headers: &HeaderMap,
        session_id: &str,
    ) -> Result<RemoteSessionRecord, AppError> {
        let record = self.authorize_session_owner(headers, session_id).await?;
        if record.protocol == "rdp"
            || record.state != STATE_ACTIVE
            || record.expires_at <= now_epoch_millis()
        {
            return Err(AppError::Forbidden("文件浏览需要有效的非 RDP 会话".into()));
        }
        let mut tx = self.state.data_access.database().begin().await?;
        let allowed = self
            .repository
            .allows_file_access(&mut tx, &record.device_id, &record.protocol)
            .await?;
        tx.commit().await?;
        if !allowed {
            return Err(AppError::Forbidden("当前授权不允许访问设备文件".into()));
        }
        Ok(record)
    }

    /// Loads a session and enforces that it belongs to the caller's current main session.
    async fn authorize_session_owner(
        &self,
        headers: &HeaderMap,
        session_id: &str,
    ) -> Result<RemoteSessionRecord, AppError> {
        let session = AuthService::new(self.state.clone())
            .current_session(headers)
            .await?;
        if session.tenant_id.is_none() {
            return Err(AppError::NotFound("远程会话不存在".into()));
        }
        self.repository
            .find_authorized_session(session_id, &session.session_id)
            .await?
            .ok_or_else(|| AppError::NotFound("远程会话不存在".into()))
    }

    async fn record_recording_audit(
        &self,
        principal: &AuthorizedPrincipal,
        event_type: &'static str,
        summary: &'static str,
        recording: &RemoteRecordingRecord,
    ) -> Result<(), AppError> {
        let detail = RecordingAuditDetail {
            action: "playback_issued",
            recording_id: &recording.recording_id,
            session_id: &recording.session_id,
        };
        let mut transaction = self.state.data_access.database().begin().await?;
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                event_type,
                summary,
                &recording.recording_id,
                &detail,
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    fn identity_executor(&self) -> IdentityExecutorClient {
        IdentityExecutorClient::new(
            self.state.config.identity_executor.socket_path.clone(),
            self.state.config.identity_executor.hmac_secret.clone(),
        )
    }

    fn playback_token_hash(&self, raw_token: &str) -> Result<String, AppError> {
        Ok(hmac_token_hash(
            &self.state.config.backend.session.playback_token_secret,
            PLAYBACK_TOKEN_CONTEXT,
            raw_token,
        )?)
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_audit(
        &self,
        principal: &AuthorizedPrincipal,
        event_type: &'static str,
        summary: &'static str,
        session_id: &str,
        device_id: &str,
        protocol: &str,
        close_reason: Option<&str>,
    ) -> Result<(), AppError> {
        let detail = RemoteAuditDetail {
            action: if close_reason.is_some() {
                "closed"
            } else {
                "opened"
            },
            session_id,
            device_id,
            protocol,
            close_reason,
        };
        let mut transaction = self.state.data_access.database().begin().await?;
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                event_type,
                summary,
                session_id,
                &detail,
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }
}

const TEST_TARGET_MAX_BYTES: usize = 253;

/// 只发现主机公钥，不建立可信关系；调用方须向管理员展示指纹并确认后才可保存。
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredSshHostKey {
    pub address: String,
    pub port: u16,
    pub host_key_line: String,
    pub fingerprint: String,
}

impl RemoteService {
    /// 受控主机公钥发现：认证/API grant 由路由中间件校验，策略与试连共用。
    /// 不发送凭据、不写数据库；DNS/进程均超时，输出最多 16 KiB，失败不放行未知密钥。
    pub async fn discover_ssh_host_key(
        &self,
        principal: &AuthorizedPrincipal,
        address: String,
        port: Option<i32>,
    ) -> Result<DiscoveredSshHostKey, AppError> {
        use tokio::io::AsyncReadExt;

        let _slot = acquire_test_slot(&principal.user_id)?;
        let policy = crate::service::system::SystemService::new(self.state.clone())
            .get_connection_target_policy()
            .await?
            .policy;
        let target = validate_connection_target(
            &GuacdTarget {
                address: Some(address),
                ssh_port: port,
                ..GuacdTarget::default()
            },
            "ssh",
            &policy,
        )
        .await?;
        let address = target.ip.ok_or(AppError::Internal)?;
        let port = target.ssh_port.unwrap_or(22) as u16;
        let failed = || {
            AppError::BadRequest(
                "SSH 主机公钥获取失败，请检查目标地址与端口或手动填写公钥".to_string(),
            )
        };
        let mut child = tokio::process::Command::new("/usr/bin/ssh-keyscan")
            .args([
                "-T",
                "3",
                "-p",
                &port.to_string(),
                "-t",
                "ed25519,ecdsa,rsa",
                &address,
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| failed())?;
        let stdout = child.stdout.take().ok_or_else(failed)?;
        let bytes = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut bytes = Vec::new();
            stdout
                .take(16 * 1024 + 1)
                .read_to_end(&mut bytes)
                .await
                .map_err(|_| failed())?;
            if bytes.len() > 16 * 1024 {
                return Err(failed());
            }
            if !child.wait().await.map_err(|_| failed())?.success() {
                return Err(failed());
            }
            Ok(bytes)
        })
        .await
        .map_err(|_| failed())??;
        let output = std::str::from_utf8(&bytes).map_err(|_| failed())?;
        let mut keys = output
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| {
                crate::security::input::normalize_ssh_host_key_line(line)
                    .ok()
                    .flatten()
            })
            .collect::<Vec<_>>();
        keys.sort_by_key(|line| {
            if line.starts_with("ssh-ed25519 ") {
                0
            } else {
                1
            }
        });
        let host_key_line = keys.into_iter().next().ok_or_else(failed)?;
        let fingerprint = ssh_key_fingerprint(&host_key_line)?;
        self.record_test_connection_audit(principal, "ssh-host-key-discovery", true, None)
            .await?;
        Ok(DiscoveredSshHostKey {
            address,
            port,
            host_key_line,
            fingerprint,
        })
    }
}

pub(crate) fn ssh_key_fingerprint(line: &str) -> Result<String, AppError> {
    Ok(format!("SHA256:{}", ssh_key_digest(line)?))
}

/// 对标准化 SSH 公钥行的二进制内容计算 OpenSSH 无填充摘要，供试连与设备属性共用。
pub(super) fn ssh_key_digest(line: &str) -> Result<String, AppError> {
    use sha2::{Digest, Sha256};

    let key = line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| AppError::BadRequest("invalid ssh host key line".to_string()))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(key)
        .map_err(|_| AppError::BadRequest("invalid ssh host key line".to_string()))?;
    Ok(base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(bytes)))
}

pub(crate) async fn validate_connection_target(
    target: &GuacdTarget,
    protocol: &str,
    policy: &ConnectionTargetPolicy,
) -> Result<GuacdTarget, AppError> {
    let mut checked = target.clone();
    let raw = checked
        .ip
        .as_deref()
        .or(checked.address.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::BadRequest("missing connection address".to_string()))?;
    if raw.len() > TEST_TARGET_MAX_BYTES
        || raw
            .chars()
            .any(|character| matches!(character, '/' | '\\' | '\n' | '\r'))
    {
        return Err(AppError::BadRequest(
            "invalid connection address".to_string(),
        ));
    }
    let port = checked.ssh_port.unwrap_or(match protocol {
        "ssh" | "sftp" => 22,
        "rdp" => 3389,
        "vnc" => 5900,
        "telnet" => 23,
        _ => 0,
    });
    let port = u16::try_from(port)
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| AppError::BadRequest("invalid connection port".to_string()))?;
    let resolved = if let Ok(ip) = raw.parse::<IpAddr>() {
        vec![ip]
    } else {
        let addresses = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::lookup_host((raw, port)),
        )
        .await
        .map_err(|_| AppError::BadRequest("connection address lookup timed out".to_string()))?
        .map_err(|_| AppError::BadRequest("unable to resolve connection address".to_string()))?;
        addresses.map(|address| address.ip()).collect::<Vec<_>>()
    };
    if resolved.is_empty() || resolved.iter().any(|ip| !policy.allows(*ip)) {
        return Err(AppError::Forbidden(
            "connection target is not allowed".to_string(),
        ));
    }
    // 执行层固定连接已批准的 IP，支持独立 TLS 名称的驱动仍校验登记域名。
    let dns_identity = (protocol == "rdp"
        || (crate::database_catalog::supports(protocol, "test_connection")
            && protocol != "db:oracle"))
        && raw.parse::<IpAddr>().is_err();
    let certificate_name = dns_identity.then(|| raw.to_owned());
    checked.ip = Some(resolved[0].to_string());
    checked.ssh_port = Some(i32::from(port));
    checked.address = certificate_name;
    Ok(checked)
}

fn normalize_protocol(protocol: Option<&str>) -> Result<Option<&str>, AppError> {
    match protocol.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(None),
        Some(value) if REMOTE_PROTOCOLS.contains(&value) => Ok(Some(value)),
        Some(_) => Err(AppError::BadRequest(
            "unsupported remote protocol".to_string(),
        )),
    }
}

/// Windows 限定用户名拆分为独立域字段；UPN 保持原样，不猜测目标计算机名。
fn normalize_rdp_username(values: &mut std::collections::HashMap<String, String>, protocol: &str) {
    if protocol != "rdp" {
        return;
    }
    let qualified = values
        .get("username")
        .and_then(|name| name.split_once('\\'));
    if let Some((domain, username)) = qualified
        && !domain.is_empty()
        && !username.is_empty()
    {
        let (domain, username) = (domain.to_string(), username.to_string());
        values.insert("domain".to_string(), domain);
        values.insert("username".to_string(), username);
    }
}

/// 仅正式 RDP 会话启用私有临时盘；路径来自服务端运行配置，不接受浏览器输入。
fn enable_rdp_drive(params: &mut GuacdConnectionParams, socket_path: &str) -> Result<(), AppError> {
    if params.protocol != "rdp" {
        return Ok(());
    }
    let root = socket_path
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .filter(|parent| !parent.is_empty() && parent.starts_with('/'))
        .ok_or_else(|| AppError::BadRequest("invalid connection runtime directory".to_string()))?;
    for (key, value) in [
        ("enable-drive", "true"),
        ("drive-name", "FileExchanger"),
        ("client-name", "DubheOrbit RDP"),
        ("drive-path", root),
        ("drive-ephemeral", "true"),
    ] {
        params.values.insert(key.to_string(), value.to_string());
    }
    Ok(())
}

/// 为 RDP 启用动态显示更新，并映射设备明确配置的证书校验策略。
fn apply_rdp_settings(
    values: &mut std::collections::HashMap<String, String>,
    protocol: &str,
    validate_certificate: Option<bool>,
    allow_test_certificate_tofu: bool,
) {
    if protocol != "rdp" {
        return;
    }
    values.insert("resize-method".to_string(), "display-update".to_string());
    // 同时约束上游位图能力和下游浏览器编码，避免重复有损压缩。
    values.insert("force-lossless".to_string(), "true".to_string());
    // 只有管理员显式关闭设备证书校验时才允许忽略证书。
    let ignore_certificate = validate_certificate == Some(false);
    values.insert("ignore-cert".to_string(), ignore_certificate.to_string());
    values.insert(
        "cert-tofu".to_string(),
        (allow_test_certificate_tofu && !ignore_certificate).to_string(),
    );
}

/// 把设备登记的 known_hosts 公钥行装配为 host-key，防止 SSH 插件缺省放行未登记主机。
fn apply_ssh_host_key(
    values: &mut std::collections::HashMap<String, String>,
    protocol: &str,
    stored_line: Option<&str>,
) -> Result<(), AppError> {
    if protocol != "ssh" {
        return Ok(());
    }
    let line = stored_line.unwrap_or_default().trim();
    if line.is_empty() {
        return Err(AppError::BadRequest(
            "device has no registered SSH host key line; register it before connecting".to_string(),
        ));
    }
    let line = crate::security::input::normalize_ssh_host_key_line(line)?
        .ok_or_else(|| AppError::BadRequest("invalid ssh host key line".to_string()))?;
    let hostname = values
        .get("hostname")
        .filter(|host| !host.is_empty())
        .ok_or_else(|| AppError::BadRequest("missing connection address".to_string()))?;
    let port = values.get("port").map(String::as_str).unwrap_or("22");
    let host = if port == "22" {
        hostname.clone()
    } else {
        format!("[{hostname}]:{port}")
    };
    values.insert("host-key".to_string(), format!("{host} {line}"));
    Ok(())
}

/// How a protocol reaches its target.
///
/// A protocol being *accepted* (a device may legitimately declare it) is not the same as it being
/// *reachable*: the transport is what decides that, and a protocol with no transport must be
/// rejected rather than handed to whichever pump happens to accept the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteTransport {
    /// Base-Connection Gateway / guacd 经专属数据面驱动协议。
    BaseConnection,
    /// Accepted as a device capability, but no transport can currently serve it.
    Unsupported,
}

/// Maps a normalized protocol to its transport.
///
/// 路由决策的单一事实源。SSH、Telnet、RDP、VNC 共用 Base-Connection Gateway seam；SFTP 保持
/// 明确不支持，文件传输工作流不得伪装成终端会话。
pub fn transport_for(protocol: &str) -> RemoteTransport {
    match protocol {
        "ssh" | "telnet" | "rdp" | "vnc" => RemoteTransport::BaseConnection,
        _ => RemoteTransport::Unsupported,
    }
}

fn ttl_millis(ttl_seconds: u64) -> Result<i64, AppError> {
    if ttl_seconds == 0 {
        return Err(AppError::Config(
            "remote session TTL must be positive".to_string(),
        ));
    }
    i64::try_from(ttl_seconds.saturating_mul(1000)).map_err(AppError::internal_from)
}

/// Formats an epoch-millis timestamp as RFC3339 (UTC).
///
/// 自助资料页（`service/user_center.rs`）复用同一格式，避免两个模块各自拼时间字符串。
pub(crate) fn millis_to_rfc3339(millis: i64) -> String {
    let nanos = i128::from(millis) * 1_000_000;
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|value| {
            value
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

fn session_record_to_view(record: RemoteSessionRecord) -> RemoteSessionStateView {
    RemoteSessionStateView {
        session_id: record.session_id,
        user_id: record.user_id,
        device_id: record.device_id,
        protocol: record.protocol,
        state: record.state,
        created_at: millis_to_rfc3339(record.created_at),
        expires_at: Some(millis_to_rfc3339(record.expires_at)),
        connected_at: record.connected_at.map(millis_to_rfc3339),
        activated_at: record.activated_at.map(millis_to_rfc3339),
        closed_at: record.closed_at.map(millis_to_rfc3339),
        close_reason: record.close_reason,
    }
}

fn ticket_binding_matches_session(
    binding: &crate::plugin::identity_executor::TicketBinding,
    session: &RemoteSessionRecord,
    expected_authz_version: i64,
    now: i64,
) -> bool {
    binding.session_id == session.main_session_id
        && binding.user_id == session.user_id
        && binding.authz_version_snapshot == expected_authz_version
        && binding.device_id == session.device_id
        && binding.protocol == session.protocol
        && binding.expires_at > now
}

fn current_iam_allows_ticket(
    user: &crate::domain::iam::IamUserRecord,
    binding: &crate::plugin::identity_executor::TicketBinding,
) -> bool {
    user.is_enabled()
        && user.id == binding.user_id
        && user.authz_version == binding.authz_version_snapshot
}

fn recording_record_to_view(record: RemoteRecordingRecord) -> RemoteRecordingView {
    let playback_available = recording_is_playable(&record);
    RemoteRecordingView {
        recording_id: record.recording_id,
        session_id: record.session_id,
        device_id: record.device_id,
        protocol: record.protocol,
        state: record.state,
        created_at: millis_to_rfc3339(record.created_at),
        started_at: record.started_at.map(millis_to_rfc3339),
        finished_at: record.finished_at.map(millis_to_rfc3339),
        failure_reason: record.failure_reason,
        playback_available,
        username: record.username,
        device_name: record.device_name,
        device_address: record.device_address,
    }
}

fn recording_is_playable(recording: &RemoteRecordingRecord) -> bool {
    recording.state == RECORDING_STATE_PENDING_REPLICATION
        || recording.state == RECORDING_STATE_COMPLETED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rdp_drive_is_private_and_only_enabled_for_real_rdp_sessions() {
        let mut params = GuacdConnectionParams {
            protocol: "rdp".to_string(),
            ..Default::default()
        };
        assert!(!params.values.contains_key("enable-drive"));
        enable_rdp_drive(&mut params, "/run/example/guacd.sock").unwrap();
        assert_eq!(params.values["drive-name"], "FileExchanger");
        assert_eq!(params.values["client-name"], "DubheOrbit RDP");
        assert_eq!(params.values["drive-path"], "/run/example");
        assert_eq!(params.values["drive-ephemeral"], "true");
        assert!(enable_rdp_drive(&mut params, "guacd.sock").is_err());
        params.protocol = "ssh".to_string();
        params.values.clear();
        enable_rdp_drive(&mut params, "/run/example/guacd.sock").unwrap();
        assert!(params.values.is_empty());
    }

    #[test]
    fn rdp_splits_windows_account_without_changing_upn_or_other_protocols() {
        for (protocol, account, expected_domain, expected_user) in [
            ("rdp", "DOMAIN\\operator", Some("DOMAIN"), "operator"),
            ("rdp", ".\\operator", Some("."), "operator"),
            (
                "rdp",
                "operator@example.test",
                None,
                "operator@example.test",
            ),
            ("ssh", "DOMAIN\\operator", None, "DOMAIN\\operator"),
        ] {
            let mut values =
                std::collections::HashMap::from([("username".to_string(), account.to_string())]);
            normalize_rdp_username(&mut values, protocol);
            assert_eq!(values.get("domain").map(String::as_str), expected_domain);
            assert_eq!(values.get("username").unwrap(), expected_user);
        }
    }

    #[test]
    fn rdp_settings_follow_certificate_policy_and_enable_display_updates() {
        let mut values = std::collections::HashMap::new();
        apply_rdp_settings(&mut values, "ssh", Some(false), false);
        assert!(values.is_empty());
        apply_rdp_settings(&mut values, "rdp", None, false);
        assert_eq!(values.get("resize-method").unwrap(), "display-update");
        assert_eq!(values.get("force-lossless").unwrap(), "true");
        assert_eq!(values.get("ignore-cert").unwrap(), "false");
        assert_eq!(values.get("cert-tofu").unwrap(), "false");
        apply_rdp_settings(&mut values, "rdp", Some(true), false);
        assert_eq!(values.get("ignore-cert").unwrap(), "false");
        assert_eq!(values.get("cert-tofu").unwrap(), "false");
        apply_rdp_settings(&mut values, "rdp", Some(true), true);
        assert_eq!(values.get("ignore-cert").unwrap(), "false");
        assert_eq!(values.get("cert-tofu").unwrap(), "true");
        apply_rdp_settings(&mut values, "rdp", Some(false), true);
        assert_eq!(values.get("ignore-cert").unwrap(), "true");
        assert_eq!(values.get("cert-tofu").unwrap(), "false");
        let native_settings =
            include_str!("../../../Plugins/baseConnection/src/protocols/rdp/settings.c");
        for name in values.keys() {
            assert!(native_settings.contains(&format!("\"{name}\",")));
        }
    }

    #[test]
    fn remote_views_publish_only_the_canonical_websocket_path() {
        assert_eq!(PUBLIC_WEBSOCKET_PATH, "/ws/connection");
        assert_ne!(PUBLIC_WEBSOCKET_PATH, "/ws/base-connection");
    }

    #[test]
    fn normalizes_requested_protocol_or_uses_registered_default() {
        assert_eq!(normalize_protocol(Some("rdp")).unwrap(), Some("rdp"));
        assert_eq!(normalize_protocol(Some("")).unwrap(), None);
        assert_eq!(normalize_protocol(None).unwrap(), None);
        assert!(normalize_protocol(Some("ftp")).is_err());
    }

    #[test]
    fn interactive_protocols_share_the_base_connection_transport() {
        for protocol in ["ssh", "telnet", "rdp", "vnc"] {
            assert_eq!(
                transport_for(protocol),
                RemoteTransport::BaseConnection,
                "{protocol} 必须使用统一数据面"
            );
        }
    }

    #[test]
    fn discovered_fingerprint_uses_decoded_key_bytes() {
        assert_eq!(
            ssh_key_fingerprint("ssh-ed25519 YWJj").unwrap(),
            "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0"
        );
        assert!(ssh_key_fingerprint("ssh-ed25519 !!").is_err());
    }

    #[tokio::test]
    async fn test_target_policy_pins_allowed_ip_and_validates_ports() {
        let policy = ConnectionTargetPolicy {
            allow_cidrs: vec!["192.168.40.0/24".into()],
            deny_cidrs: vec!["192.168.40.63/32".into()],
        }
        .validated()
        .unwrap();
        let mut target = GuacdTarget {
            address: Some("192.168.40.62".into()),
            ..GuacdTarget::default()
        };
        let checked = validate_connection_target(&target, "rdp", &policy)
            .await
            .unwrap();
        assert_eq!(checked.ip.as_deref(), Some("192.168.40.62"));
        assert!(checked.address.is_none());
        for address in [
            "192.168.40.63",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "",
            "http://host",
        ] {
            target.address = Some(address.into());
            assert!(
                validate_connection_target(&target, "rdp", &policy)
                    .await
                    .is_err()
            );
        }
        target.address = Some("192.168.40.62".into());
        for port in [0, -1, 65536] {
            target.ssh_port = Some(port);
            assert!(
                validate_connection_target(&target, "rdp", &policy)
                    .await
                    .is_err()
            );
        }
    }

    #[test]
    fn guacd_ssh_params_carry_the_registered_host_key_line() {
        // guacd 的 host-key 参数交给 libssh2_knownhost_readline，要的是 known_hosts 公钥行；
        // SHA-256 摘要无法反推公钥，故两者分列存储。此处断言「登记的公钥行真的进入下发参数」——
        // 加了列却没人读正是本项目反复出现的缺陷模式（规则 18）。
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc";
        let mut values = std::collections::HashMap::from([
            ("hostname".to_string(), "192.168.40.64".to_string()),
            ("port".to_string(), "2222".to_string()),
        ]);
        apply_ssh_host_key(&mut values, "ssh", Some(line))
            .expect("registered key must be accepted");
        assert_eq!(
            values.get("host-key").unwrap(),
            &format!("[192.168.40.64]:2222 {line}")
        );
        values.remove("port");
        apply_ssh_host_key(&mut values, "ssh", Some(line)).unwrap();
        assert_eq!(
            values.get("host-key").unwrap(),
            &format!("192.168.40.64 {line}")
        );
    }

    #[test]
    fn guacd_ssh_refuses_a_device_without_a_registered_host_key_line() {
        // guacd 侧的 SSH 是 fail-open（common-ssh/key.c 未加载到 key 时只 WARNING 后继续），
        // 所以守护进程必须在下发前拒绝，否则等于静默放行未验证主机。
        for missing in [None, Some(""), Some("   ")] {
            let mut values = std::collections::HashMap::new();
            assert!(
                apply_ssh_host_key(&mut values, "ssh", missing).is_err(),
                "{missing:?} must be refused for ssh"
            );
        }
    }

    #[test]
    fn non_ssh_protocols_need_no_host_key() {
        // RDP/VNC 没有 SSH 主机密钥概念，不能因为缺这一项就拒绝图形会话。
        for protocol in ["rdp", "vnc"] {
            let mut values = std::collections::HashMap::new();
            apply_ssh_host_key(&mut values, protocol, None)
                .unwrap_or_else(|error| panic!("{protocol} must not require a host key: {error}"));
            assert!(!values.contains_key("host-key"));
        }
    }

    #[test]
    fn protocols_without_a_transport_are_unsupported() {
        // SFTP 需要独立文件传输 interface，不能只因复用 SSH 凭据就被路由为交互终端。
        assert_eq!(transport_for("sftp"), RemoteTransport::Unsupported);
    }

    #[test]
    fn ttl_millis_rejects_zero() {
        assert!(ttl_millis(0).is_err());
        assert_eq!(ttl_millis(60).unwrap(), 60_000);
    }

    #[test]
    fn ticket_binding_rejects_stale_authz_snapshot() {
        let session = RemoteSessionRecord {
            session_id: "rs-1".to_string(),
            main_session_id: "s".repeat(43),
            user_id: "user-1".to_string(),
            device_id: "device-1".to_string(),
            protocol: "ssh".to_string(),
            state: STATE_CREATED.to_string(),
            created_at: 1,
            expires_at: 10_000,
            connected_at: None,
            activated_at: None,
            closed_at: None,
            close_reason: None,
        };
        let mut binding = crate::plugin::identity_executor::TicketBinding {
            session_id: session.main_session_id.clone(),
            user_id: session.user_id.clone(),
            authz_version_snapshot: 4,
            device_id: session.device_id.clone(),
            protocol: session.protocol.clone(),
            expires_at: 9_000,
        };
        assert!(ticket_binding_matches_session(&binding, &session, 4, 1_000));
        binding.authz_version_snapshot = 3;
        assert!(!ticket_binding_matches_session(
            &binding, &session, 4, 1_000
        ));
    }

    #[test]
    fn current_iam_rejects_disabled_stale_or_different_ticket_principal() {
        let mut user = crate::domain::iam::IamUserRecord {
            id: "user-1".to_string(),
            username: "operator".to_string(),
            avatar: None,
            status: true,
            bootstrap_admin: false,
            authz_version: 4,
        };
        let binding = crate::plugin::identity_executor::TicketBinding {
            session_id: "s".repeat(43),
            user_id: user.id.clone(),
            authz_version_snapshot: 4,
            device_id: "device-1".to_string(),
            protocol: "ssh".to_string(),
            expires_at: 9_000,
        };
        assert!(current_iam_allows_ticket(&user, &binding));
        user.status = false;
        assert!(!current_iam_allows_ticket(&user, &binding));
        user.status = true;
        user.authz_version = 5;
        assert!(!current_iam_allows_ticket(&user, &binding));
        user.authz_version = 4;
        user.id = "user-2".to_string();
        assert!(!current_iam_allows_ticket(&user, &binding));
    }

    #[test]
    fn formats_epoch_millis_as_rfc3339() {
        assert_eq!(millis_to_rfc3339(1000), "1970-01-01T00:00:01Z");
    }
}

/// 装配 guacd 参数所需的"连接目标"。
///
/// 存在的理由：开会话时设备**已持久化**（`DeviceRowRecord`），而试连时设备**尚未创建**
/// （参数直接来自表单）。若两条路径各自装配 guacd 参数，凭据解密与 SSH 主机密钥校验会出现
/// 两份实现并逐渐分叉——这是安全敏感路径，故把两者共同需要的字段抽成本结构，
/// 由 [`GuacdTarget::from_device`] 从设备行构造，试连则由表单构造。
#[derive(Clone, Debug, Default)]
pub(crate) struct GuacdTarget {
    pub ip: Option<String>,
    pub address: Option<String>,
    pub ssh_port: Option<i32>,
    pub ssh_username: Option<String>,
    pub credential_id: Option<String>,
    pub ssh_host_key_line: Option<String>,
    pub rdp_validate_certificate: Option<bool>,
    /// **仅试连**使用：来自表单的内联密码（设备行没有该列，故 `from_device` 恒为 `None`）。
    ///
    /// 优先级低于凭据：若 `credential_id` 已解出 `password`，则忽略本字段。
    pub ssh_password: Option<String>,
}

impl GuacdTarget {
    /// 从已持久化的设备行构造连接目标。
    pub(crate) fn from_device(device: &crate::domain::assets::DeviceRowRecord) -> Self {
        Self {
            ip: device.ip.clone(),
            address: device.address.clone(),
            ssh_port: device.ssh_port,
            ssh_username: if device.auth_type.as_deref() == Some("credential") {
                None
            } else {
                device.ssh_username.clone()
            },
            credential_id: device.credential_id.clone(),
            ssh_host_key_line: device.ssh_host_key_line.clone(),
            rdp_validate_certificate: device.rdp_validate_certificate,
            // 设备行不含内联密码：开会话路径的密码只能来自凭据解密。
            ssh_password: None,
        }
    }
}

/// Gateway 试连通道的 socket 路径。**必须与 Gateway 侧常量完全一致**/// （`bin/base_connection_gateway.rs` 的 `TEST_CONTROL_SOCKET_PATH`），由 `verify:ci` 断言。
#[cfg(unix)]
const GATEWAY_TEST_CONTROL_SOCKET: &str = "/run/devicemanage/gateway-test/test-control.sock";
/// 客户端侧总超时：略大于 Gateway 的 3 秒握手上限，留出往返与序列化余量。
const GATEWAY_TEST_CLIENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_GATEWAY_TEST_RESPONSE_BYTES: usize = 4 * 1024;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct GatewayTestResponse {
    ok: bool,
}

/// 向 Gateway 请求一次 guacd 真握手试连。
///
/// Contract:
/// - 只发送 `{ requestId, params }`；**不发送 guacd 路径**（由 Gateway 决定）；
/// - 整体 5 秒超时，响应体上限 4 KiB；
/// - 只读取 `ok` 布尔；`errorKind` 不向上暴露（避免把目标内部信息带到前端）。
#[cfg(unix)]
async fn request_gateway_test_handshake(params: &GuacdConnectionParams) -> Result<bool, AppError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::time::timeout(
        GATEWAY_TEST_CLIENT_TIMEOUT,
        tokio::net::UnixStream::connect(GATEWAY_TEST_CONTROL_SOCKET),
    )
    .await
    .map_err(|_| AppError::Config("connection test channel timed out".to_string()))?
    .map_err(|error| {
        tracing::error!(
            stage = "connect",
            os_error = error.raw_os_error(),
            "试连通道连接失败"
        );
        AppError::Config("connection test channel unavailable".to_string())
    })?;
    let mut payload = serde_json::to_vec(&serde_json::json!({
        "requestId": Uuid::new_v4().to_string(),
        "params": params,
    }))
    .map_err(|_| AppError::Config("connection test request encode failed".to_string()))?;
    payload.push(b'\n');
    tokio::time::timeout(GATEWAY_TEST_CLIENT_TIMEOUT, stream.write_all(&payload))
        .await
        .map_err(|_| AppError::Config("connection test write timed out".to_string()))?
        .map_err(|_| AppError::Config("connection test write failed".to_string()))?;
    stream
        .flush()
        .await
        .map_err(|_| AppError::Config("connection test flush failed".to_string()))?;

    let mut response = Vec::with_capacity(256);
    let mut chunk = [0_u8; 512];
    loop {
        let read = tokio::time::timeout(GATEWAY_TEST_CLIENT_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| AppError::Config("connection test read timed out".to_string()))?
            .map_err(|_| AppError::Config("connection test read failed".to_string()))?;
        if read == 0 {
            return Err(AppError::Config(
                "connection test channel closed prematurely".to_string(),
            ));
        }
        response.extend_from_slice(&chunk[..read]);
        if response.len() > MAX_GATEWAY_TEST_RESPONSE_BYTES {
            return Err(AppError::Config(
                "connection test response too large".to_string(),
            ));
        }
        if let Some(newline) = response.iter().position(|byte| *byte == b'\n') {
            response.truncate(newline);
            break;
        }
    }
    let parsed: GatewayTestResponse = serde_json::from_slice(&response)
        .map_err(|_| AppError::Config("connection test response invalid".to_string()))?;
    Ok(parsed.ok)
}

/// 正在进行的试连用户集合（每个用户至多 1 个）。
///
/// 这是**有界的资源守卫**，不是业务状态：条目只由 [`TestSlot`] 的 `Drop` 移除，
/// 因此不会随请求数增长。用 std 互斥量即可——持锁期间没有任何 `await`。
static IN_FLIGHT_TESTS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

/// 试连占位守卫：离开作用域即释放该用户的坑位。
struct TestSlot {
    user_id: String,
}

impl Drop for TestSlot {
    fn drop(&mut self) {
        if let Some(lock) = IN_FLIGHT_TESTS.get()
            && let Ok(mut set) = lock.lock()
        {
            set.remove(&self.user_id);
        }
    }
}

/// 为某用户占用唯一的试连坑位；已被占用则返回 429（`retry` 秒）。
fn acquire_test_slot(user_id: &str) -> Result<TestSlot, AppError> {
    let lock =
        IN_FLIGHT_TESTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    // 互斥量被毒化时仍继续使用内部数据：集合本身没有不变量可被破坏。
    let mut set = lock.lock().unwrap_or_else(|error| error.into_inner());
    if !set.insert(user_id.to_string()) {
        return Err(AppError::TooManyRequests(1));
    }
    Ok(TestSlot {
        user_id: user_id.to_string(),
    })
}
