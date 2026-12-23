//! IdentityExecutor 的受限 Unix IPC adapter。
//!
//! 本模块是 RDaemon 使用认证权威 module 的唯一 seam。调用方只学习 versioned action 和强
//! 类型结果，不读取 `device_manage`，也不接触 IdentityExecutor 的私有表或 SQL interface。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use uuid::Uuid;

use crate::error::AppError;
use crate::ipc_signing::canonical_json_bytes;

type HmacSha256 = Hmac<Sha256>;

const PROTOCOL_VERSION: u16 = 1;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const RDAEMON_ACTOR_ID: &str = "adms-rdaemon";

#[derive(Clone)]
pub struct IdentityExecutorClient {
    actor: &'static str,
    socket_path: String,
    hmac_secret: String,
    timeout: Duration,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct IdentityEvent {
    pub event_id: Uuid,
    pub operation_id: Uuid,
    pub event_type: String,
    pub schema_version: i16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VersionedResponse {
    version: u16,
    request_id: String,
    ok: bool,
    error: Option<String>,
    data: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthenticatedCredential {
    pub principal_id: String,
    pub username: String,
    pub credential_version: i64,
    pub login_proof: String,
    pub expires_at: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionBinding {
    pub tenant_id: Uuid,
    pub lock_password_set: bool,
    pub screen_lock_id: Option<String>,
    pub login_ip: Option<String>,
    pub password_changed_at: i64,
    pub session_epoch: i64,
    pub session_id: String,
    pub principal_id: String,
    pub authz_version_snapshot: i64,
    pub created_at: i64,
    pub expires_at: i64,
    pub absolute_expires_at: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuedSessionBinding {
    pub raw_session_token: String,
    pub session_id: String,
    pub principal_id: String,
    pub authz_version_snapshot: i64,
    pub created_at: i64,
    pub expires_at: i64,
    pub absolute_expires_at: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RefreshSessionBinding {
    pub principal_id: String,
    pub expires_at: i64,
    pub absolute_expires_at: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TicketBinding {
    pub session_id: String,
    #[serde(rename = "principalId")]
    pub user_id: String,
    pub authz_version_snapshot: i64,
    pub device_id: String,
    pub protocol: String,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRateLimitScope {
    UsernameProbe,
    Registration,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRateLimitOutcome {
    Check,
    Failure,
    Success,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CleanupResult {
    pub deleted_proofs: i64,
    pub deleted_sessions: i64,
    pub deleted_tickets: i64,
    pub deleted_nonces: i64,
    pub deleted_idempotency: i64,
    pub deleted_attempts: i64,
}

/// 两次控制面调用之间仅传递已经核验的票据绑定信息。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TicketTarget {
    pub session_id: String,
    pub device_id: String,
    pub protocol: String,
}

/// 供独立 Gateway 进程使用，只暴露一次性票据消费动作。
#[derive(Clone)]
pub struct GatewayTickets(IdentityExecutorClient);

impl GatewayTickets {
    pub fn new(secret: String) -> Self {
        let path = "/run/devicemanage/identity-executor/control.sock";
        let mut client = IdentityExecutorClient::new(path, secret);
        client.actor = "adms-gateway";
        Self(client)
    }

    /// 用受信控制面提供的绑定兑换短期回执。签名、绑定、期限或通道无效时拒绝连接。
    pub async fn consume_ticket(
        &self,
        ticket: &str,
        remote: &str,
        target: &TicketTarget,
    ) -> Result<String, AppError> {
        let response = self
            .0
            .exchange(
                "consume_ticket",
                serde_json::json!({
                    "ticket": ticket,
                    "sessionId": target.session_id,
                    "deviceId": target.device_id,
                    "protocol": target.protocol,
                    "sourceSessionId": remote
                }),
            )
            .await?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Receipt {
            receipt: String,
        }
        let data: Receipt = self.0.decode_data(response, "票据回执无效")?;
        if !is_opaque_token(&data.receipt) {
            return Err(AppError::Unauthorized);
        }
        Ok(data.receipt)
    }
}

impl IdentityExecutorClient {
    pub fn new(socket_path: impl Into<String>, hmac_secret: impl Into<String>) -> Self {
        Self {
            actor: RDAEMON_ACTOR_ID,
            socket_path: socket_path.into(),
            hmac_secret: hmac_secret.into(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// 经真实签名、nonce 与事务通路检查执行面，不读取用户资料或推进登录限流。
    pub async fn health(&self) -> Result<(), AppError> {
        self.require_ok(self.exchange("health", serde_json::json!({})).await?)
    }

    fn validate_client_config(&self) -> Result<(), AppError> {
        if self.socket_path != "/run/devicemanage/identity-executor/control.sock"
            || self.hmac_secret.len() < 32
        {
            return Err(AppError::Config(
                "IdentityExecutor client configuration invalid".to_string(),
            ));
        }
        Ok(())
    }

    pub(crate) async fn prepare_credential(&self, payload: Value) -> Result<(), AppError> {
        // 历史检查最多顺序执行 32 次 Argon2；其他 IPC 保留原超时。
        let mut client = self.clone();
        client.timeout = Duration::from_secs(90);
        self.require_ok(client.exchange("prepare_credential", payload).await?)
    }

    pub(crate) async fn query_identity_directory(
        &self,
        tenant_id: Option<Uuid>,
        username: &str,
    ) -> Result<Option<String>, AppError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct LoginIdentity {
            principal_id: Option<String>,
        }
        let response = self
            .exchange(
                "query_identity_directory",
                serde_json::json!({"tenantId":tenant_id,"username":username}),
            )
            .await?;
        let identity: LoginIdentity = self.decode_data(response, "登录目录响应无效")?;
        if let Some(id) = &identity.principal_id
            && (tenant_id.is_none() || id.is_empty() || id.len() > 64)
        {
            return Err(AppError::ServiceUnavailable);
        }
        Ok(identity.principal_id)
    }

    pub async fn authenticate_credentials(
        &self,
        principal_id: Option<&str>,
        username: &str,
        password: &str,
        client_ip: Option<&str>,
        policy: Option<crate::password_policy::PasswordPolicy>,
    ) -> Result<AuthenticatedCredential, AppError> {
        let response = self
            .exchange(
                "authenticate_credentials",
                serde_json::json!({
                    "principalId": principal_id,
                    "policy": policy,
                    "username": username,
                    "password": password,
                    "clientIp": client_ip
                }),
            )
            .await?;
        let credential: AuthenticatedCredential =
            self.decode_data(response, "IdentityExecutor credential response invalid")?;
        if credential.principal_id.is_empty()
            || credential.principal_id.len() > 64
            || credential.username.is_empty()
            || credential.username.len() > 128
            || credential.credential_version < 0
            || !is_opaque_token(&credential.login_proof)
            || credential.expires_at <= now_millis()
        {
            return Err(channel_unavailable(
                "response_contract_invalid",
                "decode",
                "unavailable",
            ));
        }
        Ok(credential)
    }

    /// 在 IdentityExecutor 权威库中检查或推进公开入口的客户端 IP 防滥用状态。
    ///
    /// `scope` 只用于认证审计分类；用户名探测、注册和登录共享同一 IP 维度，所以任一入口触发的
    /// 锁定都会约束其他入口。`Failure` 在已有锁定时拒绝，否则原子计数；`Success` 幂等清理。
    pub async fn apply_client_rate_limit(
        &self,
        client_ip: &str,
        scope: ClientRateLimitScope,
        outcome: ClientRateLimitOutcome,
    ) -> Result<(), AppError> {
        self.require_ok(
            self.exchange(
                "apply_client_rate_limit",
                serde_json::json!({
                    "clientIp": client_ip,
                    "scope": scope,
                    "outcome": outcome
                }),
            )
            .await?,
        )
    }

    pub async fn issue_session(
        &self,
        login_proof: &str,
        principal_id: &str,
        authz_version_snapshot: i64,
        session_epoch: i64,
        expires_at: i64,
        absolute_expires_at: i64,
    ) -> Result<IssuedSessionBinding, AppError> {
        let response = self
            .exchange(
                "issue_session",
                serde_json::json!({
                    "loginProof": login_proof,
                    "sessionEpoch": session_epoch,
                    "principalId": principal_id,
                    "authzVersionSnapshot": authz_version_snapshot,
                    "expiresAt": expires_at,
                    "absoluteExpiresAt": absolute_expires_at
                }),
            )
            .await?;
        let session: IssuedSessionBinding =
            self.decode_data(response, "IdentityExecutor session response invalid")?;
        if !is_opaque_token(&session.raw_session_token)
            || !is_opaque_token(&session.session_id)
            || session.principal_id != principal_id
            || session.authz_version_snapshot != authz_version_snapshot
            || session.expires_at != expires_at
            || session.absolute_expires_at != absolute_expires_at
            || session.created_at <= 0
            || session.created_at >= session.expires_at
        {
            return Err(channel_unavailable(
                "response_contract_invalid",
                "decode",
                "unavailable",
            ));
        }
        Ok(session)
    }

    pub(crate) async fn claim_identity_events(
        &self,
        lease: Uuid,
    ) -> Result<Vec<IdentityEvent>, AppError> {
        let response = self
            .exchange("claim_identity_events", serde_json::json!({"lease": lease}))
            .await?;
        self.decode_data(response, "身份事件信封无效")
    }

    pub(crate) async fn ack_identity_events(
        &self,
        lease: Uuid,
        events: &[Uuid],
        committed: bool,
    ) -> Result<(), AppError> {
        let response = self
            .exchange(
                "ack_identity_events",
                serde_json::json!({"lease": lease, "events": events, "committed": committed}),
            )
            .await?;
        self.require_ok(response)
    }

    pub(crate) async fn manage_shadow_session(
        &self,
        parent: &str,
        shadow_id: Uuid,
        target: Option<(Uuid, &str, i64)>,
    ) -> Result<(), AppError> {
        let payload = match target {
            Some((tenant, subject, version)) => serde_json::json!({
                "action":"start", "sessionId":parent, "shadowId":shadow_id,
                "tenantId":tenant, "subjectId":subject, "subjectVersion":version
            }),
            None => serde_json::json!({"action":"end", "sessionId":parent, "shadowId":shadow_id}),
        };
        let response = self.exchange("manage_shadow_session", payload).await?;
        self.require_ok(response)
    }

    pub(crate) async fn resolve_shadow_context(
        &self,
        parent: &str,
        shadow_id: Uuid,
        tenant: Uuid,
        subject: &str,
        version: i64,
    ) -> Result<SessionBinding, AppError> {
        let response = self
            .exchange(
                "manage_shadow_session",
                serde_json::json!({
                    "action":"check", "sessionId":parent, "shadowId":shadow_id,
                    "tenantId":tenant, "subjectId":subject, "subjectVersion":version
                }),
            )
            .await?;
        self.session_binding(response, parent)
    }

    pub async fn resolve_identity_context(
        &self,
        session_id: &str,
    ) -> Result<SessionBinding, AppError> {
        let response = self
            .exchange(
                "resolve_identity_context",
                serde_json::json!({"sessionId": session_id}),
            )
            .await?;
        self.session_binding(response, session_id)
    }

    fn session_binding(
        &self,
        response: VersionedResponse,
        session_id: &str,
    ) -> Result<SessionBinding, AppError> {
        let binding: SessionBinding =
            self.decode_data(response, "IdentityExecutor session binding invalid")?;
        if binding.tenant_id.is_nil()
            || binding.session_id != session_id
            || !is_opaque_token(&binding.session_id)
            || binding.principal_id.is_empty()
            || binding.authz_version_snapshot < 0
            || binding.created_at <= 0
            || binding.expires_at <= now_millis()
            || binding.absolute_expires_at < binding.expires_at
        {
            return Err(channel_unavailable(
                "response_contract_invalid",
                "decode",
                "unavailable",
            ));
        }
        Ok(binding)
    }

    pub async fn refresh_session(
        &self,
        session_id: &str,
        authz_version_snapshot: i64,
        expires_at: i64,
    ) -> Result<RefreshSessionBinding, AppError> {
        let response = self
            .exchange(
                "refresh_session",
                serde_json::json!({
                    "sessionId": session_id,
                    "authzVersionSnapshot": authz_version_snapshot,
                    "expiresAt": expires_at
                }),
            )
            .await?;
        let binding: RefreshSessionBinding =
            self.decode_data(response, "IdentityExecutor refresh response invalid")?;
        if binding.principal_id.is_empty()
            || binding.expires_at <= now_millis()
            || binding.absolute_expires_at < binding.expires_at
        {
            return Err(channel_unavailable(
                "response_contract_invalid",
                "decode",
                "unavailable",
            ));
        }
        Ok(binding)
    }

    pub async fn lock_session_screen(
        &self,
        session_id: &str,
        marker: uuid::Uuid,
    ) -> Result<String, AppError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Locked {
            marker: uuid::Uuid,
        }
        let response = self
            .exchange(
                "lock_screen",
                serde_json::json!({"sessionId":session_id,"marker":marker}),
            )
            .await?;
        let locked: Locked = self.decode_data(response, "锁屏响应无效")?;
        Ok(locked.marker.to_string())
    }

    pub async fn screen_lock(
        &self,
        session_id: &str,
        lock_password: &str,
        current_password: Option<&str>,
        marker: Option<uuid::Uuid>,
    ) -> Result<(), AppError> {
        let mut payload =
            serde_json::json!({ "sessionId": session_id, "lockPassword": lock_password });
        let action = if let Some(password) = current_password {
            payload["currentPassword"] = serde_json::Value::String(password.to_owned());
            "set_screen_lock"
        } else {
            payload["marker"] = serde_json::json!(marker);
            "unlock_screen"
        };
        self.require_ok(self.exchange(action, payload).await?)
    }

    pub async fn revoke_session(&self, session_id: &str) -> Result<(), AppError> {
        self.require_ok(
            self.exchange(
                "revoke_session",
                serde_json::json!({"sessionId": session_id}),
            )
            .await?,
        )
    }

    pub async fn issue_ticket(
        &self,
        session_id: &str,
        user_id: &str,
        device_id: &str,
        protocol: &str,
        remote_session_id: &str,
        ttl_seconds: i64,
    ) -> Result<String, AppError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct IssuedTicket {
            ticket: String,
            session_id: String,
            principal_id: String,
            device_id: String,
            protocol: String,
            expires_at: i64,
        }

        let response = self
            .exchange(
                "issue_ticket",
                serde_json::json!({
                    "sessionId": session_id,
                    "userId": user_id,
                    "deviceId": device_id,
                    "protocol": protocol,
                    "sourceSessionId": remote_session_id,
                    "ttlSeconds": ttl_seconds
                }),
            )
            .await?;
        let ticket: IssuedTicket =
            self.decode_data(response, "IdentityExecutor ticket response invalid")?;
        if !is_opaque_token(&ticket.ticket)
            || ticket.session_id != session_id
            || ticket.principal_id != user_id
            || ticket.device_id != device_id
            || ticket.protocol != protocol
            || ticket.expires_at <= now_millis()
        {
            return Err(channel_unavailable(
                "response_contract_invalid",
                "decode",
                "unavailable",
            ));
        }
        Ok(ticket.ticket)
    }

    pub async fn redeem_ticket_receipt(
        &self,
        ticket: &str,
        main_session_id: &str,
        device_id: &str,
        protocol: &str,
        remote_session_id: &str,
    ) -> Result<TicketBinding, AppError> {
        let response = self
            .exchange(
                "redeem_ticket_receipt",
                serde_json::json!({
                    "ticket": ticket,
                    "sessionId": main_session_id,
                    "deviceId": device_id,
                    "protocol": protocol,
                    "sourceSessionId": remote_session_id
                }),
            )
            .await?;
        let binding: TicketBinding =
            self.decode_data(response, "IdentityExecutor ticket binding invalid")?;
        if binding.session_id != main_session_id
            || !is_opaque_token(&binding.session_id)
            || binding.user_id.is_empty()
            || binding.authz_version_snapshot < 0
            || binding.device_id != device_id
            || binding.protocol != protocol
            || binding.expires_at <= now_millis()
        {
            return Err(channel_unavailable(
                "response_contract_invalid",
                "decode",
                "unavailable",
            ));
        }
        Ok(binding)
    }

    /// 由认证执行器按其配置的保留期清理；调用端不能缩短保留期。
    pub async fn cleanup_expired(&self) -> Result<CleanupResult, AppError> {
        let response = self
            .exchange("cleanup_expired", serde_json::json!({}))
            .await?;
        self.decode_data(response, "IdentityExecutor cleanup response invalid")
    }

    fn require_ok(&self, response: VersionedResponse) -> Result<(), AppError> {
        if response.ok {
            Ok(())
        } else {
            Err(map_auth_error(
                response.error.as_deref(),
                response.data.as_ref(),
            ))
        }
    }

    fn decode_data<T: for<'de> Deserialize<'de>>(
        &self,
        response: VersionedResponse,
        invalid_message: &'static str,
    ) -> Result<T, AppError> {
        if !response.ok {
            return Err(map_auth_error(
                response.error.as_deref(),
                response.data.as_ref(),
            ));
        }
        serde_json::from_value(response.data.ok_or_else(|| {
            tracing::warn!(reason = "response_data_missing", "认证执行面响应缺少数据");
            AppError::ServiceUnavailable
        })?)
        .map_err(|_| {
            tracing::warn!(
                reason = "response_data_invalid",
                contract = invalid_message,
                "认证执行面响应合同无效"
            );
            AppError::ServiceUnavailable
        })
    }

    #[cfg(unix)]
    async fn exchange(&self, action: &str, payload: Value) -> Result<VersionedResponse, AppError> {
        self.validate_client_config()?;
        let now = now_seconds();
        let request_id = Uuid::new_v4().to_string();
        let mut request = serde_json::json!({
            "version": PROTOCOL_VERSION,
            "requestId": request_id,
            "nonce": Uuid::new_v4().to_string(),
            "iat": now,
            "exp": now.saturating_add(30),
            "action": action,
            "payload": payload,
            "actorId": self.actor
        });
        let encoded = canonical_json_bytes(&request).map_err(AppError::internal_from)?;
        if encoded.len() > MAX_REQUEST_BYTES {
            return Err(AppError::BadRequest(
                "IdentityExecutor request is too large".to_string(),
            ));
        }
        let mut mac = HmacSha256::new_from_slice(self.hmac_secret.as_bytes())
            .map_err(|_| AppError::Config("IdentityExecutor signing key invalid".to_string()))?;
        mac.update(&encoded);
        let signature =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        request
            .as_object_mut()
            .ok_or(AppError::Internal)?
            .insert("signature".to_string(), Value::String(signature));
        let mut line = serde_json::to_vec(&request).map_err(AppError::internal_from)?;
        if line.len() > MAX_REQUEST_BYTES {
            return Err(AppError::BadRequest(
                "IdentityExecutor request is too large".to_string(),
            ));
        }
        line.push(b'\n');
        let socket_path = self.socket_path.clone();
        let expected_request_id = request_id.clone();
        let exchange = async move {
            use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
            use tokio::net::UnixStream;

            let mut stream = UnixStream::connect(socket_path)
                .await
                .map_err(|_| channel_unavailable("connect_failed", action, &expected_request_id))?;
            stream
                .write_all(&line)
                .await
                .map_err(|_| channel_unavailable("write_failed", action, &expected_request_id))?;
            let mut reader = BufReader::new(stream);
            let mut response_bytes = Vec::new();
            {
                let mut limited = (&mut reader).take((MAX_RESPONSE_BYTES + 1) as u64);
                limited
                    .read_until(b'\n', &mut response_bytes)
                    .await
                    .map_err(|_| {
                        channel_unavailable("read_failed", action, &expected_request_id)
                    })?;
            }
            if response_bytes.is_empty()
                || response_bytes.len() > MAX_RESPONSE_BYTES
                || !response_bytes.ends_with(b"\n")
            {
                return Err(channel_unavailable(
                    "response_frame_invalid",
                    action,
                    &expected_request_id,
                ));
            }
            let response: VersionedResponse =
                serde_json::from_slice(&response_bytes).map_err(|_| {
                    channel_unavailable("response_json_invalid", action, &expected_request_id)
                })?;
            if response.version != PROTOCOL_VERSION || response.request_id != expected_request_id {
                return Err(channel_unavailable(
                    "response_binding_invalid",
                    action,
                    &expected_request_id,
                ));
            }
            if response.ok && response.error.is_some() || !response.ok && response.error.is_none() {
                return Err(channel_unavailable(
                    "response_status_invalid",
                    action,
                    &expected_request_id,
                ));
            }
            if !response.ok {
                tracing::warn!(
                    reason = response_reason(response.error.as_deref()),
                    action,
                    ipc_request_id = %expected_request_id,
                    "认证执行面返回失败"
                );
                if matches!(
                    response.error.as_deref(),
                    Some("unauthorized" | "credential_unauthorized")
                ) && !matches!(
                    action,
                    "authenticate_credentials"
                        | "issue_session"
                        | "validate_session"
                        | "resolve_identity_context"
                        | "refresh_session"
                        | "issue_ticket"
                        | "consume_ticket"
                        | "redeem_ticket_receipt"
                ) {
                    return Err(channel_unavailable(
                        "unexpected_unauthorized",
                        action,
                        &expected_request_id,
                    ));
                }
            }
            Ok(response)
        };
        tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| channel_unavailable("timeout", action, &request_id))?
    }

    #[cfg(not(unix))]
    async fn exchange(
        &self,
        _action: &str,
        _payload: Value,
    ) -> Result<VersionedResponse, AppError> {
        self.validate_client_config()?;
        Err(AppError::NotImplemented(
            "IdentityExecutor IPC requires a unix host",
        ))
    }
}

fn map_auth_error(error: Option<&str>, data: Option<&Value>) -> AppError {
    match error {
        Some("rate_limited") => AppError::TooManyRequests(
            data.and_then(|value| value.get("retryAfterSeconds"))
                .and_then(Value::as_u64)
                .filter(|value| (1..=86_400).contains(value))
                .unwrap_or(1),
        ),
        Some("invalid_request") => {
            AppError::BadRequest("invalid IdentityExecutor request".to_string())
        }
        Some("password_policy") => {
            AppError::BadRequest("密码不符合安全策略或与近期密码重复".into())
        }
        Some("screen_lock_mismatch") => AppError::BadRequest("锁屏凭据无效".into()),
        Some("username_conflict") => AppError::Conflict("username already exists".to_string()),
        Some("principal_conflict") => {
            AppError::Conflict("credential principal already exists".to_string())
        }
        Some("credential_version_conflict") => {
            AppError::Conflict("credential version changed".to_string())
        }
        Some("credential_not_found") => AppError::NotFound("credential does not exist".to_string()),
        Some("storage_error") => AppError::Internal,
        Some("duplicate_request") => {
            AppError::Conflict("duplicate IdentityExecutor request".to_string())
        }
        Some("credential_unauthorized") | Some("unauthorized") => AppError::Unauthorized,
        Some("request_verification_failed") | Some("actor_forbidden") | Some("forbidden") => {
            AppError::ServiceUnavailable
        }
        _ => AppError::ServiceUnavailable,
    }
}

fn channel_unavailable(reason: &'static str, action: &str, request_id: &str) -> AppError {
    // 当前 HTTP span 已携带客户端 request_id；IPC ID 将两侧日志关联，禁止记录帧内容。
    tracing::warn!(
        reason,
        action,
        ipc_request_id = request_id,
        "认证执行面通道不可用"
    );
    AppError::ServiceUnavailable
}

fn response_reason(error: Option<&str>) -> &'static str {
    match error {
        Some("rate_limited") => "rate_limited",
        Some("invalid_request") => "invalid_request",
        Some("username_conflict") => "username_conflict",
        Some("principal_conflict") => "principal_conflict",
        Some("credential_version_conflict") => "credential_version_conflict",
        Some("credential_not_found") => "credential_not_found",
        Some("storage_error") => "storage_error",
        Some("unauthorized") => "unauthorized",
        Some("credential_unauthorized") => "credential_unauthorized",
        Some("actor_forbidden") => "actor_forbidden",
        Some("request_verification_failed") => "request_verification_failed",
        Some("duplicate_request") => "duplicate_request",
        _ => "unknown_response_error",
    }
}

fn is_opaque_token(value: &str) -> bool {
    value.len() == 43
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_rejection_is_not_invalid_credentials() {
        for reason in ["actor_forbidden", "request_verification_failed", "unknown"] {
            assert!(matches!(
                map_auth_error(Some(reason), None),
                AppError::ServiceUnavailable
            ));
        }
        assert!(matches!(
            map_auth_error(Some("duplicate_request"), None),
            AppError::Conflict(_)
        ));
        assert!(matches!(
            map_auth_error(Some("credential_unauthorized"), None),
            AppError::Unauthorized
        ));
        assert!(matches!(
            map_auth_error(Some("storage_error"), None),
            AppError::Internal
        ));
        assert_eq!(
            response_reason(Some("untrusted secret detail")),
            "unknown_response_error"
        );
    }

    #[test]
    fn response_contract_rejects_unknown_fields() {
        let response = serde_json::from_value::<VersionedResponse>(serde_json::json!({
            "version": 1,
            "requestId": "request-1",
            "ok": true,
            "unexpected": true
        }));
        assert!(response.is_err());
    }

    #[test]
    fn gateway_ticket_binding_requires_authz_snapshot() {
        let binding = serde_json::from_value::<TicketBinding>(serde_json::json!({
            "sessionId": "session-1",
            "principalId": "user-1",
            "deviceId": "device-1",
            "protocol": "ssh",
            "expiresAt": 1000
        }));
        assert!(binding.is_err());
    }

    #[test]
    fn issued_session_requires_one_time_raw_token() {
        let binding = serde_json::from_value::<IssuedSessionBinding>(serde_json::json!({
            "sessionId": "digest",
            "principalId": "user-1",
            "authzVersionSnapshot": 1,
            "createdAt": 1000,
            "expiresAt": 2000,
            "absoluteExpiresAt": 3000
        }));
        assert!(binding.is_err());
    }

    #[test]
    fn rate_limit_error_preserves_bounded_retry_after() {
        let error = map_auth_error(
            Some("rate_limited"),
            Some(&serde_json::json!({"retryAfterSeconds": 900})),
        );
        assert!(matches!(error, AppError::TooManyRequests(900)));
    }

    #[test]
    fn credential_errors_map_to_stable_domain_errors() {
        assert!(matches!(
            map_auth_error(Some("username_conflict"), None),
            AppError::Conflict(message) if message == "username already exists"
        ));
        assert!(matches!(
            map_auth_error(Some("credential_version_conflict"), None),
            AppError::Conflict(message) if message == "credential version changed"
        ));
        assert!(matches!(
            map_auth_error(Some("credential_not_found"), None),
            AppError::NotFound(message) if message == "credential does not exist"
        ));
    }
}
