use axum::http::header::COOKIE;
use axum::http::{HeaderMap, HeaderValue};
use serde::Serialize;
use uuid::Uuid;

pub(crate) const SHADOW_COOKIE: &str = "__Host-adms-shadow";

fn shadow_session_id(view: &str) -> Option<Uuid> {
    let suffix = view.strip_prefix("shadow-")?;
    let id = Uuid::try_parse(suffix).ok()?;
    (id.to_string() == suffix).then_some(id)
}

#[derive(sqlx::FromRow)]
struct ShadowBinding {
    #[sqlx(flatten)]
    subject: IamUserRecord,
    parent_login: String,
    actor_id: String,
    actor_version: i64,
    subject_id: String,
    subject_version: i64,
    tenant_id: Uuid,
    tenant_epoch: i64,
    issued_at: i64,
    expires_at: i64,
}

use crate::config::SessionSection;
use crate::domain::auth::{
    AuthorizationRequest, AuthorizationView, CaptchaView, CurrentSession, LoginRequest,
    LoginSessionView, LogoutView, SessionActivityView,
};
use crate::domain::iam::{
    INVITATION_STATUS_ACTIVE, IamUserRecord, RegisterRequest, RegisterResultView,
};
use crate::error::AppError;
use crate::plugin::identity_executor::{
    AuthenticatedCredential, ClientRateLimitOutcome, ClientRateLimitScope, IdentityExecutorClient,
};
use crate::repository::auth::AuthRepository;
use crate::repository::iam::{IamRepository, UserWriteValues};
use crate::security::captcha;
use crate::security::crypto::{hmac_token_hash, session_token, verify_hmac_token_hash};
use crate::security::input::validate_password_strength;
use crate::security::op_token_scope::{supports_silent_authorization_scope, validate_scope};
use crate::security::{
    CAPTCHA_CONTEXT, INVITATION_CODE_CONTEXT, MAIN_SESSION_CONTEXT, OP_TOKEN_CONTEXT,
};
use crate::service::audit::AuditService;
use crate::service::credential_commit::{CredentialCommit, CredentialCreate};
use crate::state::AppState;
use crate::time::now_epoch_millis;

const REGISTRATION_EVENT: &str = "iam.user.registered";

/// Sanitized audit detail for a successful registration. Never contains password or code text.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationAuditDetail<'a> {
    user_id: &'a str,
    invitation_id: &'a str,
    target_group_id: &'a str,
    role_count: usize,
}

const AUTH_MODE_DIALOG: &str = "DIALOG";
const AUTH_MODE_SILENT: &str = "SILENT";
#[derive(Clone)]
pub struct AuthService {
    state: AppState,
    repository: AuthRepository,
    iam_repository: IamRepository,
}

impl AuthService {
    pub fn new(state: AppState) -> Self {
        let repository = AuthRepository::new(state.data_access.database().clone());
        let iam_repository = IamRepository::new(state.data_access.database().clone());
        Self {
            state,
            repository,
            iam_repository,
        }
    }

    pub async fn login_captcha(&self) -> Result<CaptchaView, AppError> {
        let enabled = crate::service::system::SystemService::new(self.state.clone())
            .login_captcha_enabled()
            .await?;
        self.captcha(enabled).await
    }

    pub async fn captcha(&self, enabled: bool) -> Result<CaptchaView, AppError> {
        let captcha_config = &self.state.config.backend.auth.captcha;
        if !enabled {
            return Err(AppError::NotImplemented("captcha is disabled"));
        }

        let now = now_epoch_millis();
        let challenge =
            captcha::create_captcha(captcha_config.length, captcha_config.ttl_seconds, now)?;
        let code_hash = captcha_hash(
            &captcha_config.secret,
            &challenge.id,
            &challenge.code,
            captcha_config.length,
        )?;

        self.repository.delete_expired_captchas(now).await?;
        self.repository
            .create_captcha(&challenge.id, &code_hash, now, challenge.expires_at)
            .await?;

        Ok(CaptchaView {
            image: challenge.image_data_url,
            id: challenge.id,
            expires_at: challenge.expires_at,
            length: u8::try_from(captcha_config.length)
                .map_err(|_| AppError::Config("captcha length is too large".to_string()))?,
        })
    }

    pub async fn login(
        &self,
        request: LoginRequest,
        client_ip: Option<&str>,
    ) -> Result<IssuedSession, AppError> {
        validate_login_username_input(&request.username)?;
        self.verify_captcha(&request, now_epoch_millis()).await?;

        // 密码材料、恒定工作量验证、登录限流和 login proof 均封装在 IdentityExecutor。RDaemon
        // 不再为登录读取主库 password_hash；缺失或陈旧投影默认拒绝，下方仍以当前 IAM 复核。
        if !valid_tenant_code(&request.tenant_code) {
            return Err(AppError::BadRequest("租户 ID 无效".to_string()));
        }
        let tenant = self
            .iam_repository
            .login_tenant(&request.tenant_code)
            .await?;
        let authority = self.identity_executor();
        let principal = authority
            .query_identity_directory(tenant.map(|(id, _)| id), &request.username)
            .await?;
        let authenticated = authority
            .authenticate_credentials(
                principal.as_deref(),
                &request.username,
                &request.password,
                client_ip,
                crate::service::system::SystemService::new(self.state.clone())
                    .configured_login_policy()
                    .await?,
            )
            .await?;
        let (tenant_id, session_epoch) = tenant.ok_or(AppError::Unauthorized)?;
        if principal.as_ref() != Some(&authenticated.principal_id) {
            return Err(AppError::Unauthorized);
        }
        let user = self
            .iam_repository
            .active_principal(&authenticated.principal_id, session_epoch, tenant_id)
            .await?
            .user;
        ensure_authenticated_credential_matches_iam(&authenticated, &user)?;

        self.issue_session_from_proof(&authenticated.login_proof, &user, session_epoch)
            .await
    }

    /// 消费 IdentityExecutor login proof，并返回只暴露一次的原始 cookie token。
    ///
    /// 合同：
    /// - IdentityExecutor 生成原始 token，且只持久化经 domain separation 的 HMAC digest；
    /// - RDaemon 不生成或持久化权威 token，主库也不保存 Session 镜像。
    async fn issue_session_from_proof(
        &self,
        login_proof: &str,
        user: &IamUserRecord,
        session_epoch: i64,
    ) -> Result<IssuedSession, AppError> {
        let now_millis = now_epoch_millis();
        let idle_timeout = self.effective_idle_timeout_seconds().await?;
        let expires_at = compute_session_expiry(
            now_millis,
            now_millis,
            idle_timeout,
            &self.state.config.backend.session,
        )?;
        let absolute_expires_at = now_millis.saturating_add(ttl_seconds_to_millis(
            self.state.config.backend.session.main_session_ttl_seconds,
        )?);
        let session = self
            .identity_executor()
            .issue_session(
                login_proof,
                &user.id,
                user.authz_version,
                session_epoch,
                expires_at,
                absolute_expires_at,
            )
            .await?;
        let expected_session_id = self.main_session_hash(&session.raw_session_token)?;
        if session.session_id != expected_session_id {
            let _ = self.revoke_session(&session.session_id).await;
            return Err(AppError::Unauthorized);
        }

        let tenant = match self
            .iam_repository
            .active_principal_tenant(&user.id, session_epoch)
            .await
        {
            Ok(tenant) => tenant,
            Err(error) => {
                let _ = self.revoke_session(&session.session_id).await;
                return Err(error);
            }
        };
        // 仅首次签发租户会话触发；平台登录和续期不触发，事件不包含密码、票据或会话标识。
        if let Some(tenant_id) = tenant {
            self.state
                .publish_idcl_event(crate::domain::idcl::IdclEvent::new(
                    tenant_id,
                    "user.login",
                    serde_json::json!({ "userId": user.id }),
                ));
        }
        Ok(IssuedSession {
            view: LoginSessionView {
                session_id: session.session_id,
                expires_at: session.expires_at,
                cookie_name: self.state.config.backend.session.cookie_name.clone(),
            },
            raw_session_token: session.raw_session_token,
        })
    }

    /// Reports whether a username is already taken (registration form probe).
    ///
    /// 该入口公开可访问，因此每次查询都先推进 IdentityExecutor 共享的客户端 IP 限流，避免无限枚举。
    /// 无可信客户端 IP 时不执行限流；该情况只允许出现在 loopback/dev，生产由 Nginx 提供
    /// `x-real-ip`。
    pub async fn username_exists(
        &self,
        tenant_code: &str,
        username: &str,
        client_ip: Option<&str>,
    ) -> Result<bool, AppError> {
        let username = normalize_iam_username(username)?;
        if let Some(client_ip) = client_ip {
            self.identity_executor()
                .apply_client_rate_limit(
                    client_ip,
                    ClientRateLimitScope::UsernameProbe,
                    ClientRateLimitOutcome::Failure,
                )
                .await?;
        }
        if !valid_tenant_code(tenant_code) {
            return Err(AppError::BadRequest("租户代码无效".to_string()));
        }
        let tenant = self.iam_repository.login_tenant(tenant_code).await?;
        Ok(self
            .identity_executor()
            .query_identity_directory(tenant.map(|(id, _)| id), &username)
            .await?
            .is_some())
    }

    /// 在同一事务内核销邀请、绑定角色并提交凭据。注册后须通过正常登录流程建立会话。
    pub async fn register(
        &self,
        request: RegisterRequest,
        client_ip: Option<&str>,
    ) -> Result<RegisterResultView, AppError> {
        if let Some(client_ip) = client_ip {
            self.identity_executor()
                .apply_client_rate_limit(
                    client_ip,
                    ClientRateLimitScope::Registration,
                    ClientRateLimitOutcome::Check,
                )
                .await?;
        }

        let username = normalize_iam_username(&request.username)?;
        if request.password != request.confirm_password {
            return Err(AppError::BadRequest(
                "password confirmation does not match".to_string(),
            ));
        }
        validate_password_strength(&request.password)?;
        let invitation_code = request.invitation_code.trim().to_string();
        if invitation_code.is_empty() || invitation_code.len() > 256 {
            return Err(AppError::BadRequest("invalid invitation code".to_string()));
        }

        // Captcha first, and record a rate-limit failure on captcha failure to slow abuse.
        if let Err(error) = self
            .verify_captcha_optional(
                request.captcha_id.as_deref(),
                &request.code,
                now_epoch_millis(),
            )
            .await
        {
            if let Some(client_ip) = client_ip {
                self.identity_executor()
                    .apply_client_rate_limit(
                        client_ip,
                        ClientRateLimitScope::Registration,
                        ClientRateLimitOutcome::Failure,
                    )
                    .await?;
            }
            return Err(error);
        }

        let code_hash = self.invitation_code_hash(&invitation_code)?;
        let raw_password = request.password;

        let mut transaction = self.iam_repository.begin().await?;

        // Consume the invitation under a row lock; fail closed on any invalid state.
        let invitation = self
            .iam_repository
            .find_invitation_by_code_hash_for_update(&mut transaction, &code_hash)
            .await?
            .ok_or(AppError::Unauthorized)?;
        // 自助注册没有登录会话，只能从已锁定的一次性邀请取得租户。
        sqlx::query("SELECT set_config('adms.tenant_id', $1, true)")
            .bind(invitation.tenant_id.to_string())
            .execute(&mut *transaction)
            .await?;
        if invitation.status != INVITATION_STATUS_ACTIVE {
            return Err(AppError::Forbidden(
                "invitation code is not active".to_string(),
            ));
        }
        if let Some(expires_at) = invitation.expires_at
            && expires_at <= now_epoch_millis()
        {
            return Err(AppError::Forbidden(
                "invitation code has expired".to_string(),
            ));
        }
        if invitation.usage_count >= invitation.usage_limit {
            return Err(AppError::Forbidden(
                "invitation code usage limit reached".to_string(),
            ));
        }

        let role_ids = self
            .iam_repository
            .list_invitation_role_ids(&mut transaction, &invitation.id)
            .await?;
        if role_ids.is_empty() {
            // Fail closed for malformed legacy codes so they cannot create users without any
            // role binding and leave an account that cannot use or exit the console.
            return Err(AppError::Forbidden(
                "invitation code has no role bindings".to_string(),
            ));
        }

        // 先释放邀请锁，计算密码后重新获取并复核邀请及其角色，避免锁跨越 IPC。
        transaction.rollback().await?;
        let password = CredentialCommit::new(&self.state)
            .prepare_scoped(
                &username,
                &raw_password,
                None,
                Some(invitation.tenant_id),
                Some(&invitation.id),
            )
            .await?;
        let mut transaction = self.iam_repository.begin().await?;
        let locked = self
            .iam_repository
            .find_invitation_by_code_hash_for_update(&mut transaction, &code_hash)
            .await?
            .ok_or(AppError::Unauthorized)?;
        if locked.id != invitation.id
            || locked.tenant_id != invitation.tenant_id
            || locked.target_group_id != invitation.target_group_id
            || locked.status != INVITATION_STATUS_ACTIVE
            || locked
                .expires_at
                .is_some_and(|end| end <= now_epoch_millis())
            || locked.usage_count >= locked.usage_limit
        {
            return Err(AppError::Conflict("邀请已失效".into()));
        }
        sqlx::query("SELECT set_config('adms.tenant_id', $1, true)")
            .bind(locked.tenant_id.to_string())
            .execute(&mut *transaction)
            .await?;
        let role_ids = self
            .iam_repository
            .list_invitation_role_ids(&mut transaction, &locked.id)
            .await?;
        if role_ids.is_empty() {
            return Err(AppError::Forbidden("邀请未绑定角色".into()));
        }
        let now_millis = now_epoch_millis();
        let user_id = format!("user-{}", Uuid::new_v4());
        let user_values = UserWriteValues {
            id: &user_id,
            username: &username,
            invitation_code_id: Some(&invitation.id),
            now_epoch_millis: now_millis,
        };
        self.iam_repository
            .create_user(&mut transaction, &user_values)
            .await?;
        self.iam_repository
            .create_user_group_member(
                &mut transaction,
                &user_id,
                &invitation.target_group_id,
                true,
                now_millis,
            )
            .await?;
        for role_id in &role_ids {
            self.iam_repository
                .create_user_role_binding(
                    &mut transaction,
                    &user_id,
                    role_id,
                    &invitation.target_group_id,
                    now_millis,
                )
                .await?;
        }
        self.iam_repository
            .increment_invitation_usage(&mut transaction, &invitation.id)
            .await?;

        let audit_detail = RegistrationAuditDetail {
            user_id: &user_id,
            invitation_id: &invitation.id,
            target_group_id: &invitation.target_group_id,
            role_count: role_ids.len(),
        };
        AuditService::new(self.state.clone())
            .record_self_service_event_in_transaction(
                &mut transaction,
                REGISTRATION_EVENT,
                "IAM self-service registration",
                &username,
                &user_id,
                &audit_detail,
            )
            .await?;
        CredentialCommit::new(&self.state)
            .commit_create(
                transaction,
                CredentialCreate {
                    principal_id: user_id.clone(),
                    password,
                },
            )
            .await?;

        // Reset the per-IP failure counter after a successful registration.
        if let Some(client_ip) = client_ip {
            self.identity_executor()
                .apply_client_rate_limit(
                    client_ip,
                    ClientRateLimitScope::Registration,
                    ClientRateLimitOutcome::Success,
                )
                .await?;
        }

        Ok(RegisterResultView {
            tenant_code: invitation.tenant_code,
        })
    }

    /// HMAC hash of an invitation code plaintext. The plaintext is never persisted; only this
    /// hash is stored and compared. Shared by invitation creation and registration consume.
    pub fn invitation_code_hash(&self, raw_code: &str) -> Result<String, AppError> {
        Ok(hmac_token_hash(
            &self.state.config.backend.session.op_token_secret,
            INVITATION_CODE_CONTEXT,
            raw_code,
        )?)
    }

    pub async fn logout(&self, headers: &HeaderMap) -> Result<LogoutView, AppError> {
        if let Some(session_id) =
            session_id_from_headers(headers, &self.state.config.backend.session.cookie_name)
        {
            let session_hash = self.main_session_hash(&session_id)?;
            self.revoke_session(&session_hash).await?;
            if let Some(sid) = session_id_from_headers(headers, SHADOW_COOKIE)
                .and_then(|value| Uuid::try_parse(&value).ok())
            {
                let mut tx = self.state.data_access.database().begin().await?;
                sqlx::query("SELECT api.end_shadow_login($1,$2)")
                    .bind(sid)
                    .bind(&session_hash)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
        }

        Ok(LogoutView {
            message: "logout accepted".to_string(),
        })
    }

    async fn forget_online_session(&self, session_hash: &str) {
        let redis = self.state.data_access.redis();
        if !redis.is_enabled() {
            return;
        }
        let result = match redis.key(&["online", session_hash]) {
            Ok(key) => redis.delete(&key).await,
            Err(error) => Err(error),
        };
        // 权威撤销已生效，即使 Redis 故障也必须让浏览器完成退出并清除 Cookie。
        if result.is_err() {
            tracing::warn!("清理 Redis 在线会话记录失败");
        }
    }

    async fn revoke_session(&self, session_hash: &str) -> Result<(), AppError> {
        self.identity_executor()
            .revoke_session(session_hash)
            .await?;
        self.forget_online_session(session_hash).await;
        Ok(())
    }

    pub async fn current_session(&self, headers: &HeaderMap) -> Result<CurrentSession, AppError> {
        let session_id =
            session_id_from_headers(headers, &self.state.config.backend.session.cookie_name)
                .ok_or(AppError::Unauthorized)?;
        let session_hash = self.main_session_hash(&session_id)?;
        match session_id_from_headers(headers, SHADOW_COOKIE) {
            Some(id) => {
                let sid = Uuid::try_parse(&id).map_err(|_| AppError::Unauthorized)?;
                self.shadow_session(sid, Some(&session_hash)).await
            }
            None => self.current_session_by_hash(&session_hash).await,
        }
    }

    pub(crate) async fn current_session_by_hash(
        &self,
        session_hash: &str,
    ) -> Result<CurrentSession, AppError> {
        if let Some(sid) = shadow_session_id(session_hash) {
            return self.shadow_session(sid, None).await;
        }
        let result = self.validate_current_session(session_hash).await;
        if matches!(result, Err(AppError::Unauthorized)) {
            self.forget_online_session(session_hash).await;
        }
        result
    }

    async fn validate_current_session(
        &self,
        session_hash: &str,
    ) -> Result<CurrentSession, AppError> {
        let binding = self
            .identity_executor()
            .resolve_identity_context(session_hash)
            .await?;
        self.session_from_binding(binding).await
    }

    async fn session_from_binding(
        &self,
        binding: crate::plugin::identity_executor::SessionBinding,
    ) -> Result<CurrentSession, AppError> {
        let principal = self
            .iam_repository
            .active_principal(
                &binding.principal_id,
                binding.session_epoch,
                binding.tenant_id,
            )
            .await?;
        ensure_session_matches_current_iam(&binding, &principal.user)?;
        Ok(CurrentSession {
            subject: principal.user,
            shadow_id: None,
            lock_password_set: binding.lock_password_set,
            screen_lock_id: binding.screen_lock_id,
            login_ip: binding.login_ip,
            password_changed_at: binding.password_changed_at,
            session_epoch: binding.session_epoch,
            tenant_id: principal.tenant_id,
            session_id: binding.session_id,
            user_id: binding.principal_id,
            authz_version_snapshot: binding.authz_version_snapshot,
            created_at: binding.created_at,
            expires_at: binding.expires_at,
        })
    }

    async fn shadow_session(
        &self,
        sid: Uuid,
        browser_parent: Option<&str>,
    ) -> Result<CurrentSession, AppError> {
        let binding = sqlx::query_as::<_, ShadowBinding>(
            "SELECT s.*,u.* FROM api.shadow_binding($1) s
             CROSS JOIN LATERAL api.auth_find_user(s.subject_id) u",
        )
        .bind(sid)
        .fetch_optional(self.state.data_access.database().pool())
        .await?
        .ok_or(AppError::Unauthorized)?;
        if browser_parent.is_some_and(|id| id != binding.parent_login) {
            return Err(AppError::Unauthorized);
        }
        let session = self
            .identity_executor()
            .resolve_shadow_context(
                &binding.parent_login,
                sid,
                binding.tenant_id,
                &binding.subject_id,
                binding.subject_version,
            )
            .await?;
        let mut parent = self.session_from_binding(session).await?;
        if parent.user_id != binding.actor_id
            || parent.authz_version_snapshot != binding.actor_version
            || parent.screen_lock_id.is_some()
        {
            return Err(AppError::Unauthorized);
        }
        let subject = binding.subject;
        if !subject.is_enabled()
            || subject.is_bootstrap_admin()
            || subject.authz_version != binding.subject_version
        {
            return Err(AppError::Unauthorized);
        }
        parent.subject = subject;
        parent.shadow_id = Some(sid);
        parent.session_id = format!("shadow-{sid}");
        parent.user_id = binding.subject_id;
        parent.tenant_id = Some(binding.tenant_id);
        parent.authz_version_snapshot = binding.subject_version;
        parent.session_epoch = binding.tenant_epoch;
        parent.created_at = binding.issued_at;
        parent.expires_at = parent.expires_at.min(binding.expires_at);
        parent.lock_password_set = false;
        Ok(parent)
    }

    /// 主 Cookie 仅供服务器读取；前端只回送绑定同一会话的 CSRF 标记。
    pub fn session_cookie_headers(&self, token: Option<&str>) -> Result<HeaderMap, AppError> {
        let mut headers = self.main_cookie_headers(token)?;
        headers.append(
            axum::http::header::SET_COOKIE,
            HeaderValue::from_str(&format!(
                "{SHADOW_COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict"
            ))
            .map_err(AppError::internal_from)?,
        );
        Ok(headers)
    }

    fn main_cookie_headers(&self, token: Option<&str>) -> Result<HeaderMap, AppError> {
        let session = &self.state.config.backend.session;
        let (main, marker, ttl) = match token {
            Some(raw) => (
                active_cookie_header(session, raw),
                hmac_token_hash(&session.session_secret, CSRF_CONTEXT, raw)?,
                session.main_session_ttl_seconds,
            ),
            None => (expired_cookie_header(session), String::new(), 0),
        };
        // 标记只发给当前主机；不继承可能覆盖多个子域的主 Cookie Domain。
        let csrf = format!(
            "{CSRF_COOKIE}={marker}; Max-Age={ttl}; Path=/; SameSite={}; Secure",
            session.same_site
        );
        let mut headers = HeaderMap::new();
        for cookie in [main, csrf] {
            headers.append(
                axum::http::header::SET_COOKIE,
                HeaderValue::from_str(&cookie).map_err(AppError::internal_from)?,
            );
        }
        Ok(headers)
    }

    /// Resolves the effective session idle timeout (seconds): the runtime-configurable value stored
    /// in `system_settings` when set and valid, otherwise the static `conf.yml` default. This is the
    /// single source of truth shared by login, refresh, and the activity heartbeat so a change made
    /// on the system-settings page takes effect on the next session-expiry computation.
    async fn effective_idle_timeout_seconds(&self) -> Result<u64, AppError> {
        crate::service::system::SystemService::new(self.state.clone())
            .effective_session_idle_timeout_seconds()
            .await
    }

    pub async fn refresh(
        &self,
        headers: &HeaderMap,
    ) -> Result<(HeaderMap, LoginSessionView), AppError> {
        let current = self.current_session(headers).await?;
        if current.shadow_id.is_some() {
            return Ok((
                HeaderMap::new(),
                LoginSessionView {
                    session_id: current.session_id,
                    expires_at: current.expires_at,
                    cookie_name: self.state.config.backend.session.cookie_name.clone(),
                },
            ));
        }
        let user = self
            .iam_repository
            .find_user_by_id(&current.user_id)
            .await?
            .ok_or(AppError::Unauthorized)?;
        if !user.is_enabled() || current.authz_version_snapshot != user.authz_version {
            return Err(AppError::Unauthorized);
        }

        let raw_session_token =
            session_id_from_headers(headers, &self.state.config.backend.session.cookie_name)
                .ok_or(AppError::Unauthorized)?;
        let session_hash = self.main_session_hash(&raw_session_token)?;
        let now = now_epoch_millis();
        let idle_timeout = self.effective_idle_timeout_seconds().await?;
        let requested_expiry = compute_session_expiry(
            now,
            current.created_at,
            idle_timeout,
            &self.state.config.backend.session,
        )?;
        let refreshed = self
            .identity_executor()
            .refresh_session(
                &session_hash,
                current.authz_version_snapshot,
                requested_expiry,
            )
            .await?;
        if refreshed.principal_id != user.id
            || refreshed.expires_at != requested_expiry.min(refreshed.absolute_expires_at)
        {
            let _ = self.revoke_session(&session_hash).await;
            return Err(AppError::Unauthorized);
        }

        Ok((
            self.main_cookie_headers(Some(&raw_session_token))?,
            LoginSessionView {
                session_id: session_hash,
                expires_at: refreshed.expires_at,
                cookie_name: self.state.config.backend.session.cookie_name.clone(),
            },
        ))
    }

    /// Records a session activity heartbeat.
    ///
    /// Contract:
    /// - Requires a valid, unexpired main session; a disabled user is rejected with `Unauthorized`
    ///   so the client forces a re-login.
    /// - `current_session` 已拒绝任何 `authz_version` 漂移，因此成功响应始终返回
    ///   `authz_changed = false`；发生漂移时强制客户端重新登录。
    /// - When sliding renewal is enabled the idle window is slid forward in place (bounded by the
    ///   absolute ceiling) without rotating the session token; otherwise the persisted expiry is
    ///   returned unchanged.
    /// - Complexity: O(1) application work plus indexed database reads/writes.
    pub async fn record_activity(
        &self,
        session: &crate::domain::iam::AuthorizedPrincipal,
    ) -> Result<SessionActivityView, AppError> {
        // 请求入口已核对 Cookie、租户和主体版本，续期仍由执行器在写入时检查撤销状态。
        if session.session_expires_at <= now_epoch_millis() {
            return Err(AppError::Unauthorized);
        }

        let authz_changed = false;
        let idle_timeout = self.effective_idle_timeout_seconds().await?;
        let session_config = &self.state.config.backend.session;

        let expires_at = if session.shadow_id.is_none() && session_config.sliding_renewal_enabled {
            let now = now_epoch_millis();
            let session_hash = &session.session_id;
            let next_expiry =
                compute_session_expiry(now, session.login_time, idle_timeout, session_config)?;
            let refreshed = self
                .identity_executor()
                .refresh_session(session_hash, session.authz_version, next_expiry)
                .await?;
            if refreshed.principal_id != session.user_id
                || refreshed.expires_at != next_expiry.min(refreshed.absolute_expires_at)
            {
                let _ = self.revoke_session(session_hash).await;
                return Err(AppError::Unauthorized);
            }
            #[cfg(feature = "iam-benchmark")]
            let _ = crate::http::defense::DIRECTORY_SOURCE.try_with(|source| source.set("renewed"));
            refreshed.expires_at
        } else {
            session.session_expires_at
        };

        Ok(SessionActivityView {
            expires_at,
            authz_changed,
            session_idle_timeout_seconds: idle_timeout,
        })
    }

    /// Authorizes one sensitive operation and issues a single-use op-token.
    ///
    /// Contract:
    /// - Requires a valid main session and an enabled user.
    /// - `dialog` 模式在验证码关闭时必须验证当前密码；平台敏感操作始终验证密码。
    /// - `silent` mode is restricted to the frontend/backend shared silent-scope allowlist.
    /// - Stores only an HMAC of the op-token; the raw token is returned exactly once.
    /// - Complexity: O(1) application work plus indexed database reads/writes.
    pub async fn authorize(
        &self,
        headers: &HeaderMap,
        request: AuthorizationRequest,
    ) -> Result<AuthorizationView, AppError> {
        let scope = validate_scope(&request.scope)
            .ok_or_else(|| AppError::BadRequest("invalid authorization scope".to_string()))?;
        let session = self.current_session(headers).await?;
        let user = self
            .iam_repository
            .find_user_by_id(&session.user_id)
            .await?
            .ok_or(AppError::Unauthorized)?;
        if !user.is_enabled() || session.authz_version_snapshot != user.authz_version {
            return Err(AppError::Unauthorized);
        }

        let policy = crate::service::system::SystemService::new(self.state.clone())
            .password_policy()
            .await?;
        if policy
            .expiry_status(session.password_changed_at, now_epoch_millis())
            .0
            && scope != crate::security::op_token_scope::USER_CENTER_PASSWORD_CHANGE
        {
            return Err(AppError::Forbidden("密码已到期，请先修改密码".into()));
        }
        if let Some(code) = scope
            .strip_prefix(crate::security::op_token_scope::PLATFORM_TENANT_VISIT_PREFIX)
            .or_else(|| scope.strip_prefix(crate::security::op_token_scope::PLATFORM_SHADOW_PREFIX))
        {
            let mut tx = self.state.data_access.database().begin().await?;
            let allowed: bool = sqlx::query_scalar("SELECT api.can_operate_customer($1,$2)")
                .bind(code)
                .bind(session.authz_version_snapshot)
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            if !allowed || session.shadow_id.is_some() {
                return Err(AppError::Forbidden("无权访问此客户".into()));
            }
        }
        if (scope.starts_with(crate::security::op_token_scope::PLATFORM_DEPARTMENT_CHILD_PREFIX)
            || scope.starts_with(crate::security::op_token_scope::PLATFORM_DEPARTMENT_EDIT_PREFIX)
            || scope.starts_with(crate::security::op_token_scope::PLATFORM_DEPARTMENT_MOVE_PREFIX)
            || scope.starts_with(crate::security::op_token_scope::PLATFORM_OPERATOR_CREATE_PREFIX)
            || scope.starts_with(crate::security::op_token_scope::PLATFORM_CUSTOMER_ASSIGN_PREFIX)
            || scope.starts_with(crate::security::op_token_scope::PLATFORM_DEPARTMENT_ROOT_PREFIX)
            || scope.starts_with(crate::security::op_token_scope::PLATFORM_PACKAGE_DELETE_PREFIX)
            || scope.starts_with(crate::security::op_token_scope::PLATFORM_CODE_REVIEW_PREFIX)
            || scope.starts_with(crate::security::op_token_scope::PLATFORM_TENANT_NAME_PREFIX)
            || scope.starts_with(crate::security::op_token_scope::PLATFORM_TENANT_RENAME_PREFIX)
            || matches!(
                scope.as_str(),
                crate::security::op_token_scope::PLATFORM_TENANT_CREATE
                    | crate::security::op_token_scope::PLATFORM_TENANT_PACKAGE
                    | crate::security::op_token_scope::PLATFORM_TENANT_STATUS
                    | crate::security::op_token_scope::PLATFORM_PACKAGE_CREATE
                    | crate::security::op_token_scope::PLATFORM_PACKAGE_UPDATE
            ))
            && !user.is_bootstrap_admin()
        {
            return Err(AppError::Forbidden("需要平台管理员身份".into()));
        }
        if scope.starts_with("platform.iam.edit:") && !user.is_bootstrap_admin() {
            return Err(AppError::Forbidden("需要平台管理员身份".into()));
        }
        let auth_mode = if request.auth_mode.eq_ignore_ascii_case("dialog") {
            let password = request.encrypted_password.filter(|value| !value.is_empty());
            if password.is_none() {
                return Err(AppError::Unauthorized);
            }
            self.verify_captcha_optional(
                request.captcha_id.as_deref(),
                request.encrypted_code.as_deref().unwrap_or_default(),
                now_epoch_millis(),
            )
            .await?;
            if let Some(password) = password {
                self.verify_current_user_password(&user, password).await?;
            }

            AUTH_MODE_DIALOG
        } else if request.auth_mode.eq_ignore_ascii_case("silent") {
            if !supports_silent_authorization_scope(&scope) {
                return Err(AppError::Forbidden(
                    "scope does not support silent authorization".to_string(),
                ));
            }
            if let Some(recording) = crate::security::op_token_scope::recording_audit_scope(&scope)
                && scope.strip_prefix("remote.recording.audit.view:") != Some(recording)
            {
                crate::service::recording_audit::check_silent_entry(
                    &self.state,
                    session.tenant_id.ok_or(AppError::Unauthorized)?,
                    &session.session_id,
                    recording,
                )
                .await?;
            }
            AUTH_MODE_SILENT
        } else {
            return Err(AppError::BadRequest("invalid auth mode".to_string()));
        };

        if let Some(recording) = scope.strip_prefix("remote.recording.audit.view:")
            && crate::security::op_token_scope::recording_audit_scope(&scope) == Some(recording)
        {
            crate::service::recording_audit::mark_verified_entry(
                &self.state,
                session.tenant_id.ok_or(AppError::Unauthorized)?,
                &session.session_id,
                recording,
            )
            .await?;
        }

        let now = now_epoch_millis();
        let ttl = ttl_seconds_to_millis(self.state.config.backend.session.op_token_ttl_seconds)?;
        let expires_at = now.saturating_add(ttl);
        let raw_token = session_token()?;
        let token_hash = self.op_token_hash(&raw_token)?;
        let token_id = Uuid::new_v4().to_string();

        self.repository.delete_expired_op_tokens(now).await?;
        self.repository
            .create_op_token(
                &token_id,
                &session.session_id,
                &token_hash,
                expires_at,
                &scope,
                auth_mode,
            )
            .await?;

        Ok(AuthorizationView {
            authorization_token: raw_token,
            authorization_token_expires_at: expires_at,
            auth_mode: auth_mode.to_string(),
        })
    }

    /// Consumes a single-use op-token for one sensitive operation.
    ///
    /// Contract:
    /// - Token must belong to the current main session and match `expected_scope`.
    /// - Successful verification deletes the token atomically.
    /// - Complexity: O(1) application work plus one indexed delete.
    pub async fn consume_op_token(
        &self,
        headers: &HeaderMap,
        raw_token: &str,
        expected_scope: &str,
    ) -> Result<(), AppError> {
        let session = self.current_session(headers).await?;
        let scope = validate_scope(expected_scope)
            .ok_or_else(|| AppError::Config("invalid static op-token scope".to_string()))?;
        let token = validate_raw_op_token(raw_token)?;
        let token_hash = self.op_token_hash(&token)?;
        let now = now_epoch_millis();

        self.repository.delete_expired_op_tokens(now).await?;
        let consumed = self
            .repository
            .consume_op_token(&session.session_id, &token_hash, &scope, now)
            .await?;
        if consumed {
            Ok(())
        } else {
            Err(AppError::Unauthorized)
        }
    }

    async fn verify_captcha(&self, request: &LoginRequest, now: i64) -> Result<(), AppError> {
        let captcha_id = request.captcha_id.as_deref().filter(|id| !id.is_empty());
        if !request.reauthenticate
            && captcha_id.is_none()
            && !crate::service::system::SystemService::new(self.state.clone())
                .login_captcha_enabled()
                .await?
        {
            return Ok(());
        }
        self.verify_challenge(captcha_id, &request.code, now).await
    }

    async fn verify_captcha_optional(
        &self,
        captcha_id: Option<&str>,
        code: &str,
        now: i64,
    ) -> Result<(), AppError> {
        if !self.state.config.backend.auth.captcha.enabled {
            return Ok(());
        }
        self.verify_challenge(captcha_id, code, now).await
    }

    async fn verify_challenge(
        &self,
        captcha_id: Option<&str>,
        code: &str,
        now: i64,
    ) -> Result<(), AppError> {
        let captcha_config = &self.state.config.backend.auth.captcha;

        let captcha_id = captcha_id
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(AppError::Unauthorized)?;
        let stored = self
            .repository
            .consume_captcha(captcha_id)
            .await?
            .ok_or(AppError::Unauthorized)?;

        if stored.expires_at <= now {
            return Err(AppError::Unauthorized);
        }

        if code.len() != captcha_config.length || !code.bytes().all(|c| c.is_ascii_alphanumeric()) {
            return Err(AppError::Unauthorized);
        }

        let normalized = captcha::normalize_code(code, captcha_config.length);
        let verified = verify_hmac_token_hash(
            &captcha_config.secret,
            CAPTCHA_CONTEXT,
            &format!("{captcha_id}:{normalized}"),
            &stored.code_hash,
        )?;
        if verified {
            Ok(())
        } else {
            Err(AppError::Unauthorized)
        }
    }

    /// 校验调用者知道某个 IAM 用户的当前密码（自助改密与管理侧授权对话框复用）。
    ///
    /// Contract:
    /// - 只信任 IdentityExecutor 的校验结论，并复核凭据版本与 IAM `authz_version` 一致。
    /// - `client_ip` 有意缺省：本路径是"已登录会话内的二次确认"，登录限流在登录接口独立生效。
    pub(crate) async fn verify_current_user_password(
        &self,
        user: &IamUserRecord,
        password: String,
    ) -> Result<(), AppError> {
        let authenticated = self
            .identity_executor()
            .authenticate_credentials(
                Some(&user.id),
                &user.username,
                &password,
                None,
                crate::service::system::SystemService::new(self.state.clone())
                    .configured_login_policy()
                    .await?,
            )
            .await?;
        ensure_authenticated_credential_matches_iam(&authenticated, user)
    }

    pub(crate) fn main_session_hash(&self, raw_session_token: &str) -> Result<String, AppError> {
        Ok(hmac_token_hash(
            &self.state.config.backend.session.session_secret,
            MAIN_SESSION_CONTEXT,
            raw_session_token,
        )?)
    }

    pub(crate) fn identity_executor(&self) -> IdentityExecutorClient {
        IdentityExecutorClient::new(
            self.state.config.identity_executor.socket_path.clone(),
            self.state.config.identity_executor.hmac_secret.clone(),
        )
    }

    fn op_token_hash(&self, raw_token: &str) -> Result<String, AppError> {
        Ok(hmac_token_hash(
            &self.state.config.backend.session.op_token_secret,
            OP_TOKEN_CONTEXT,
            raw_token,
        )?)
    }
}

pub struct IssuedSession {
    pub view: LoginSessionView,
    pub raw_session_token: String,
}

pub(crate) const CSRF_COOKIE: &str = "XSRF-TOKEN";
const CSRF_CONTEXT: &str = "browser-session-csrf-v1";

/// 对已认证的写操作校验标记；使用和主会话不同的 HMAC 用途，标记不能用作登录凭据。
pub(crate) fn require_session_csrf(
    session: &SessionSection,
    headers: &HeaderMap,
) -> Result<(), AppError> {
    let denied = || AppError::Forbidden("请求的会话校验标记无效，请重新登录".into());
    let token = session_id_from_headers(headers, &session.cookie_name).ok_or_else(denied)?;
    let mut values = headers.get_all("x-csrf-token").iter();
    let marker = values
        .next()
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() == 43)
        .ok_or_else(denied)?;
    if values.next().is_some()
        || !verify_hmac_token_hash(&session.session_secret, CSRF_CONTEXT, &token, marker)
            .unwrap_or(false)
    {
        return Err(denied());
    }
    Ok(())
}

pub fn session_id_from_headers(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    headers
        .get(COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| cookie_value(raw, cookie_name))
}

fn cookie_value(raw_cookie_header: &str, cookie_name: &str) -> Option<String> {
    raw_cookie_header
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find_map(|(name, value)| {
            if name == cookie_name {
                Some(value.to_string())
            } else {
                None
            }
        })
}

/// 公开入口只接受 HTTPS。即使反向代理丢失协议头，也应签发受保护的 Cookie。
fn append_session_cookie_attributes(value: &mut String, session: &crate::config::SessionSection) {
    if !session.cookie_domain.is_empty() {
        value.push_str("; Domain=");
        value.push_str(&session.cookie_domain);
    }
    if session.http_only {
        value.push_str("; HttpOnly");
    }
    value.push_str("; Secure");
}

fn expired_cookie_header(session: &crate::config::SessionSection) -> String {
    let mut value = format!(
        "{}=; Max-Age=0; Path={}; SameSite={}",
        session.cookie_name, session.cookie_path, session.same_site
    );
    append_session_cookie_attributes(&mut value, session);
    value
}

fn active_cookie_header(
    session: &crate::config::SessionSection,
    raw_session_token: &str,
) -> String {
    let mut value = format!(
        "{}={}; Max-Age={}; Path={}; SameSite={}",
        session.cookie_name,
        raw_session_token,
        session.main_session_ttl_seconds,
        session.cookie_path,
        session.same_site
    );
    append_session_cookie_attributes(&mut value, session);
    value
}

fn captcha_hash(
    secret: &str,
    captcha_id: &str,
    code: &str,
    captcha_length: usize,
) -> Result<String, AppError> {
    let normalized = captcha::normalize_code(code, captcha_length);
    Ok(hmac_token_hash(
        secret,
        CAPTCHA_CONTEXT,
        &format!("{captcha_id}:{normalized}"),
    )?)
}

fn validate_login_username_input(username: &str) -> Result<(), AppError> {
    if username.len() > 512 {
        return Err(AppError::BadRequest("invalid username".to_string()));
    }
    Ok(())
}

fn normalize_iam_username(username: &str) -> Result<String, AppError> {
    let normalized = username.trim();
    if normalized.is_empty() || normalized.len() > 128 || username.chars().any(char::is_control) {
        return Err(AppError::BadRequest("invalid username".to_string()));
    }
    Ok(normalized.to_string())
}

fn ensure_authenticated_credential_matches_iam(
    authenticated: &AuthenticatedCredential,
    user: &IamUserRecord,
) -> Result<(), AppError> {
    if user.is_enabled()
        && authenticated.principal_id == user.id
        && authenticated.username == user.username
        && authenticated.credential_version == user.authz_version
    {
        Ok(())
    } else {
        Err(AppError::Unauthorized)
    }
}

pub(crate) fn valid_tenant_code(code: &str) -> bool {
    (1..=48).contains(&code.len())
        && code.as_bytes()[0].is_ascii_alphabetic()
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn ensure_session_matches_current_iam(
    binding: &crate::plugin::identity_executor::SessionBinding,
    user: &crate::domain::iam::IamUserRecord,
) -> Result<(), AppError> {
    if user.is_enabled()
        && binding.principal_id == user.id
        && binding.authz_version_snapshot == user.authz_version
    {
        Ok(())
    } else {
        Err(AppError::Unauthorized)
    }
}

fn validate_raw_op_token(raw_token: &str) -> Result<String, AppError> {
    let token = raw_token.trim();
    if token.is_empty()
        || token.len() > 256
        || !token
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(AppError::Unauthorized);
    }
    Ok(token.to_string())
}

fn ttl_seconds_to_millis(ttl_seconds: u64) -> Result<i64, AppError> {
    let seconds = i64::try_from(ttl_seconds)
        .map_err(|_| AppError::Config("ttl seconds value is too large".to_string()))?;
    seconds
        .checked_mul(1_000)
        .ok_or_else(|| AppError::Config("ttl seconds value is too large".to_string()))
}

/// Computes a main session's absolute expiry under the two-tier model shared by login, refresh,
/// and the activity heartbeat: the sliding idle window (`now + idleTimeout`) capped by the
/// absolute ceiling (`created_at + mainSessionTtl`). When sliding renewal is disabled the expiry
/// is pinned to the absolute ceiling so the idle window never applies. Keeping this in one place
/// guarantees all three code paths agree on the contract.
///
/// `idle_timeout_seconds` is the *effective* idle window: callers resolve it DB-first via
/// `SystemService::effective_session_idle_timeout_seconds` (the runtime-configurable customization
/// value), falling back to `backend.session.sessionIdleTimeoutSeconds` when unset. This keeps the
/// heartbeat and the system-settings page reading a single source of truth.
fn compute_session_expiry(
    now_millis: i64,
    created_at_millis: i64,
    idle_timeout_seconds: u64,
    session: &SessionSection,
) -> Result<i64, AppError> {
    let absolute_ttl = ttl_seconds_to_millis(session.main_session_ttl_seconds)?;
    let absolute_deadline = created_at_millis.saturating_add(absolute_ttl);
    if !session.sliding_renewal_enabled {
        return Ok(absolute_deadline);
    }
    let idle_ttl = ttl_seconds_to_millis(idle_timeout_seconds)?;
    let idle_deadline = now_millis.saturating_add(idle_ttl);
    Ok(idle_deadline.min(absolute_deadline))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_shadow_view_from_a_digest_with_the_same_prefix() {
        let id = Uuid::new_v4();
        assert_eq!(shadow_session_id(&format!("shadow-{id}")), Some(id));
        assert_eq!(
            shadow_session_id(&format!("shadow-{}", "z".repeat(36))),
            None
        );
        assert_eq!(shadow_session_id("shadow-"), None);
    }

    #[test]
    fn extracts_named_session_cookie() {
        let raw = "theme=dark; DM_MAIN_SESSION=session-123; other=value";
        assert_eq!(
            cookie_value(raw, "DM_MAIN_SESSION"),
            Some("session-123".to_string())
        );
    }

    #[test]
    fn missing_named_cookie_returns_none() {
        assert_eq!(cookie_value("theme=dark", "DM_MAIN_SESSION"), None);
    }

    #[test]
    fn rejects_malformed_raw_op_token() {
        assert!(validate_raw_op_token("../bad").is_err());
        assert!(validate_raw_op_token("safe-token_123").is_ok());
    }

    #[test]
    fn login_username_boundary_does_not_duplicate_auth_normalization() {
        assert!(validate_login_username_input("operator\nname").is_ok());
        assert!(validate_login_username_input("  Operator  ").is_ok());
        assert!(validate_login_username_input(&"a".repeat(513)).is_err());
        assert_eq!(normalize_iam_username("  Operator  ").unwrap(), "Operator");
    }

    #[test]
    fn login_proof_must_match_current_iam_principal_and_version() {
        let user = IamUserRecord {
            id: "user-1".to_string(),
            username: "operator".to_string(),
            avatar: None,
            status: true,
            bootstrap_admin: false,
            authz_version: 7,
        };
        let matching = AuthenticatedCredential {
            principal_id: "user-1".to_string(),
            username: "operator".to_string(),
            credential_version: 7,
            login_proof: "a".repeat(43),
            expires_at: i64::MAX,
        };
        assert!(ensure_authenticated_credential_matches_iam(&matching, &user).is_ok());

        let mismatched_principal = AuthenticatedCredential {
            principal_id: "user-2".to_string(),
            ..matching
        };
        assert!(ensure_authenticated_credential_matches_iam(&mismatched_principal, &user).is_err());

        let mismatched_username = AuthenticatedCredential {
            principal_id: "user-1".to_string(),
            username: "other".to_string(),
            credential_version: 7,
            login_proof: "a".repeat(43),
            expires_at: i64::MAX,
        };
        assert!(ensure_authenticated_credential_matches_iam(&mismatched_username, &user).is_err());
    }

    #[test]
    fn stale_or_disabled_credential_projection_never_authorizes() {
        let mut user = IamUserRecord {
            id: "user-1".to_string(),
            username: "operator".to_string(),
            avatar: None,
            status: true,
            bootstrap_admin: false,
            authz_version: 8,
        };
        let authenticated = AuthenticatedCredential {
            principal_id: "user-1".to_string(),
            username: "operator".to_string(),
            credential_version: 7,
            login_proof: "a".repeat(43),
            expires_at: i64::MAX,
        };
        assert!(ensure_authenticated_credential_matches_iam(&authenticated, &user).is_err());
        user.authz_version = 7;
        user.status = false;
        assert!(ensure_authenticated_credential_matches_iam(&authenticated, &user).is_err());
    }

    #[test]
    fn session_snapshot_must_match_current_iam_version() {
        let binding = crate::plugin::identity_executor::SessionBinding {
            tenant_id: uuid::Uuid::new_v4(),
            lock_password_set: false,
            screen_lock_id: None,
            login_ip: None,
            password_changed_at: 1,
            session_id: "a".repeat(43),
            principal_id: "user-1".to_string(),
            authz_version_snapshot: 3,
            session_epoch: 1,
            created_at: 1,
            expires_at: 3,
            absolute_expires_at: 4,
        };
        let mut user = crate::domain::iam::IamUserRecord {
            id: "user-1".to_string(),
            username: "operator".to_string(),
            avatar: None,
            status: true,
            bootstrap_admin: false,
            authz_version: 4,
        };
        assert!(ensure_session_matches_current_iam(&binding, &user).is_err());
        user.authz_version = 3;
        assert!(ensure_session_matches_current_iam(&binding, &user).is_ok());
        user.status = false;
        assert!(ensure_session_matches_current_iam(&binding, &user).is_err());
        user.status = true;
        user.id = "user-2".to_string();
        assert!(ensure_session_matches_current_iam(&binding, &user).is_err());
    }

    #[test]
    fn writes_require_one_marker_bound_to_this_cookie_and_purpose() {
        let session = SessionSection {
            session_secret: "x".repeat(32),
            ..SessionSection::default()
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            COOKIE,
            format!("{}=session-a", session.cookie_name)
                .parse()
                .unwrap(),
        );
        assert!(require_session_csrf(&session, &headers).is_err());
        for marker in [
            hmac_token_hash(&session.session_secret, CSRF_CONTEXT, "session-b").unwrap(),
            hmac_token_hash(&session.session_secret, MAIN_SESSION_CONTEXT, "session-a").unwrap(),
            "!".repeat(43),
        ] {
            headers.insert("x-csrf-token", marker.parse().unwrap());
            assert!(require_session_csrf(&session, &headers).is_err());
        }
        let valid: HeaderValue =
            hmac_token_hash(&session.session_secret, CSRF_CONTEXT, "session-a")
                .unwrap()
                .parse()
                .unwrap();
        headers.insert("x-csrf-token", valid.clone());
        assert!(require_session_csrf(&session, &headers).is_ok());
        headers.append("x-csrf-token", valid);
        assert!(require_session_csrf(&session, &headers).is_err());
    }

    #[test]
    fn active_and_expired_session_cookies_are_always_secure() {
        let session = SessionSection::default();
        assert!(active_cookie_header(&session, "tok").contains("; Secure"));
        assert!(expired_cookie_header(&session).contains("; Secure"));
    }

    fn session_config(idle_seconds: u64, absolute_seconds: u64, sliding: bool) -> SessionSection {
        SessionSection {
            session_idle_timeout_seconds: idle_seconds,
            main_session_ttl_seconds: absolute_seconds,
            sliding_renewal_enabled: sliding,
            ..SessionSection::default()
        }
    }

    #[test]
    fn sliding_expiry_uses_idle_window_while_within_ceiling() {
        // created 1s ago, idle 1800s, absolute 28800s → idle window wins.
        let created_at: i64 = 1_000;
        let now: i64 = 2_000;
        let config = session_config(1_800, 28_800, true);
        let expiry = compute_session_expiry(now, created_at, 1_800, &config).unwrap();
        assert_eq!(expiry, now + 1_800_000);
    }

    #[test]
    fn sliding_expiry_is_capped_at_absolute_ceiling() {
        // Near end of the absolute lifetime: idle window would overshoot the ceiling, so the
        // ceiling (created_at + absolute) must win.
        let created_at: i64 = 1_000;
        let absolute_millis: i64 = 28_800 * 1_000;
        let now = created_at + absolute_millis - 500; // 500ms before the ceiling
        let config = session_config(1_800, 28_800, true);
        let expiry = compute_session_expiry(now, created_at, 1_800, &config).unwrap();
        assert_eq!(expiry, created_at + absolute_millis);
    }

    #[test]
    fn disabled_sliding_pins_expiry_to_absolute_ceiling() {
        let created_at: i64 = 5_000;
        let config = session_config(1_800, 28_800, false);
        // `now` and the idle timeout are irrelevant when sliding is disabled.
        let expiry = compute_session_expiry(9_999_999, created_at, 1_800, &config).unwrap();
        assert_eq!(expiry, created_at + 28_800 * 1_000);
    }
}
