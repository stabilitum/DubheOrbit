//! 用户中心自助能力服务层（FIX-02）。
//!
//! 写链路与 IAM 管理侧共用同一套合同：消费 op-token → 锁定主库行 → 调用 `api.*` 合同函数
//! → 同事务脱敏审计与决议 → IdentityExecutor 按决议发布已准备的凭据。
//! 凭据材料只存在于 IdentityExecutor：本服务从不读取、记录或回传任何密码或哈希。

use axum::http::HeaderMap;
use serde::Serialize;

use base64::Engine;

use crate::domain::iam::AuthorizedPrincipal;
use crate::domain::user_center::{
    ChangePasswordRequest, UpdateUserCenterInfoRequest, UploadAvatarView, UserCenterInfoView,
    UserCenterMutationView,
};
use crate::error::AppError;
use crate::repository::iam::IamRepository;
use crate::security::input::validate_password_strength;
use crate::security::op_token_scope::{USER_CENTER_PASSWORD_CHANGE, USER_CENTER_PROFILE_UPDATE};
use crate::service::audit::AuditService;
use crate::service::auth::AuthService;
use crate::service::credential_commit::{CredentialAdvance, CredentialCommit};
use crate::service::iam::IamService;
use crate::service::remote::millis_to_rfc3339;
use crate::service::storage_executor::StorageExecutorService;
use crate::state::AppState;
use crate::time::now_epoch_millis;

/// 自助资料更新审计事件：与 IAM 管理侧 `iam.user.*` 同族，`action` 明确标注自助来源。
const USER_CENTER_PROFILE_UPDATED_EVENT: &str = "iam.user.profile_updated";
/// 自助改密审计事件。
const USER_CENTER_PASSWORD_CHANGED_EVENT: &str = "iam.user.password_changed";
const PROFILE_UPDATED_SUMMARY: &str = "user center profile updated";
const PASSWORD_CHANGED_SUMMARY: &str = "user center password changed";
const SELF_SERVICE_ACTION: &str = "self_service";

/// 用户名长度与字符集：与前端 `isValidUsername`（3–20 位 `^\w+$`）保持一致。
/// 这里只接受 ASCII 词字符，理由是 `iam_users.username` 同时是 IdentityExecutor 的登录标识，
/// 允许 Unicode 会让"看起来一样"的用户名出现多种字节形态。
const MIN_USERNAME_CHARS: usize = 3;
const MAX_USERNAME_CHARS: usize = 20;
/// `iam_users.email`/`phone` 列上限（`scripts/sql/schema.postgres.sql`）。
const MAX_EMAIL_BYTES: usize = 255;
const MAX_PHONE_BYTES: usize = 64;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileUpdatedAuditDetail {
    action: &'static str,
    username_changed: bool,
    nickname_changed: bool,
    default_tenant_changed: bool,
    email_changed: bool,
    phone_changed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasswordChangedAuditDetail {
    action: &'static str,
}

#[derive(Clone)]
pub struct UserCenterService {
    state: AppState,
    repository: IamRepository,
}

impl UserCenterService {
    pub fn new(state: AppState) -> Self {
        let repository = IamRepository::new(state.data_access.database().clone());
        Self { state, repository }
    }

    fn auth_service(&self) -> AuthService {
        AuthService::new(self.state.clone())
    }

    fn credential_commit(&self) -> CredentialCommit {
        CredentialCommit::new(&self.state)
    }

    /// 读取当前登录者的自助资料。
    ///
    /// Contract:
    /// - 只暴露展示/联系字段；`roles` 取有效角色绑定的 code，顺序由 SQL 固定。
    /// - 账号在会话有效期内被删除时返回 `NotFound`，不返回半成品视图。
    /// - Complexity: O(1) 主键读 + 一次角色联表读。
    pub async fn info(&self, headers: &HeaderMap) -> Result<UserCenterInfoView, AppError> {
        let principal = self.principal(headers).await?;
        let profile = self
            .repository
            .find_user_center_profile(&principal.user_id)
            .await?
            .ok_or_else(|| AppError::NotFound("user does not exist".to_string()))?;
        Ok(UserCenterInfoView {
            id: profile.id,
            username: profile.username,
            nickname: profile.nickname,
            default_tenant_code: profile.default_tenant_code,
            current_package_name: profile.current_package_name,
            emergency_reviewer: profile.emergency_reviewer,
            email: profile.email,
            phone: profile.phone,
            avatar: profile.avatar,
            roles: profile.roles,
            create_time: millis_to_rfc3339(profile.created_at),
        })
    }

    /// 上传当前用户的头像（UPG-01 方案 A）。
    ///
    /// Contract:
    /// - 图片类型由**内容嗅探**判定，且必须落在 `backend.uploads.avatar.allowedMimeTypes` 白名单内；
    /// - 大小不得超过 `backend.uploads.avatar.maxBytes`；
    /// - 字节写入 StorageExecutor 的共享 `avatar` 命名空间，数据库只保存**句柄**与
    ///   **经 CredentialCipher 包装的 DEK**（与站点 LOGO 同范式）；
    /// - 返回的 `avatar` 是**对外 URL**（`publicBaseUrl?v=<operation id>`），`avatar` 列只存该 URL。
    pub async fn upload_avatar(
        &self,
        headers: &HeaderMap,
        bytes: Vec<u8>,
    ) -> Result<UploadAvatarView, AppError> {
        let principal = self.principal(headers).await?;
        if bytes.is_empty() {
            return Err(AppError::BadRequest("avatar file is empty".to_string()));
        }
        let policy = &self.state.config.backend.uploads.avatar;
        if bytes.len() > policy.max_bytes {
            return Err(AppError::BadRequest("avatar file is too large".to_string()));
        }
        let mime = crate::service::system::sniff_image_mime(&bytes)
            .ok_or_else(|| AppError::BadRequest("unsupported avatar image format".to_string()))?;
        if !policy
            .allowed_mime_types
            .iter()
            .any(|allowed| allowed == mime)
        {
            return Err(AppError::BadRequest(
                "unsupported avatar image format".to_string(),
            ));
        }
        let mut transaction = self.repository.begin().await?;
        self.repository
            .find_user_center_profile_for_update(&mut transaction, &principal.user_id)
            .await?
            .ok_or_else(|| AppError::NotFound("user does not exist".to_string()))?;
        let previous = self
            .repository
            .avatar_object_in_transaction(&mut transaction, &principal.user_id)
            .await?;
        let stored = StorageExecutorService::store_user_avatar(&bytes).await?;
        let dek_base64 = base64::engine::general_purpose::STANDARD.encode(stored.dek);
        let wrapped_dek = match self.state.credential_cipher.encrypt(&dek_base64) {
            Ok(value) => value,
            Err(_) => {
                discard_avatar(stored.operation_id).await;
                return Err(AppError::Internal);
            }
        };
        let avatar_url = format!("{}?v={}", policy.public_base_url, stored.operation_id);
        let updated = self
            .repository
            .save_avatar_object(
                &mut transaction,
                &principal.user_id,
                stored.operation_id,
                &wrapped_dek,
                mime,
                &avatar_url,
                now_epoch_millis(),
            )
            .await;
        match updated {
            Ok(true) => {}
            result => {
                let _ = transaction.rollback().await;
                discard_avatar(stored.operation_id).await;
                return Err(result
                    .err()
                    .unwrap_or_else(|| AppError::NotFound("user does not exist".to_string())));
            }
        }
        if let Err(error) = AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                &principal,
                "iam.user.avatar_uploaded",
                "用户更新头像",
                &principal.user_id,
                &serde_json::json!({"action": "self_service", "mime": mime}),
            )
            .await
        {
            let _ = transaction.rollback().await;
            discard_avatar(stored.operation_id).await;
            return Err(error);
        }
        if let Err(error) = transaction.commit().await {
            // 提交失败可能是应答丢失，先确认主库引用，不能误删已经提交的新头像。
            if let Ok(Some(row)) = self.repository.find_avatar_object(&principal.user_id).await
                && row.avatar_operation_id != Some(stored.operation_id)
            {
                discard_avatar(stored.operation_id).await;
            }
            return Err(error.into());
        }
        if let Some(old_id) = previous.and_then(|row| row.avatar_operation_id)
            && old_id != stored.operation_id
        {
            discard_avatar(old_id).await;
        }
        Ok(UploadAvatarView {
            avatar: avatar_url,
            message: "头像已更新".to_string(),
        })
    }

    /// 读取当前用户的头像字节与 MIME（`GET /api/v1/user-center/avatar`）。
    ///
    /// Contract:
    /// - 只允许读取**自己**的头像（身份来自会话，不接受任何用户 id 参数）；
    /// - 从未上传过头像时返回 404，而不是空响应；
    /// - DEK 必须经 `CredentialCipher` 解包，且长度必须恰为 32 字节（与写入侧一致）。
    pub async fn read_avatar(
        &self,
        headers: &HeaderMap,
        version: Option<uuid::Uuid>,
    ) -> Result<(String, Vec<u8>), AppError> {
        let principal = self.principal(headers).await?;
        let row = self
            .repository
            .find_avatar_object(&principal.user_id)
            .await?
            .ok_or_else(|| AppError::NotFound("user does not exist".to_string()))?;
        let (operation_id, wrapped_dek, mime) = match (
            row.avatar_operation_id,
            row.avatar_wrapped_dek,
            row.avatar_mime,
        ) {
            (Some(operation_id), Some(wrapped_dek), Some(mime))
                if version.is_none_or(|v| v == operation_id) =>
            {
                (operation_id, wrapped_dek, mime)
            }
            _ => return Err(AppError::NotFound("avatar is not set".to_string())),
        };
        let dek_base64 = self
            .state
            .credential_cipher
            .decrypt(&wrapped_dek)
            .map_err(AppError::internal_from)?;
        let dek_bytes = base64::engine::general_purpose::STANDARD
            .decode(dek_base64)
            .map_err(AppError::internal_from)?;
        let dek: [u8; 32] = dek_bytes.try_into().map_err(|bytes: Vec<u8>| {
            AppError::internal_from(format!("unexpected DEK length {}", bytes.len()))
        })?;
        let bytes = StorageExecutorService::read_user_avatar(operation_id, &dek).await?;
        Ok((mime, bytes))
    }

    /// 自助更新资料（用户名/邮箱/手机号）。
    ///
    /// Contract:
    /// - 必须消费 `user-center.profile.update` op-token：只有刚通过静默授权才允许改自己的身份字段。
    /// - 用户名变化必须同步 IdentityExecutor 的登录标识（登录按用户名解析），并按 `authz_version + 1`
    ///   作废现有会话——登录名属于会话主体，改完必须重新登录。
    /// - 仅改邮箱/手机号时不推进 `authz_version`：前端保存成功后会立刻重读资料，
    ///   无谓地作废会话会让这次重读直接 401。
    /// - 审计只记录"哪个字段变了"，不记录邮箱/手机号原值（PII 最小化）。
    /// - Complexity: O(1) 主键锁 + 至多两次合同写入。
    pub async fn update_info(
        &self,
        headers: &HeaderMap,
        input: UpdateUserCenterInfoRequest,
    ) -> Result<UserCenterMutationView, AppError> {
        let principal = self.principal(headers).await?;
        self.auth_service()
            .consume_op_token(headers, &input.op_token, USER_CENTER_PROFILE_UPDATE)
            .await?;

        // 缺省保留昵称，空字符串显式清空。昵称不是登录标识，不参与唯一性或权限判定。
        let nickname = input.nickname.as_deref();
        if nickname.is_some_and(|s| {
            s.trim() != s || s.chars().count() > 64 || s.chars().any(char::is_control)
        }) {
            return Err(AppError::BadRequest("invalid nickname".to_string()));
        }
        let email = validate_email(input.email.as_deref())?;
        let phone = validate_phone(input.phone.as_deref())?;
        let now = now_epoch_millis();

        let mut transaction = self.repository.begin().await?;
        let current = self
            .repository
            .find_user_center_profile_for_update(&mut transaction, &principal.user_id)
            .await?
            .ok_or_else(|| AppError::NotFound("user does not exist".to_string()))?;
        if !current.status {
            return Err(AppError::Forbidden("account is disabled".to_string()));
        }

        // 已登记的登录名可能使用历史命名规则；只在用户真正改名时校验新名称。
        let preference = input.default_tenant_code.as_deref();
        if let Some(code) = preference {
            if !code.is_empty() && !crate::service::auth::valid_tenant_code(code) {
                return Err(AppError::BadRequest("默认登录租户代码无效".into()));
            }
            self.repository
                .set_self_login_tenant(&mut transaction, code)
                .await?;
        }
        let username_changed = current.username != input.username;
        let username = if username_changed {
            validate_username(&input.username)?
        } else {
            current.username.clone()
        };
        if username_changed {
            self.repository
                .update_user_username(&mut transaction, &principal.user_id, &username, now)
                .await?;
        }
        self.repository
            .update_user_center_profile(
                &mut transaction,
                &principal.user_id,
                email.as_deref(),
                phone.as_deref(),
                now,
                nickname,
            )
            .await?;

        let audit_detail = ProfileUpdatedAuditDetail {
            action: SELF_SERVICE_ACTION,
            username_changed,
            nickname_changed: nickname
                .is_some_and(|s| s != current.nickname.as_deref().unwrap_or("")),
            default_tenant_changed: preference.is_some_and(|s| {
                !s.eq_ignore_ascii_case(current.default_tenant_code.as_deref().unwrap_or(""))
            }),
            email_changed: email != current.email,
            phone_changed: phone != current.phone,
        };
        AuditService::new(self.state.clone())
            .record_self_service_event_in_transaction(
                &mut transaction,
                USER_CENTER_PROFILE_UPDATED_EVENT,
                PROFILE_UPDATED_SUMMARY,
                &username,
                &principal.user_id,
                &audit_detail,
            )
            .await?;

        if username_changed {
            self.credential_commit()
                .commit_advances(
                    transaction,
                    vec![CredentialAdvance {
                        principal_id: principal.user_id.clone(),
                        current_version: current.authz_version,
                    }],
                )
                .await?;
        } else {
            transaction.commit().await.map_err(AppError::from)?;
        }

        Ok(UserCenterMutationView {
            message: "profile updated".to_string(),
        })
    }

    /// 自助改密。
    ///
    /// Contract:
    /// - 必须消费 `user-center.password.change` op-token。
    /// - 必须先用 IdentityExecutor 校验旧密码：op-token 只证明"刚通过静默授权"，不证明知道当前密码。
    ///   这条校验同时让重复消费同一 token 的请求自然失败——第一次改密后旧密码已不匹配。
    /// - 新密码强度与 IAM 管理侧重置走同一 `validate_password_strength`。
    /// - 完成后推进 `authz_version`：现有会话与旧密码一并失效，用户必须用新密码重新登录。
    /// - Complexity: O(1) 主键锁 + 一次 IdentityExecutor 校验 + 一次凭据推进。
    pub async fn change_password(
        &self,
        headers: &HeaderMap,
        input: ChangePasswordRequest,
    ) -> Result<UserCenterMutationView, AppError> {
        let principal = self.principal(headers).await?;
        self.auth_service()
            .consume_op_token(headers, &input.op_token, USER_CENTER_PASSWORD_CHANGE)
            .await?;

        if input.new_password != input.confirm_password {
            return Err(AppError::BadRequest(
                "password confirmation does not match".to_string(),
            ));
        }
        if input.old_password == input.new_password {
            return Err(AppError::BadRequest(
                "new password must differ from the previous one".to_string(),
            ));
        }
        validate_password_strength(&input.new_password)?;

        let user = self
            .repository
            .find_user_by_id(&principal.user_id)
            .await?
            .ok_or(AppError::Unauthorized)?;
        if !user.is_enabled() {
            return Err(AppError::Forbidden("account is disabled".to_string()));
        }
        self.auth_service()
            .verify_current_user_password(&user, input.old_password.clone())
            .await?;
        let prepared = self
            .credential_commit()
            .prepare_password(
                &user.username,
                &input.new_password,
                Some((&user.id, user.authz_version)),
            )
            .await?;

        let now = now_epoch_millis();
        let mut transaction = self.state.data_access.database().identity_write().await?;
        let current = self
            .repository
            .find_user_center_profile_for_update(&mut transaction, &principal.user_id)
            .await?
            .ok_or_else(|| AppError::NotFound("user does not exist".to_string()))?;
        if !current.status {
            return Err(AppError::Forbidden("account is disabled".to_string()));
        }

        // 验旧密期间另一个请求可能已改密；锁内读取的版本必须仍是刚验证的版本。
        if current.authz_version != user.authz_version {
            return Err(AppError::Unauthorized);
        }

        self.repository
            .touch_user_authz(&mut transaction, &principal.user_id, now)
            .await?;
        AuditService::new(self.state.clone())
            .record_self_service_event_in_transaction(
                &mut transaction,
                USER_CENTER_PASSWORD_CHANGED_EVENT,
                PASSWORD_CHANGED_SUMMARY,
                &current.username,
                &principal.user_id,
                &PasswordChangedAuditDetail {
                    action: SELF_SERVICE_ACTION,
                },
            )
            .await?;
        self.credential_commit()
            .commit_password(transaction, &principal.user_id, prepared)
            .await?;

        Ok(UserCenterMutationView {
            message: "password changed".to_string(),
        })
    }

    async fn principal(&self, headers: &HeaderMap) -> Result<AuthorizedPrincipal, AppError> {
        IamService::new(self.state.clone())
            .authenticate(headers)
            .await
    }
}

/// 清理失败只记录可重试句柄，不泄露 DEK 或图片内容。
async fn discard_avatar(operation_id: uuid::Uuid) {
    if StorageExecutorService::delete_user_avatar(operation_id)
        .await
        .is_err()
    {
        tracing::warn!(
            error_kind = "avatar_cleanup",
            operation_id = %operation_id,
            "头像对象清理失败，需重试该句柄"
        );
    }
}

/// 规范化自助用户名：长度 3–20、仅 ASCII 词字符；拒绝空白和控制字符，不做大小写折叠。
fn validate_username(value: &str) -> Result<String, AppError> {
    let normalized = value.trim();
    let length = normalized.chars().count();
    if normalized.is_empty()
        || normalized != value
        || !(MIN_USERNAME_CHARS..=MAX_USERNAME_CHARS).contains(&length)
        || !normalized
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return Err(AppError::BadRequest("invalid username".to_string()));
    }
    Ok(normalized.to_string())
}

/// 校验收到的可选邮箱：只有 `null` 表示清空，否则要求 `<local>@<domain>` 且 domain 含点。
///
/// Contract:
/// - 严格原始匹配：要求 `raw == raw.trim()`，任何首尾空白（含全空白串与空串）一律 400 拒绝。
///   这样就与前端 `isValidEmail`（`^[^\s@]+@[^\s@][^\s.@]*\.[^\s@]+$`）逐字一致，
///   不会出现"前端拒绝、后端静默 trim 后接受"的契约分歧。
/// - 邮箱内部出现空白、控制字符或 `<` `>` 同样拒绝。
pub(crate) fn validate_email(value: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let normalized = raw.trim();
    if normalized != raw || normalized.is_empty() {
        return Err(AppError::BadRequest("invalid email".to_string()));
    }
    if normalized.len() > MAX_EMAIL_BYTES
        || normalized
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '<' | '>'))
    {
        return Err(AppError::BadRequest("invalid email".to_string()));
    }
    let mut parts = normalized.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(AppError::BadRequest("invalid email".to_string()));
    };
    let local_valid = !local.is_empty() && !local.starts_with('.') && !local.ends_with('.');
    let domain_valid = domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..");
    if !local_valid || !domain_valid {
        return Err(AppError::BadRequest("invalid email".to_string()));
    }
    Ok(Some(normalized.to_string()))
}

/// 校验收到的可选手机号：只有 `null` 表示清空，否则要求 11 位 `1[3-9]xxxxxxxxx`（与前端一致）。
///
/// Contract:
/// - 与 `validate_email` 同一口径：严格原始匹配，首尾空白与空串一律 400 拒绝。
pub(crate) fn validate_phone(value: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let normalized = raw.trim();
    if normalized != raw || normalized.is_empty() {
        return Err(AppError::BadRequest("invalid phone".to_string()));
    }
    if normalized.len() > MAX_PHONE_BYTES {
        return Err(AppError::BadRequest("invalid phone".to_string()));
    }
    let bytes = normalized.as_bytes();
    let valid = bytes.len() == 11
        && bytes[0] == b'1'
        && (b'3'..=b'9').contains(&bytes[1])
        && bytes.iter().all(u8::is_ascii_digit);
    if !valid {
        return Err(AppError::BadRequest("invalid phone".to_string()));
    }
    Ok(Some(normalized.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames_follow_the_frontend_contract() {
        assert_eq!(validate_username("operator_1").unwrap(), "operator_1");
        // 前后空白、过短、过长、非词字符与 Unicode 一律拒绝
        let long_username = "a".repeat(21);
        for invalid in [
            " operator",
            "operator ",
            "ab",
            long_username.as_str(),
            "运维",
        ] {
            assert!(
                validate_username(invalid).is_err(),
                "{invalid:?} 必须被拒绝"
            );
        }
    }

    #[test]
    fn emails_are_bounded_and_shaped() {
        assert_eq!(
            validate_email(Some("ops@example.com")).unwrap().as_deref(),
            Some("ops@example.com")
        );
        // 只有 `None`（JSON null）表示清空联系邮箱：空串与全空白串按 B 方案一律拒绝，
        // 与前端 `isValidEmail` 必填判定保持一致。
        assert_eq!(validate_email(None).unwrap(), None);
        for invalid in [
            "no-at-sign",
            "a@b",
            "a@.com",
            "a@b..com",
            "@example.com",
            // 严格原始匹配：首尾空白必须拒绝，不得静默 trim 后接受。
            "a@example.com ",
            " a@example.com",
            "a b@example.com",
            "<script>@example.com",
            // 空串与全空白串不再是"清空"，而是非法输入。
            "",
            "   ",
        ] {
            assert!(
                validate_email(Some(invalid)).is_err(),
                "{invalid:?} 必须被拒绝"
            );
        }
        let long_email = format!("{}@example.com", "a".repeat(250));
        assert!(validate_email(Some(long_email.as_str())).is_err());
    }

    #[test]
    fn phones_accept_only_cn_mobile_shape() {
        assert_eq!(
            validate_phone(Some("13800138000")).unwrap().as_deref(),
            Some("13800138000")
        );
        // 与邮箱同一口径：只有 `None` 清空，空串与全空白串按非法输入拒绝。
        assert_eq!(validate_phone(None).unwrap(), None);
        for invalid in [
            "1380013800",
            "138001380000",
            "12800138000",
            "1380013800a",
            " 13800138000",
            "13800138000 ",
            "",
            "   ",
        ] {
            assert!(
                validate_phone(Some(invalid)).is_err(),
                "{invalid:?} 必须被拒绝"
            );
        }
    }
}
