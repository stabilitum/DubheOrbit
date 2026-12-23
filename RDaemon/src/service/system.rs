use base64::Engine;
use serde::Serialize;

use axum::http::HeaderMap;

use crate::domain::iam::AuthorizedPrincipal;
use crate::domain::system::{
    ConnectionTargetPolicyView, PanelAccessWhitelistView, RuntimeUiSettingsView,
    SETTINGS_SOURCE_DATABASE, SETTINGS_SOURCE_DEFAULT, SaveBrandSettings,
    SaveConnectionTargetPolicyRequest, SavePanelAccessWhitelistRequest,
    SaveSystemCustomizationRequest, SystemCustomizationView,
};
use crate::error::AppError;
use crate::repository::system::{SettingRecord, SettingWriteValues, SystemRepository};
use crate::security::connection_target::ConnectionTargetPolicy;
use crate::service::audit::AuditService;
use crate::service::storage_executor::StorageExecutorService;
use crate::state::AppState;
use crate::time::now_epoch_millis;

use std::collections::HashMap;

// ---- Persisted setting keys (single source of truth) -----------------------------------------
// Grouped by responsibility: panel access control, brand/appearance, and security policy. Each
// customization field is stored as its own key so a partial write never clobbers unrelated state.
const KEY_PANEL_WHITELIST: &str = "panel.access.whitelist";
const KEY_CONNECTION_TARGET_POLICY: &str = "remote.connection.target_policy";
const KEY_PASSWORD_POLICY: &str = "auth.password.policy";
const KEY_LOGIN_CAPTCHA: &str = "auth.login.captcha_enabled";
const KEY_LAYOUT: &str = "customization.layout";
const KEY_SITE_NAME: &str = "customization.site_name";
const KEY_SITE_DESCRIPTION: &str = "customization.site_description";
const KEY_SITE_COPYRIGHT: &str = "customization.site_copyright";
const KEY_SITE_FAVICON: &str = "customization.site_favicon";
const KEY_SITE_LOGO_URL: &str = "customization.site_logo_url";
const KEY_ICP_TEXT: &str = "customization.icp_text";
const KEY_WATERMARK_ENABLED: &str = "customization.watermark_enabled";
const KEY_REMOTE_WATERMARK_ENABLED: &str = "customization.remote_watermark_enabled";
const KEY_ANTI_DEBUG_ENABLED: &str = "customization.anti_debug_enabled";
const KEY_SESSION_IDLE_TIMEOUT: &str = "session.idle_timeout_seconds";
/// Internal keys holding the stored logo metadata; none are surfaced in a settings view.
const KEY_SITE_LOGO_MIME: &str = "customization.site_logo_mime";
const KEY_SITE_LOGO_OPERATION_ID: &str = "customization.site_logo_operation_id";
const KEY_SITE_LOGO_WRAPPED_DEK: &str = "customization.site_logo_wrapped_dek";

/// All customization-related keys, loaded together so one view reflects a consistent snapshot.
const CUSTOMIZATION_KEYS: &[&str] = &[
    KEY_PASSWORD_POLICY,
    KEY_LOGIN_CAPTCHA,
    KEY_LAYOUT,
    KEY_SITE_NAME,
    KEY_SITE_LOGO_URL,
    KEY_SITE_DESCRIPTION,
    KEY_SITE_COPYRIGHT,
    KEY_SITE_FAVICON,
    KEY_ICP_TEXT,
    KEY_WATERMARK_ENABLED,
    KEY_REMOTE_WATERMARK_ENABLED,
    KEY_ANTI_DEBUG_ENABLED,
    KEY_SESSION_IDLE_TIMEOUT,
];

// ---- Validation bounds ------------------------------------------------------------------------
const MAX_SITE_NAME_BYTES: usize = 128;
const MAX_ICP_TEXT_BYTES: usize = 256;
const MAX_WHITELIST_RAW_BYTES: usize = 16 * 1024;
const MAX_WHITELIST_ENTRIES: usize = 500;
const MAX_WHITELIST_ENTRY_BYTES: usize = 253;
/// Idle timeout accepted range (seconds), matching the frontend form validation [60, 604800].
const MIN_SESSION_IDLE_TIMEOUT_SECONDS: u64 = 60;
const MAX_SESSION_IDLE_TIMEOUT_SECONDS: u64 = 604_800;

// ---- Audit event metadata ---------------------------------------------------------------------
const WHITELIST_SAVED_EVENT: &str = "system.settings.panel_whitelist.saved";
const CUSTOMIZATION_SAVED_EVENT: &str = "system.settings.customization.saved";
const LOGO_UPLOADED_EVENT: &str = "system.settings.customization.logo_uploaded";
const WHITELIST_SAVED_SUMMARY: &str = "panel access whitelist updated";
const CUSTOMIZATION_SAVED_SUMMARY: &str = "system customization updated";
const LOGO_UPLOADED_SUMMARY: &str = "system logo uploaded";
const SETTINGS_RESOURCE: &str = "system.settings";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WhitelistSavedDetail {
    entry_count: usize,
    pattern_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CustomizationSavedDetail<'a> {
    site_name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    anti_debug_enabled: Option<bool>,
    watermark_enabled: bool,
    remote_watermark_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_idle_timeout_seconds: Option<u64>,
    icp_text_length: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogoUploadedDetail<'a> {
    mime_type: &'a str,
    byte_length: usize,
}

/// Validated logo bytes ready for storage: the sniffed MIME type and the raw content.
pub struct ValidatedLogo {
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct SystemService {
    state: AppState,
    repository: SystemRepository,
}

impl SystemService {
    pub fn new(state: AppState) -> Self {
        let repository = SystemRepository::new(state.data_access.database().clone());
        Self { state, repository }
    }

    // ---- Reads --------------------------------------------------------------------------------

    /// 读取当前试连策略。仅未保存时使用配置默认值；数据库错误或非法持久值不得回退放行。
    pub async fn get_connection_target_policy(
        &self,
    ) -> Result<ConnectionTargetPolicyView, AppError> {
        let settings = self
            .repository
            .load_settings(&[KEY_CONNECTION_TARGET_POLICY])
            .await?;
        let record = settings.get(KEY_CONNECTION_TARGET_POLICY);
        let policy = match record {
            Some(record) => serde_json::from_str::<ConnectionTargetPolicy>(&record.setting_value)
                .map_err(AppError::internal_from)?,
            None => ConnectionTargetPolicy {
                allow_cidrs: self
                    .state
                    .config
                    .plugins
                    .base_connection
                    .test_target_allow_cidrs
                    .clone(),
                deny_cidrs: Vec::new(),
            },
        }
        .validated()?;
        Ok(ConnectionTargetPolicyView {
            policy,
            updated_at: record.map_or(0, |record| record.updated_at),
            source: if record.is_some() {
                SETTINGS_SOURCE_DATABASE
            } else {
                SETTINGS_SOURCE_DEFAULT
            }
            .to_string(),
            updated_by_username: record
                .and_then(|record| record.updated_by_username.clone())
                .unwrap_or_default(),
        })
    }

    /// 保存允许和拒绝网段，并在同一事务记录操作者与条目数量；不修改现有会话。
    /// 需要 `system.settings.write`，非法 CIDR/过多条目返回 400，数据库失败整体回滚。
    pub async fn save_connection_target_policy(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: SaveConnectionTargetPolicyRequest,
    ) -> Result<ConnectionTargetPolicyView, AppError> {
        let op_token = crate::security::input::normalize_required_single_line(
            request.op_token.as_deref().unwrap_or_default(),
            "op token",
            512,
        )?;
        crate::service::auth::AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::SYSTEM_SETTINGS_WRITE,
            )
            .await?;
        let policy = ConnectionTargetPolicy {
            allow_cidrs: request.allow_cidrs,
            deny_cidrs: request.deny_cidrs,
        }
        .validated()?;
        let serialized = serde_json::to_string(&policy).map_err(AppError::internal_from)?;
        let now = now_epoch_millis();
        let mut transaction = self.repository.begin().await?;
        self.repository
            .upsert_setting_in_transaction(
                &mut transaction,
                &SettingWriteValues {
                    setting_key: KEY_CONNECTION_TARGET_POLICY,
                    setting_value: &serialized,
                    updated_by_user_id: &principal.user_id,
                    updated_by_username: &principal.username,
                    now_epoch_millis: now,
                },
            )
            .await?;
        AuditService::new(self.state.clone()).record_iam_mutation_in_transaction(
            &mut transaction, principal, "system.settings.connection_target_policy.saved",
            "远程测试连接目标策略已更新", SETTINGS_RESOURCE,
            &serde_json::json!({ "allowCount": policy.allow_cidrs.len(), "denyCount": policy.deny_cidrs.len() }),
        ).await?;
        transaction.commit().await?;
        Ok(ConnectionTargetPolicyView {
            policy,
            updated_at: now,
            source: SETTINGS_SOURCE_DATABASE.to_string(),
            updated_by_username: principal.username.clone(),
        })
    }

    /// Returns the panel access whitelist view, falling back to an empty default when unset.
    pub async fn get_panel_whitelist(&self) -> Result<PanelAccessWhitelistView, AppError> {
        let settings = self
            .repository
            .load_settings(&[KEY_PANEL_WHITELIST])
            .await?;
        Ok(build_whitelist_view(settings.get(KEY_PANEL_WHITELIST)))
    }

    /// Returns the full system customization view, falling back to built-in/config defaults for
    /// any key that has never been written.
    pub async fn get_customization(&self) -> Result<SystemCustomizationView, AppError> {
        let settings = self.repository.load_settings(CUSTOMIZATION_KEYS).await?;
        self.build_customization_view(&settings)
    }

    /// Returns the unauthenticated runtime UI projection consumed before login.
    pub async fn get_runtime_ui_settings(&self) -> Result<RuntimeUiSettingsView, AppError> {
        let view = self.get_customization().await?;
        Ok(RuntimeUiSettingsView {
            layout: view.layout,
            site_description: view.site_description,
            site_copyright: view.site_copyright,
            site_favicon: view.site_favicon,
            site_name: view.site_name,
            site_logo_url: view.site_logo_url,
            anti_debug_enabled: view.anti_debug_enabled,
            icp_text: view.icp_text,
            session_idle_timeout_seconds: view.session_idle_timeout_seconds,
            watermark_enabled: view.watermark_enabled,
            remote_watermark_enabled: view.remote_watermark_enabled,
        })
    }

    /// 登录挑战签发和提交分别读取该开关，缺少记录时沿用部署配置，损坏的记录强制验证。
    pub(crate) async fn login_captcha_enabled(&self) -> Result<bool, AppError> {
        let settings = self.repository.load_settings(&[KEY_LOGIN_CAPTCHA]).await?;
        Ok(self.resolve_login_captcha(&settings))
    }

    fn default_password_policy(&self) -> crate::password_policy::PasswordPolicy {
        let config = &self.state.config.backend.auth.login;
        crate::password_policy::PasswordPolicy {
            lock_count: config.max_failed_attempts.clamp(1, 100),
            lock_minutes: config.lock_seconds.div_ceil(60).clamp(1, 1440) as u32,
            ..Default::default()
        }
    }

    fn resolve_password_policy(
        &self,
        row: Option<&SettingRecord>,
    ) -> Result<crate::password_policy::PasswordPolicy, AppError> {
        let Some(row) = row else {
            return Ok(self.default_password_policy());
        };
        let policy: crate::password_policy::PasswordPolicy =
            serde_json::from_str(&row.setting_value).map_err(AppError::internal_from)?;
        if !policy.valid() {
            return Err(AppError::Internal);
        }
        Ok(policy)
    }

    pub(crate) async fn configured_login_policy(
        &self,
    ) -> Result<Option<crate::password_policy::PasswordPolicy>, AppError> {
        let rows = self
            .repository
            .load_settings(&[KEY_PASSWORD_POLICY])
            .await?;
        rows.get(KEY_PASSWORD_POLICY)
            .map(|row| self.resolve_password_policy(Some(row)))
            .transpose()
    }

    pub(crate) async fn password_policy(
        &self,
    ) -> Result<crate::password_policy::PasswordPolicy, AppError> {
        let rows = self
            .repository
            .load_settings(&[KEY_PASSWORD_POLICY])
            .await?;
        self.resolve_password_policy(rows.get(KEY_PASSWORD_POLICY))
    }

    pub(crate) async fn password_policy_in_transaction(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<crate::password_policy::PasswordPolicy, AppError> {
        sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))")
            .bind(KEY_PASSWORD_POLICY)
            .execute(&mut **tx)
            .await?;
        let rows = self
            .repository
            .load_settings_in_transaction(tx, &[KEY_PASSWORD_POLICY])
            .await?;
        self.resolve_password_policy(rows.get(KEY_PASSWORD_POLICY))
    }

    fn resolve_login_captcha(&self, settings: &HashMap<String, SettingRecord>) -> bool {
        settings
            .get(KEY_LOGIN_CAPTCHA)
            .map_or(self.state.config.backend.auth.captcha.enabled, |row| {
                row.setting_value != "false"
            })
    }

    /// Returns the effective idle-timeout (seconds): the persisted value when present and valid,
    /// otherwise the static config default. This is the shared source of truth consumed by the
    /// session heartbeat / refresh / login expiry computation.
    pub async fn effective_session_idle_timeout_seconds(&self) -> Result<u64, AppError> {
        let settings = self
            .repository
            .load_settings(&[KEY_SESSION_IDLE_TIMEOUT])
            .await?;
        Ok(self.resolve_idle_timeout(settings.get(KEY_SESSION_IDLE_TIMEOUT)))
    }

    // ---- Writes -------------------------------------------------------------------------------

    /// Persists the panel access whitelist.
    ///
    /// Contract:
    /// - Validates and normalizes `raw_text` into entries and effective origin patterns before any
    ///   write.
    /// - **Consumes** a single-use op-token (scope `system.settings.write`) before touching user
    ///   content, matching the API catalog's `op_token` marker.
    /// - Persists the raw text and records a sanitized audit event in one transaction.
    /// - Complexity: O(n) parse over the raw text plus one primary-key upsert.
    pub async fn save_panel_whitelist(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: SavePanelAccessWhitelistRequest,
    ) -> Result<PanelAccessWhitelistView, AppError> {
        let op_token = crate::security::input::normalize_required_single_line(
            request.op_token.as_deref().unwrap_or_default(),
            "op token",
            512,
        )?;
        crate::service::auth::AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::SYSTEM_SETTINGS_WRITE,
            )
            .await?;
        let parsed = parse_whitelist(&request.raw_text)?;
        let now = now_epoch_millis();

        let mut transaction = self.repository.begin().await?;
        self.repository
            .upsert_setting_in_transaction(
                &mut transaction,
                &SettingWriteValues {
                    setting_key: KEY_PANEL_WHITELIST,
                    setting_value: &parsed.raw_text,
                    updated_by_user_id: &principal.user_id,
                    updated_by_username: &principal.username,
                    now_epoch_millis: now,
                },
            )
            .await?;
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                WHITELIST_SAVED_EVENT,
                WHITELIST_SAVED_SUMMARY,
                SETTINGS_RESOURCE,
                &WhitelistSavedDetail {
                    entry_count: parsed.entries.len(),
                    pattern_count: parsed.effective_origin_patterns.len(),
                },
            )
            .await?;
        transaction.commit().await?;

        Ok(PanelAccessWhitelistView {
            entries: parsed.entries,
            raw_text: parsed.raw_text,
            effective_origin_patterns: parsed.effective_origin_patterns,
            updated_at: now,
            source: SETTINGS_SOURCE_DATABASE.to_string(),
            updated_by_username: principal.username.clone(),
        })
    }

    /// 仅平台管理员凭一次性票据修改指定项；设置和审计在同一事务提交，其他面板不受影响。
    pub async fn save_single_setting(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        change: crate::domain::system::PlatformSettingChange,
        token: &str,
    ) -> Result<SystemCustomizationView, AppError> {
        use crate::domain::system::PlatformSettingChange;
        if !principal.bootstrap_admin || principal.tenant_id.is_some() {
            return Err(AppError::Forbidden("全局设置仅平台管理员可修改".into()));
        }
        let mut writes = Vec::new();
        let (key, value, event, summary, detail) = match change {
            PlatformSettingChange::Watermark(panel, remote) => {
                writes.push((KEY_REMOTE_WATERMARK_ENABLED, bool_to_setting(remote)));
                (
                    KEY_WATERMARK_ENABLED,
                    bool_to_setting(panel),
                    "system.settings.watermark.saved",
                    "水印设置已更新",
                    serde_json::json!({ "watermarkEnabled": panel, "remoteWatermarkEnabled": remote }),
                )
            }
            PlatformSettingChange::Password(policy) => {
                if !policy.valid() {
                    return Err(AppError::BadRequest("密码策略超出允许范围".into()));
                }
                let detail = serde_json::to_value(policy).map_err(AppError::internal_from)?;
                (
                    KEY_PASSWORD_POLICY,
                    detail.to_string(),
                    "system.settings.password.saved",
                    "密码安全策略已更新",
                    detail,
                )
            }
            PlatformSettingChange::LoginCaptcha(enabled) => (
                KEY_LOGIN_CAPTCHA,
                enabled.to_string(),
                "system.settings.login_captcha.saved",
                "登录验证码策略已更新",
                serde_json::json!({ "loginCaptchaEnabled": enabled }),
            ),
            PlatformSettingChange::Layout(layout) => {
                if !layout.valid() {
                    return Err(AppError::BadRequest(
                        "灰色模式日期规则无效或超过 64 条".into(),
                    ));
                }
                let detail = serde_json::to_value(layout).map_err(AppError::internal_from)?;
                (
                    KEY_LAYOUT,
                    detail.to_string(),
                    "system.settings.layout.saved",
                    "全局布局已更新",
                    detail,
                )
            }
            PlatformSettingChange::SessionIdleTimeout(seconds) => (
                KEY_SESSION_IDLE_TIMEOUT,
                validate_idle_timeout(seconds)?.to_string(),
                "system.settings.session.saved",
                "会话空闲超时已更新",
                serde_json::json!({ "sessionIdleTimeoutSeconds": seconds }),
            ),
        };
        let token = crate::security::input::normalize_required_single_line(token, "op token", 512)?;
        crate::service::auth::AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &token,
                crate::security::op_token_scope::SYSTEM_SETTINGS_WRITE,
            )
            .await?;
        let mut tx = self.repository.begin().await?;
        if key == KEY_PASSWORD_POLICY {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
                .bind(KEY_PASSWORD_POLICY)
                .execute(&mut *tx)
                .await?;
        }
        writes.push((key, value));
        let now = now_epoch_millis();
        for (key, value) in writes {
            self.repository
                .upsert_setting_in_transaction(
                    &mut tx,
                    &SettingWriteValues {
                        setting_key: key,
                        setting_value: &value,
                        updated_by_user_id: &principal.user_id,
                        updated_by_username: &principal.username,
                        now_epoch_millis: now,
                    },
                )
                .await?;
        }
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut tx,
                principal,
                event,
                summary,
                SETTINGS_RESOURCE,
                &detail,
            )
            .await?;
        tx.commit().await?;
        self.get_customization().await
    }

    /// Persists system customization (excluding the logo, which has its own upload endpoint).
    ///
    /// Contract:
    /// - Validates/normalizes every field before writing.
    /// - **Consumes** a single-use op-token (scope `system.settings.write`) before touching user
    ///   content, matching the API catalog's `op_token` marker.
    /// - Writes all customization keys and a sanitized audit event in one transaction, so a partial
    ///   update can never leave the settings inconsistent.
    /// - Complexity: O(1) fixed-key upserts.
    pub async fn save_customization(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: SaveSystemCustomizationRequest,
    ) -> Result<SystemCustomizationView, AppError> {
        self.save_brand_settings(
            headers,
            principal,
            SaveBrandSettings {
                site_name: request.site_name,
                icp_text: request.icp_text,
                watermark_enabled: request.watermark_enabled,
                remote_watermark_enabled: request.remote_watermark_enabled,
                op_token: request.op_token.unwrap_or_default(),
            },
            Some((
                request.anti_debug_enabled,
                request.session_idle_timeout_seconds,
            )),
            request.layout,
        )
        .await
    }

    /// 原子更新网站文字和图标，平台管理员须持有当前会话的一次性设置票据。
    pub(crate) async fn save_site_settings(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: crate::domain::system::SiteSettings,
    ) -> Result<SystemCustomizationView, AppError> {
        if !principal.bootstrap_admin || principal.tenant_id.is_some() {
            return Err(AppError::Forbidden("网站配置仅平台管理员可修改".into()));
        }
        let name = normalize_site_name(&request.site_name)?;
        let icp = normalize_icp_text(&request.icp_text)?;
        let copyright = crate::security::input::normalize_required_single_line(
            &request.site_copyright,
            "版权声明",
            256,
        )?;
        let description = request.site_description.trim();
        if description.is_empty()
            || description.len() > 1024
            || description
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\r')
        {
            return Err(AppError::BadRequest("系统描述无效".into()));
        }
        validate_site_icon(&request.site_favicon)?;
        crate::service::auth::AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &request.op_token,
                crate::security::op_token_scope::SYSTEM_SETTINGS_WRITE,
            )
            .await?;
        let mut tx = self.repository.begin().await?;
        let mut writes = vec![
            (KEY_SITE_NAME, name.as_str()),
            (KEY_ICP_TEXT, icp.as_str()),
            (KEY_SITE_COPYRIGHT, copyright.as_str()),
            (KEY_SITE_DESCRIPTION, description),
            (KEY_SITE_FAVICON, request.site_favicon.as_str()),
        ];
        if request.reset_logo {
            self.repository
                .lock_site_logo_in_transaction(&mut tx)
                .await?;
            writes.push((KEY_SITE_LOGO_URL, ""));
        }
        let now = now_epoch_millis();
        for (key, value) in writes {
            self.repository
                .upsert_setting_in_transaction(
                    &mut tx,
                    &SettingWriteValues {
                        setting_key: key,
                        setting_value: value,
                        updated_by_user_id: &principal.user_id,
                        updated_by_username: &principal.username,
                        now_epoch_millis: now,
                    },
                )
                .await?;
        }
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut tx,
                principal,
                "system.settings.site.saved",
                "网站基础配置已更新",
                SETTINGS_RESOURCE,
                &serde_json::json!({"resetLogo":request.reset_logo}),
            )
            .await?;
        tx.commit().await?;
        self.get_customization().await
    }

    /// 站点表单只更新标识和水印；旧版完整表单可以在同一事务中附带安全或布局设置。
    pub async fn save_brand_settings(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: SaveBrandSettings,
        security: Option<(bool, u64)>,
        layout: Option<crate::domain::system::LayoutPolicy>,
    ) -> Result<SystemCustomizationView, AppError> {
        if !principal.bootstrap_admin || principal.tenant_id.is_some() {
            return Err(AppError::Forbidden("站点设置仅平台管理员可修改".into()));
        }
        let op_token = crate::security::input::normalize_required_single_line(
            &request.op_token,
            "op token",
            512,
        )?;
        crate::service::auth::AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::SYSTEM_SETTINGS_WRITE,
            )
            .await?;
        let site_name = normalize_site_name(&request.site_name)?;
        let icp_text = normalize_icp_text(&request.icp_text)?;
        let idle_timeout = security
            .map(|(_, timeout)| validate_idle_timeout(timeout))
            .transpose()?;
        let now = now_epoch_millis();

        let mut writes = vec![
            (KEY_SITE_NAME, site_name.clone()),
            (KEY_ICP_TEXT, icp_text.clone()),
            (
                KEY_WATERMARK_ENABLED,
                bool_to_setting(request.watermark_enabled),
            ),
            (
                KEY_REMOTE_WATERMARK_ENABLED,
                bool_to_setting(request.remote_watermark_enabled),
            ),
        ];

        if let Some((anti_debug, _)) = security {
            writes.push((KEY_ANTI_DEBUG_ENABLED, bool_to_setting(anti_debug)));
        }
        if let Some(timeout) = idle_timeout {
            writes.push((KEY_SESSION_IDLE_TIMEOUT, timeout.to_string()));
        }
        if let Some(layout) = layout {
            if !layout.valid() {
                return Err(AppError::BadRequest(
                    "灰色模式日期规则无效或超过 64 条".to_string(),
                ));
            }
            writes.push((
                KEY_LAYOUT,
                serde_json::to_string(&layout).map_err(AppError::internal_from)?,
            ));
        }
        let mut transaction = self.repository.begin().await?;
        for (key, value) in &writes {
            self.repository
                .upsert_setting_in_transaction(
                    &mut transaction,
                    &SettingWriteValues {
                        setting_key: key,
                        setting_value: value,
                        updated_by_user_id: &principal.user_id,
                        updated_by_username: &principal.username,
                        now_epoch_millis: now,
                    },
                )
                .await?;
        }
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                CUSTOMIZATION_SAVED_EVENT,
                CUSTOMIZATION_SAVED_SUMMARY,
                SETTINGS_RESOURCE,
                &CustomizationSavedDetail {
                    site_name: &site_name,
                    anti_debug_enabled: security.map(|(enabled, _)| enabled),
                    watermark_enabled: request.watermark_enabled,
                    remote_watermark_enabled: request.remote_watermark_enabled,
                    session_idle_timeout_seconds: idle_timeout,
                    icp_text_length: icp_text.len(),
                },
            )
            .await?;
        transaction.commit().await?;

        // Re-read the persisted logo URL so the response reflects any previously uploaded logo.
        let settings = self.repository.load_settings(CUSTOMIZATION_KEYS).await?;
        self.build_customization_view(&settings)
    }

    /// 校验、存储并记录 Logo 上传，返回刷新后的系统自定义视图。
    ///
    /// 副作用：按内容嗅探校验，不信任客户端 Content-Type 或文件名；将密文字节存储委托给
    /// StorageExecutor，再在同一事务中保存公开 URL、MIME、operation id、Wrapped DEK 与脱敏审计。
    /// 事务级业务锁串行化并发上传；旧对象仅在新元数据提交后删除，元数据失败不会使当前 Logo 消失。
    ///
    /// 契约：
    /// - 拒绝空内容、超过 `backend.uploads.logo.maxBytes` 的内容和白名单外的嗅探类型。
    /// - 复杂度为 O(n) 加密分块写入与 O(1) 固定键更新，其中 n 为 Logo 字节数。
    pub async fn save_logo(
        &self,
        principal: &AuthorizedPrincipal,
        bytes: Vec<u8>,
    ) -> Result<SystemCustomizationView, AppError> {
        if !principal.bootstrap_admin || principal.tenant_id.is_some() {
            return Err(AppError::Forbidden("站点标识仅平台管理员可修改".into()));
        }
        let validated = self.validate_logo_bytes(bytes)?;
        let byte_length = validated.bytes.len();
        let mut transaction = self.repository.begin().await?;
        if let Err(error) = self
            .repository
            .lock_site_logo_in_transaction(&mut transaction)
            .await
        {
            let _ = transaction.rollback().await;
            return Err(error);
        }
        let old_settings = match self
            .repository
            .load_settings_in_transaction(&mut transaction, &[KEY_SITE_LOGO_OPERATION_ID])
            .await
        {
            Ok(settings) => settings,
            Err(error) => {
                let _ = transaction.rollback().await;
                return Err(error);
            }
        };
        let old_operation_id = old_settings
            .get(KEY_SITE_LOGO_OPERATION_ID)
            .and_then(|record| uuid::Uuid::parse_str(&record.setting_value).ok());
        let stored = match StorageExecutorService::store_site_logo(&validated.bytes).await {
            Ok(stored) => stored,
            Err(error) => {
                let _ = transaction.rollback().await;
                return Err(error);
            }
        };
        let dek_base64 = base64::engine::general_purpose::STANDARD.encode(stored.dek);
        let wrapped_dek = match self.state.credential_cipher.encrypt(&dek_base64) {
            Ok(value) => value,
            Err(error) => {
                let _ = StorageExecutorService::delete_site_logo(stored.operation_id).await;
                return Err(AppError::from(error));
            }
        };

        // A cache-busting query keeps the frontend `<img>` from serving a stale cached logo.
        let now = now_epoch_millis();
        let public_url = format!(
            "{}?v={now}",
            self.state.config.backend.uploads.logo.public_base_url
        );
        let operation_id = stored.operation_id.to_string();
        for (key, value) in [
            (KEY_SITE_LOGO_URL, public_url.as_str()),
            (KEY_SITE_LOGO_MIME, validated.mime_type.as_str()),
            (KEY_SITE_LOGO_OPERATION_ID, operation_id.as_str()),
            (KEY_SITE_LOGO_WRAPPED_DEK, wrapped_dek.as_str()),
        ] {
            if let Err(error) = self
                .repository
                .upsert_setting_in_transaction(
                    &mut transaction,
                    &SettingWriteValues {
                        setting_key: key,
                        setting_value: value,
                        updated_by_user_id: &principal.user_id,
                        updated_by_username: &principal.username,
                        now_epoch_millis: now,
                    },
                )
                .await
            {
                let _ = transaction.rollback().await;
                let _ = StorageExecutorService::delete_site_logo(stored.operation_id).await;
                return Err(error);
            }
        }
        if let Err(error) = AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                LOGO_UPLOADED_EVENT,
                LOGO_UPLOADED_SUMMARY,
                SETTINGS_RESOURCE,
                &LogoUploadedDetail {
                    mime_type: &validated.mime_type,
                    byte_length,
                },
            )
            .await
        {
            let _ = transaction.rollback().await;
            let _ = StorageExecutorService::delete_site_logo(stored.operation_id).await;
            return Err(error);
        }
        if let Err(error) = transaction.commit().await {
            let _ = StorageExecutorService::delete_site_logo(stored.operation_id).await;
            return Err(error.into());
        }
        if let Some(old_operation_id) = old_operation_id
            && old_operation_id != stored.operation_id
            && let Err(error) = StorageExecutorService::delete_site_logo(old_operation_id).await
        {
            tracing::warn!(
                error_kind = "site_logo_cleanup",
                "旧站点 LOGO 密文清理失败：{error}"
            );
        }

        let settings = self.repository.load_settings(CUSTOMIZATION_KEYS).await?;
        self.build_customization_view(&settings)
    }

    /// 读取公开 Logo 端点所需的字节与 MIME；未上传时返回 `None`，且不产生写操作。
    pub async fn load_logo(&self) -> Result<Option<ValidatedLogo>, AppError> {
        let settings = self
            .repository
            .load_settings(&[
                KEY_SITE_LOGO_URL,
                KEY_SITE_LOGO_MIME,
                KEY_SITE_LOGO_OPERATION_ID,
                KEY_SITE_LOGO_WRAPPED_DEK,
            ])
            .await?;
        if settings
            .get(KEY_SITE_LOGO_URL)
            .is_some_and(|record| record.setting_value.is_empty())
        {
            return Ok(None);
        }
        let Some(operation_id) = settings
            .get(KEY_SITE_LOGO_OPERATION_ID)
            .and_then(|record| uuid::Uuid::parse_str(&record.setting_value).ok())
        else {
            return Ok(None);
        };
        let Some(wrapped_dek) = settings.get(KEY_SITE_LOGO_WRAPPED_DEK) else {
            return Ok(None);
        };
        let dek_base64 = self
            .state
            .credential_cipher
            .decrypt(&wrapped_dek.setting_value)
            .map_err(AppError::from)?;
        let dek = base64::engine::general_purpose::STANDARD
            .decode(dek_base64)
            .map_err(AppError::internal_from)?;
        let dek: [u8; 32] = dek.try_into().map_err(|bytes: Vec<u8>| {
            AppError::internal_from(format!("unexpected DEK length {}", bytes.len()))
        })?;
        let bytes = StorageExecutorService::read_site_logo(operation_id, &dek).await?;
        let mime_type = settings
            .get(KEY_SITE_LOGO_MIME)
            .map(|record| record.setting_value.clone())
            // Fall back to sniffing if the MIME setting is somehow missing.
            .or_else(|| sniff_image_mime(&bytes).map(str::to_string))
            .unwrap_or_else(|| "application/octet-stream".to_string());
        Ok(Some(ValidatedLogo { mime_type, bytes }))
    }

    /// Validates uploaded logo bytes against the configured policy by content sniffing.
    fn validate_logo_bytes(&self, bytes: Vec<u8>) -> Result<ValidatedLogo, AppError> {
        let policy = &self.state.config.backend.uploads.logo;
        if bytes.is_empty() {
            return Err(AppError::BadRequest("logo file is empty".to_string()));
        }
        if bytes.len() > policy.max_bytes {
            return Err(AppError::BadRequest("logo file is too large".to_string()));
        }
        let mime_type = sniff_image_mime(&bytes)
            .ok_or_else(|| AppError::BadRequest("unsupported logo file type".to_string()))?;
        if !policy
            .allowed_mime_types
            .iter()
            .any(|allowed| allowed == mime_type)
        {
            return Err(AppError::BadRequest(
                "unsupported logo file type".to_string(),
            ));
        }
        Ok(ValidatedLogo {
            mime_type: mime_type.to_string(),
            bytes,
        })
    }

    // ---- View builders ------------------------------------------------------------------------

    fn build_customization_view(
        &self,
        settings: &HashMap<String, SettingRecord>,
    ) -> Result<SystemCustomizationView, AppError> {
        let has_any = CUSTOMIZATION_KEYS
            .iter()
            .any(|key| settings.contains_key(*key));
        let source = if has_any {
            SETTINGS_SOURCE_DATABASE
        } else {
            SETTINGS_SOURCE_DEFAULT
        };
        let (updated_at, updated_by_username) = latest_provenance(settings, CUSTOMIZATION_KEYS);

        let site_name = settings
            .get(KEY_SITE_NAME)
            .map(|record| record.setting_value.clone())
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| self.state.config.app.title.clone());
        let site_logo_url = settings
            .get(KEY_SITE_LOGO_URL)
            .map(|record| record.setting_value.clone())
            .unwrap_or_default();
        let icp_text = settings
            .get(KEY_ICP_TEXT)
            .map(|record| record.setting_value.clone())
            .unwrap_or_default();
        let watermark_enabled = settings
            .get(KEY_WATERMARK_ENABLED)
            .map(|record| setting_to_bool(&record.setting_value))
            .unwrap_or(true);
        let anti_debug_enabled = settings
            .get(KEY_ANTI_DEBUG_ENABLED)
            .map(|record| setting_to_bool(&record.setting_value))
            .unwrap_or(false);
        let session_idle_timeout_seconds =
            self.resolve_idle_timeout(settings.get(KEY_SESSION_IDLE_TIMEOUT));

        Ok(SystemCustomizationView {
            password_policy: self.resolve_password_policy(settings.get(KEY_PASSWORD_POLICY))?,
            default_password_policy: self.default_password_policy(),
            default_site_name: self.state.config.app.title.clone(),
            site_description: settings
                .get(KEY_SITE_DESCRIPTION)
                .map(|v| v.setting_value.clone())
                .unwrap_or_else(|| "ADMS 设备管理系统".into()),
            site_copyright: settings
                .get(KEY_SITE_COPYRIGHT)
                .map(|v| v.setting_value.clone())
                .unwrap_or_else(|| self.state.config.app.title.clone()),
            site_favicon: settings
                .get(KEY_SITE_FAVICON)
                .map(|v| v.setting_value.clone())
                .unwrap_or_default(),
            login_captcha_enabled: self.resolve_login_captcha(settings),
            default_login_captcha_enabled: self.state.config.backend.auth.captcha.enabled,
            logo_max_bytes: self.state.config.backend.uploads.logo.max_bytes,
            logo_allowed_mime_types: self
                .state
                .config
                .backend
                .uploads
                .logo
                .allowed_mime_types
                .clone(),
            layout: settings
                .get(KEY_LAYOUT)
                .and_then(|r| serde_json::from_str(&r.setting_value).ok())
                .unwrap_or_default(),
            site_name,
            site_logo_url,
            anti_debug_enabled,
            icp_text,
            session_idle_timeout_seconds,
            watermark_enabled,
            remote_watermark_enabled: settings
                .get(KEY_REMOTE_WATERMARK_ENABLED)
                .map(|record| setting_to_bool(&record.setting_value))
                .unwrap_or(true),
            updated_at,
            source: source.to_string(),
            updated_by_username,
        })
    }

    /// Resolves the effective idle timeout: a persisted value wins only when it parses within the
    /// accepted range; otherwise the static config default is used.
    fn resolve_idle_timeout(&self, record: Option<&SettingRecord>) -> u64 {
        record
            .and_then(|record| record.setting_value.parse::<u64>().ok())
            .filter(|value| {
                (MIN_SESSION_IDLE_TIMEOUT_SECONDS..=MAX_SESSION_IDLE_TIMEOUT_SECONDS)
                    .contains(value)
            })
            .unwrap_or(
                self.state
                    .config
                    .backend
                    .session
                    .session_idle_timeout_seconds,
            )
    }
}

/// Parsed panel whitelist: the canonical raw text plus derived entries and origin patterns.
#[derive(Debug)]
struct ParsedWhitelist {
    raw_text: String,
    entries: Vec<String>,
    effective_origin_patterns: Vec<String>,
}

/// Builds the whitelist view from an optional persisted record, applying defaults when unset.
fn build_whitelist_view(record: Option<&SettingRecord>) -> PanelAccessWhitelistView {
    match record {
        Some(record) => {
            // A stored value has already been validated on write; re-derive so the view is always
            // consistent even if the derivation rules change between versions.
            let parsed =
                parse_whitelist(&record.setting_value).unwrap_or_else(|_| ParsedWhitelist {
                    raw_text: record.setting_value.clone(),
                    entries: Vec::new(),
                    effective_origin_patterns: Vec::new(),
                });
            PanelAccessWhitelistView {
                entries: parsed.entries,
                raw_text: parsed.raw_text,
                effective_origin_patterns: parsed.effective_origin_patterns,
                updated_at: record.updated_at,
                source: SETTINGS_SOURCE_DATABASE.to_string(),
                updated_by_username: record.updated_by_username.clone().unwrap_or_default(),
            }
        }
        None => PanelAccessWhitelistView {
            entries: Vec::new(),
            raw_text: String::new(),
            effective_origin_patterns: Vec::new(),
            updated_at: 0,
            source: SETTINGS_SOURCE_DEFAULT.to_string(),
            updated_by_username: String::new(),
        },
    }
}

/// Returns the most recent (updated_at, updated_by_username) across the given keys, so a merged
/// view reports the latest writer. Empty when no key is present.
fn latest_provenance(settings: &HashMap<String, SettingRecord>, keys: &[&str]) -> (i64, String) {
    keys.iter()
        .filter_map(|key| settings.get(*key))
        .max_by_key(|record| record.updated_at)
        .map(|record| {
            (
                record.updated_at,
                record.updated_by_username.clone().unwrap_or_default(),
            )
        })
        .unwrap_or((0, String::new()))
}

/// Parses and validates the panel whitelist raw text into entries and effective origin patterns.
///
/// Derivation rules (documented contract):
/// - Split on newlines; trim each line; drop blank lines and `#`-prefixed comment lines.
/// - De-duplicate entries preserving first-seen order.
/// - For each entry, derive origin pattern(s):
///   - `scheme://host[:port]` → kept as-is (path/query/fragment rejected).
///   - bare `host[:port]` (incl. `*.` wildcard host) → expanded to both `http://` and `https://`.
/// - Reject entries containing whitespace/control/markup, over-length entries, or more than
///   `MAX_WHITELIST_ENTRIES` entries.
/// - Complexity: O(n) over the raw text.
fn parse_whitelist(raw_text: &str) -> Result<ParsedWhitelist, AppError> {
    if raw_text.len() > MAX_WHITELIST_RAW_BYTES {
        return Err(AppError::BadRequest(
            "whitelist text is too long".to_string(),
        ));
    }

    let mut entries: Vec<String> = Vec::new();
    let mut seen_entries = std::collections::HashSet::new();
    let mut patterns: Vec<String> = Vec::new();
    let mut seen_patterns = std::collections::HashSet::new();

    for line in raw_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.len() > MAX_WHITELIST_ENTRY_BYTES
            || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
            || trimmed.contains('<')
            || trimmed.contains('>')
        {
            return Err(AppError::BadRequest(
                "whitelist entry contains invalid characters".to_string(),
            ));
        }
        if entries.len() >= MAX_WHITELIST_ENTRIES {
            return Err(AppError::BadRequest(
                "too many whitelist entries".to_string(),
            ));
        }
        if seen_entries.insert(trimmed.to_string()) {
            entries.push(trimmed.to_string());
            for pattern in derive_origin_patterns(trimmed)? {
                if seen_patterns.insert(pattern.clone()) {
                    patterns.push(pattern);
                }
            }
        }
    }

    // Rebuild canonical raw text from the accepted entries so stored/echoed text is normalized.
    let raw_text = entries.join("\n");
    Ok(ParsedWhitelist {
        raw_text,
        entries,
        effective_origin_patterns: patterns,
    })
}

/// Derives one or more origin patterns from a single validated whitelist entry.
fn derive_origin_patterns(entry: &str) -> Result<Vec<String>, AppError> {
    let invalid = || AppError::BadRequest("invalid whitelist entry".to_string());
    if entry.contains('/') && !entry.contains("://") {
        crate::security::connection_target::Cidr::parse(entry).map_err(|_| invalid())?;
        return Ok(Vec::new());
    }
    if entry.parse::<std::net::IpAddr>().is_ok() {
        return Ok(Vec::new());
    }

    // Explicit scheme: keep the origin, reject anything past the authority.
    if let Some(rest) = entry
        .strip_prefix("http://")
        .map(|authority| ("http", authority))
        .or_else(|| entry.strip_prefix("https://").map(|a| ("https", a)))
    {
        let (scheme, authority) = rest;
        validate_authority(authority)?;
        return Ok(vec![format!("{scheme}://{authority}")]);
    }

    // Reject any other scheme with an authority (e.g. `ftp://host`). Scheme-only inputs without
    // `//` (e.g. `javascript:alert(1)`) fall through and are rejected by authority/port validation.
    if entry.contains("://") {
        return Err(invalid());
    }

    // Bare host[:port] (including `*.host` wildcard). Expand to http + https.
    validate_authority(entry)?;
    Ok(vec![format!("http://{entry}"), format!("https://{entry}")])
}

/// Validates an authority (`host` or `host:port`, optional leading `*.` wildcard label). Rejects
/// paths, credentials, and empty hosts.
fn validate_authority(authority: &str) -> Result<(), AppError> {
    let invalid = || AppError::BadRequest("invalid whitelist entry".to_string());
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return Err(invalid());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.is_empty() {
        return Err(invalid());
    }
    // Allow a single leading `*.` wildcard label; the remaining host must be a plain label chain.
    let host_body = host.strip_prefix("*.").unwrap_or(host);
    if host_body.is_empty()
        || host_body.starts_with('.')
        || host_body.ends_with('.')
        || host_body.contains('*')
        || !host_body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
    {
        return Err(invalid());
    }
    if let Some(port) = port {
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            return Err(invalid());
        }
        if port.parse::<u16>().is_err() {
            return Err(invalid());
        }
    }
    Ok(())
}

fn normalize_site_name(value: &str) -> Result<String, AppError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SITE_NAME_BYTES
        || trimmed
            .chars()
            .any(|c| c.is_control() || c == '<' || c == '>')
    {
        return Err(AppError::BadRequest("invalid site name".to_string()));
    }
    Ok(trimmed.to_string())
}

fn validate_site_icon(value: &str) -> Result<(), AppError> {
    if value.is_empty() {
        return Ok(());
    }
    let invalid =
        || AppError::BadRequest("网站图标须为 32 KiB 以内的 PNG、JPEG、WebP 或 ICO".into());
    let (prefix, encoded) = value.split_once(",").ok_or_else(invalid)?;
    if encoded.len() > 43_692 {
        return Err(invalid());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| invalid())?;
    let mime = sniff_image_mime(&bytes);
    let ok = match prefix {
        "data:image/png;base64" => mime == Some("image/png"),
        "data:image/jpeg;base64" => mime == Some("image/jpeg"),
        "data:image/webp;base64" => mime == Some("image/webp"),
        "data:image/x-icon;base64" | "data:image/vnd.microsoft.icon;base64" => {
            bytes.len() >= 22 && bytes.starts_with(&[0, 0, 1, 0])
        }
        _ => false,
    };
    if ok && bytes.len() <= 32 * 1024 {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn normalize_icp_text(value: &str) -> Result<String, AppError> {
    let trimmed = value.trim();
    if trimmed.len() > MAX_ICP_TEXT_BYTES
        || trimmed
            .chars()
            .any(|c| c.is_control() || c == '<' || c == '>')
    {
        return Err(AppError::BadRequest("invalid ICP text".to_string()));
    }
    Ok(trimmed.to_string())
}

fn validate_idle_timeout(value: u64) -> Result<u64, AppError> {
    if !(MIN_SESSION_IDLE_TIMEOUT_SECONDS..=MAX_SESSION_IDLE_TIMEOUT_SECONDS).contains(&value) {
        return Err(AppError::BadRequest(
            "session idle timeout is out of range".to_string(),
        ));
    }
    Ok(value)
}

fn bool_to_setting(value: bool) -> String {
    if value { "true" } else { "false" }.to_string()
}

fn setting_to_bool(value: &str) -> bool {
    value.eq_ignore_ascii_case("true") || value == "1"
}

/// Sniffs a supported image MIME type from magic bytes. Returns `None` for anything unrecognized.
/// SVG is intentionally unsupported (text-based, script-in-image XSS risk).
///
/// `pub(crate)`：站点 LOGO（本模块）与用户头像（`service::user_center`）共用同一份内容嗅探，
/// 避免两处各写一套导致白名单漂移。
pub(crate) fn sniff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    const PNG: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    if bytes.starts_with(PNG) {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    // WEBP: "RIFF"????"WEBP"
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_derives_origin_patterns() {
        let raw = "example.com\n# comment\n\nhttps://app.example.com:8443\n*.cdn.example.com\nexample.com\n";
        let parsed = parse_whitelist(raw).expect("valid whitelist");
        assert_eq!(
            parsed.entries,
            vec![
                "example.com".to_string(),
                "https://app.example.com:8443".to_string(),
                "*.cdn.example.com".to_string(),
            ]
        );
        assert_eq!(
            parsed.effective_origin_patterns,
            vec![
                "http://example.com".to_string(),
                "https://example.com".to_string(),
                "https://app.example.com:8443".to_string(),
                "http://*.cdn.example.com".to_string(),
                "https://*.cdn.example.com".to_string(),
            ]
        );
        // Canonical raw text is rebuilt from de-duplicated entries.
        assert_eq!(
            parsed.raw_text,
            "example.com\nhttps://app.example.com:8443\n*.cdn.example.com"
        );
    }

    #[test]
    fn rejects_entry_with_path() {
        let sources = parse_whitelist("192.0.2.0/24\n198.51.100.1").unwrap();
        assert_eq!(sources.entries.len(), 2);
        assert!(sources.effective_origin_patterns.is_empty());
        assert!(parse_whitelist("192.0.2.0/33").is_err());
        let error = parse_whitelist("example.com/admin").expect_err("path must be rejected");
        assert!(matches!(error, AppError::BadRequest(_)));
    }

    #[test]
    fn rejects_foreign_scheme() {
        assert!(parse_whitelist("ftp://example.com").is_err());
        assert!(parse_whitelist("javascript:alert(1)").is_err());
    }

    #[test]
    fn rejects_invalid_port() {
        assert!(parse_whitelist("example.com:70000").is_err());
        assert!(parse_whitelist("example.com:abc").is_err());
    }

    #[test]
    fn rejects_double_wildcard() {
        assert!(parse_whitelist("*.*.example.com").is_err());
    }

    #[test]
    fn accepts_ipv4_with_port() {
        let parsed = parse_whitelist("192.168.1.10:8080").expect("ip:port valid");
        assert_eq!(
            parsed.effective_origin_patterns,
            vec![
                "http://192.168.1.10:8080".to_string(),
                "https://192.168.1.10:8080".to_string(),
            ]
        );
    }

    #[test]
    fn validate_idle_timeout_enforces_range() {
        assert!(validate_idle_timeout(59).is_err());
        assert!(validate_idle_timeout(604_801).is_err());
        assert_eq!(validate_idle_timeout(1800).unwrap(), 1800);
    }

    #[test]
    fn sniffs_supported_image_types() {
        assert_eq!(
            sniff_image_mime(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00]),
            Some("image/png")
        );
        assert_eq!(
            sniff_image_mime(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some("image/jpeg")
        );
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        webp.extend_from_slice(b"WEBP");
        assert_eq!(sniff_image_mime(&webp), Some("image/webp"));
        assert_eq!(sniff_image_mime(b"<svg></svg>"), None);
        assert_eq!(sniff_image_mime(&[0x00, 0x01, 0x02]), None);
    }

    #[test]
    fn normalize_site_name_rejects_markup_and_empty() {
        assert!(normalize_site_name("  ").is_err());
        assert!(normalize_site_name("<script>").is_err());
        assert_eq!(
            normalize_site_name("  ADMS 控制台 ").unwrap(),
            "ADMS 控制台"
        );
    }
}
