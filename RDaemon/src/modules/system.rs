use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Extension, Multipart, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use crate::domain::iam::AuthorizedPrincipal;
use crate::domain::system::{
    ConnectionTargetPolicyView, PanelAccessWhitelistView, RuntimeUiSettingsView,
    SaveConnectionTargetPolicyRequest, SavePanelAccessWhitelistRequest,
    SaveSystemCustomizationRequest, SystemCustomizationView,
};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::input::normalize_required_single_line;
use crate::security::jwe::JwePublicKeyView;
use crate::service::auth::AuthService;
use crate::service::system::SystemService;
use crate::state::AppState;

/// JSON body limit for the settings write endpoints. The whitelist raw text is the largest field
/// and is bounded well below this in the service layer.
const SETTINGS_JSON_BODY_LIMIT_BYTES: usize = 64 * 1024;

/// Authenticated system routes, mounted under `/system`. Merges the settings endpoints with the
/// existing audit-log routes so both share the single `/system` nest.
///
/// `logo_max_bytes` 是计入 multipart 开销后的请求限额。文件内容另按部署配置校验。
pub fn routes(logo_max_bytes: usize) -> Router<AppState> {
    let settings = Router::new()
        .route(
            "/settings/database-connections",
            get(get_database_policy).post(save_database_policy),
        )
        .route(
            "/settings/device-probe-policy",
            get(get_device_probe_policy).post(save_device_probe_policy),
        )
        .route(
            "/settings/connection-target-policy",
            get(get_connection_target_policy).post(save_connection_target_policy),
        )
        .route(
            "/settings/panel-access-whitelist",
            get(get_panel_whitelist).post(save_panel_whitelist),
        )
        .route(
            "/settings/customization",
            get(get_customization).post(save_customization),
        )
        .layer(DefaultBodyLimit::max(SETTINGS_JSON_BODY_LIMIT_BYTES))
        .route(
            "/settings/database-connections/drivers",
            get(list_database_drivers)
                .post(import_database_driver)
                .layer(DefaultBodyLimit::max(7 * 1024 * 1024)),
        )
        .route(
            "/settings/customization/logo",
            post(upload_logo).layer(DefaultBodyLimit::max(logo_max_bytes)),
        );

    Router::new().merge(settings).merge(super::audit::routes())
}

/// Public system routes, mounted under `/public`. Serve the pre-login runtime UI settings and the
/// current site logo without authentication.
pub fn public_routes() -> Router<AppState> {
    Router::new()
        .route("/jwe-key", get(jwe_key))
        .route("/runtime-ui-settings", get(runtime_ui_settings))
        .route("/assets/logo", get(serve_logo))
}

async fn jwe_key(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<JwePublicKeyView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        state.jwe_request_protector.public_key_view()?,
    )))
}

async fn get_panel_whitelist(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<PanelAccessWhitelistView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SystemService::new(state).get_panel_whitelist().await?,
    )))
}

pub(super) async fn get_device_probe_policy(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<crate::device_probe::ProbePolicy>>, AppError> {
    Ok(Json(ApiResponse::ok(
        crate::service::device_probe::load_policy(&state).await?,
    )))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SaveDeviceProbePolicy {
    tcp: bool,
    http: bool,
    arp: bool,
    udp: bool,
    syn: bool,
    op_token: String,
}

async fn save_device_probe_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<SaveDeviceProbePolicy>,
) -> Result<Json<ApiResponse<crate::device_probe::ProbePolicy>>, AppError> {
    if !principal.bootstrap_admin {
        return Err(AppError::Forbidden("administrator required".into()));
    }
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &payload.op_token,
            crate::security::op_token_scope::SYSTEM_SETTINGS_WRITE,
        )
        .await?;
    let policy = crate::device_probe::ProbePolicy {
        tcp: payload.tcp,
        http: payload.http,
        arp: payload.arp,
        udp: payload.udp,
        syn: payload.syn,
    };
    let repository =
        crate::repository::system::SystemRepository::new(state.data_access.database().clone());
    let mut transaction = repository.begin().await?;
    let serialized = serde_json::to_string(&policy).map_err(AppError::internal_from)?;
    repository
        .upsert_setting_in_transaction(
            &mut transaction,
            &crate::repository::system::SettingWriteValues {
                setting_key: crate::service::device_probe::POLICY_KEY,
                setting_value: &serialized,
                updated_by_user_id: &principal.user_id,
                updated_by_username: &principal.username,
                now_epoch_millis: crate::time::now_epoch_millis(),
            },
        )
        .await?;
    crate::service::audit::AuditService::new(state)
        .record_iam_mutation_in_transaction(
            &mut transaction,
            &principal,
            "system.settings.device_probe_policy.saved",
            "设备探测协议策略已更新",
            "device-probe-policy",
            &policy,
        )
        .await?;
    transaction.commit().await?;
    Ok(Json(ApiResponse::ok(policy)))
}

async fn get_connection_target_policy(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<ConnectionTargetPolicyView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SystemService::new(state)
            .get_connection_target_policy()
            .await?,
    )))
}

async fn save_connection_target_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<SaveConnectionTargetPolicyRequest>,
) -> Result<Json<ApiResponse<ConnectionTargetPolicyView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SystemService::new(state)
            .save_connection_target_policy(&headers, &principal, payload)
            .await?,
    )))
}

async fn save_panel_whitelist(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<SavePanelAccessWhitelistRequest>,
) -> Result<Json<ApiResponse<PanelAccessWhitelistView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SystemService::new(state)
            .save_panel_whitelist(&headers, &principal, payload)
            .await?,
    )))
}

async fn get_customization(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<SystemCustomizationView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SystemService::new(state).get_customization().await?,
    )))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SaveLayoutOnly {
    layout: crate::domain::system::LayoutPolicy,
    op_token: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SaveIdleTimeoutOnly {
    session_idle_timeout_seconds: u64,
    op_token: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SaveLoginCaptcha {
    login_captcha_enabled: bool,
    op_token: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SavePasswordPolicy {
    password_policy: crate::password_policy::PasswordPolicy,
    op_token: String,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum CustomizationChange {
    Watermark(SaveWatermark),
    Password(SavePasswordPolicy),
    Site(crate::domain::system::SiteSettings),
    LoginCaptcha(SaveLoginCaptcha),
    Layout(SaveLayoutOnly),
    IdleTimeout(SaveIdleTimeoutOnly),
    Brand(crate::domain::system::SaveBrandSettings),
    Full(SaveSystemCustomizationRequest),
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SaveWatermark {
    watermark_enabled: bool,
    remote_watermark_enabled: bool,
    op_token: String,
}

async fn save_customization(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<CustomizationChange>,
) -> Result<Json<ApiResponse<SystemCustomizationView>>, AppError> {
    use crate::domain::system::PlatformSettingChange;
    let service = SystemService::new(state);
    let view = match payload {
        CustomizationChange::Watermark(change) => {
            service
                .save_single_setting(
                    &headers,
                    &principal,
                    PlatformSettingChange::Watermark(
                        change.watermark_enabled,
                        change.remote_watermark_enabled,
                    ),
                    &change.op_token,
                )
                .await?
        }
        CustomizationChange::Password(change) => {
            service
                .save_single_setting(
                    &headers,
                    &principal,
                    PlatformSettingChange::Password(change.password_policy),
                    &change.op_token,
                )
                .await?
        }
        CustomizationChange::Site(change) => {
            service
                .save_site_settings(&headers, &principal, change)
                .await?
        }
        CustomizationChange::LoginCaptcha(change) => {
            service
                .save_single_setting(
                    &headers,
                    &principal,
                    PlatformSettingChange::LoginCaptcha(change.login_captcha_enabled),
                    &change.op_token,
                )
                .await?
        }
        CustomizationChange::Layout(change) => {
            service
                .save_single_setting(
                    &headers,
                    &principal,
                    PlatformSettingChange::Layout(change.layout),
                    &change.op_token,
                )
                .await?
        }
        CustomizationChange::IdleTimeout(change) => {
            service
                .save_single_setting(
                    &headers,
                    &principal,
                    PlatformSettingChange::SessionIdleTimeout(change.session_idle_timeout_seconds),
                    &change.op_token,
                )
                .await?
        }
        CustomizationChange::Brand(change) => {
            service
                .save_brand_settings(&headers, &principal, change, None, None)
                .await?
        }
        CustomizationChange::Full(change) => {
            service
                .save_customization(&headers, &principal, change)
                .await?
        }
    };
    Ok(Json(ApiResponse::ok(view)))
}

/// Stable error for a malformed or unreadable multipart field.
///
/// Contract:
/// - Returns the same generic message for every multipart read failure, so the response never
///   reveals which field or byte range failed.
/// - Kept as a named helper so the read call sites stay short enough for `cargo fmt` to keep the
///   `bytes().await.map_err(..)` chain on a single line.
/// - Complexity: O(1).
fn invalid_upload() -> AppError {
    AppError::BadRequest("invalid multipart upload".to_string())
}

async fn upload_logo(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<ApiResponse<SystemCustomizationView>>, AppError> {
    // 先消费一次性票据，再读取文件。拒绝重复或未知字段。
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut consumed = false;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| AppError::BadRequest("invalid multipart upload".to_string()))?
    {
        match field.name() {
            Some("op_token") if !consumed => {
                let raw = field
                    .text()
                    .await
                    .map_err(|_| AppError::BadRequest("failed to read op token".to_string()))?;
                let token = normalize_required_single_line(raw.trim(), "op token", 512)?;
                AuthService::new(state.clone())
                    .consume_op_token(
                        &headers,
                        &token,
                        crate::security::op_token_scope::SYSTEM_SETTINGS_WRITE,
                    )
                    .await?;
                consumed = true;
            }
            Some("file") if consumed && file_bytes.is_none() => {
                let data = field.bytes().await.map_err(|_| invalid_upload())?;
                file_bytes = Some(data.to_vec());
            }
            _ => return Err(invalid_upload()),
        }
    }

    let bytes = file_bytes
        .ok_or_else(|| AppError::BadRequest("missing file field in upload".to_string()))?;
    if !consumed {
        return Err(AppError::BadRequest(
            "missing op token field in upload".to_string(),
        ));
    }

    Ok(Json(ApiResponse::ok(
        SystemService::new(state)
            .save_logo(&principal, bytes)
            .await?,
    )))
}

async fn runtime_ui_settings(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<RuntimeUiSettingsView>>, AppError> {
    let value = crate::service::read_models::Model::Site
        .read(&state)
        .await?;
    Ok(Json(ApiResponse::ok(
        serde_json::from_value(value).map_err(AppError::internal_from)?,
    )))
}

async fn serve_logo(State(state): State<AppState>) -> Result<Response, AppError> {
    match SystemService::new(state).load_logo().await? {
        Some(logo) => Ok((
            StatusCode::OK,
            [(header::CONTENT_TYPE, logo.mime_type)],
            Body::from(logo.bytes),
        )
            .into_response()),
        None => Err(AppError::NotFound("logo is not set".to_string())),
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SaveDatabasePolicy {
    policy: crate::database_catalog::DatabasePolicy,
    op_token: String,
}

async fn get_database_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
) -> Result<Json<ApiResponse<crate::database_catalog::DatabasePolicy>>, AppError> {
    if !principal.bootstrap_admin {
        return Err(AppError::Forbidden("administrator required".into()));
    }
    Ok(Json(ApiResponse::ok(
        crate::database_catalog::policy(&state).await?,
    )))
}

async fn save_database_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<SaveDatabasePolicy>,
) -> Result<Json<ApiResponse<crate::database_catalog::DatabasePolicy>>, AppError> {
    if !principal.bootstrap_admin {
        return Err(AppError::Forbidden("administrator required".into()));
    }
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &payload.op_token,
            crate::security::op_token_scope::SYSTEM_SETTINGS_WRITE,
        )
        .await?;
    let policy = payload.policy;
    if !policy.valid() {
        return Err(AppError::BadRequest("数据库连接策略超出允许范围".into()));
    }
    let repository =
        crate::repository::system::SystemRepository::new(state.data_access.database().clone());
    let mut transaction = repository.begin().await?;
    let serialized = serde_json::to_string(&policy).map_err(AppError::internal_from)?;
    repository
        .upsert_setting_in_transaction(
            &mut transaction,
            &crate::repository::system::SettingWriteValues {
                setting_key: crate::database_catalog::POLICY_KEY,
                setting_value: &serialized,
                updated_by_user_id: &principal.user_id,
                updated_by_username: &principal.username,
                now_epoch_millis: crate::time::now_epoch_millis(),
            },
        )
        .await?;
    crate::service::audit::AuditService::new(state)
        .record_iam_mutation_in_transaction(
            &mut transaction,
            &principal,
            "system.settings.database_connections.saved",
            "数据库连接策略已更新",
            "database-connections",
            &policy,
        )
        .await?;
    transaction.commit().await?;
    Ok(Json(ApiResponse::ok(policy)))
}

async fn list_database_drivers(
    Extension(principal): Extension<AuthorizedPrincipal>,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    if !principal.bootstrap_admin {
        return Err(AppError::Forbidden("administrator required".into()));
    }
    Ok(Json(ApiResponse::ok(
        crate::database_catalog::driver_inventory(),
    )))
}

async fn import_database_driver(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    if !principal.bootstrap_admin {
        return Err(AppError::Forbidden("administrator required".into()));
    }
    let token = multipart
        .next_field()
        .await
        .map_err(|_| invalid_upload())?
        .ok_or_else(invalid_upload)?;
    if token.name() != Some("op_token") {
        return Err(invalid_upload());
    }
    let raw = token.text().await.map_err(|_| invalid_upload())?;
    let token = normalize_required_single_line(raw.trim(), "op token", 512)?;
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &token,
            crate::security::op_token_scope::SYSTEM_SETTINGS_WRITE,
        )
        .await?;
    let file = multipart
        .next_field()
        .await
        .map_err(|_| invalid_upload())?
        .ok_or_else(invalid_upload)?;
    if file.name() != Some("file") {
        return Err(invalid_upload());
    }
    let data = file.bytes().await.map_err(|_| invalid_upload())?;
    if multipart
        .next_field()
        .await
        .map_err(|_| invalid_upload())?
        .is_some()
    {
        return Err(invalid_upload());
    }
    let family =
        tokio::task::spawn_blocking(move || crate::database_catalog::install_driver(&data))
            .await
            .map_err(AppError::internal_from)??;
    let mut tx = state.data_access.database().begin().await?;
    crate::service::audit::AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            &principal,
            "system.settings.database_driver.imported",
            "管理员已离线导入数据库驱动",
            family,
            &serde_json::json!({"driver":family}),
        )
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(
        crate::database_catalog::driver_inventory(),
    )))
}
