mod business_consent;
mod device_diagnosis;
mod diagnosis_report;
mod emergency_review;
pub(crate) use diagnosis_report::spawn_nodata_reconciliation;

use axum::extract::{DefaultBodyLimit, Multipart};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router, extract::State};

use crate::domain::user_center::{
    ChangePasswordRequest, UpdateUserCenterInfoRequest, UploadAvatarView, UserCenterInfoView,
    UserCenterMutationView,
};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::op_token_scope::USER_CENTER_PROFILE_UPDATE;
use crate::service::auth::AuthService;
use crate::service::user_center::UserCenterService;
use crate::state::AppState;

/// 用户中心自助路由（挂在 `/api/v1/user-center`）。
///
/// 包括资料、密码、头像及本人代办同意的签发、列表与撤销。身份由已认证会话提供。
pub fn routes(avatar_body_limit: usize) -> Router<AppState> {
    Router::new()
        .route(
            "/device-diagnoses",
            axum::routing::get(device_diagnosis::list).post(device_diagnosis::issue),
        )
        .route(
            "/device-diagnoses/{id}/status",
            axum::routing::get(device_diagnosis::read),
        )
        .route(
            "/device-diagnoses/{id}/report",
            axum::routing::get(diagnosis_report::read).post(diagnosis_report::propose),
        )
        .route(
            "/device-diagnoses/{id}/report/approve",
            axum::routing::post(diagnosis_report::approve),
        )
        .route(
            "/device-diagnoses/{id}/report/execute",
            axum::routing::post(diagnosis_report::execute),
        )
        .route(
            "/device-diagnoses/{id}/close",
            axum::routing::post(device_diagnosis::close),
        )
        .route(
            "/emergency-reviews",
            axum::routing::get(emergency_review::list),
        )
        .route(
            "/emergency-reviews/{id}/finding",
            axum::routing::post(emergency_review::record),
        )
        .route(
            "/business-consents",
            axum::routing::get(business_consent::list).post(business_consent::issue),
        )
        .route(
            "/business-consents/{id}/withdraw",
            axum::routing::post(business_consent::withdraw),
        )
        .route(
            "/business-consents/received",
            axum::routing::get(business_consent::received),
        )
        .route(
            "/business-consents/{id}/accept",
            axum::routing::post(business_consent::accept),
        )
        .route(
            "/business-consents/{id}/leave",
            axum::routing::post(business_consent::leave),
        )
        .route("/info", axum::routing::get(info).post(update_info))
        .route("/change-password", axum::routing::post(change_password))
        .route("/upload-avatar", axum::routing::post(upload_avatar))
        .route("/avatar", axum::routing::get(read_avatar))
        // 文件上限额外加 multipart 开销，业务层只按实际文件字节执行 1.2 MiB 限制。
        .layer(DefaultBodyLimit::max(avatar_body_limit))
}

async fn info(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ApiResponse<UserCenterInfoView>>, AppError> {
    let service = UserCenterService::new(state);
    Ok(Json(ApiResponse::ok(service.info(&headers).await?)))
}

async fn update_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<UpdateUserCenterInfoRequest>,
) -> Result<Json<ApiResponse<UserCenterMutationView>>, AppError> {
    let service = UserCenterService::new(state);
    Ok(Json(ApiResponse::ok(
        service.update_info(&headers, request).await?,
    )))
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ChangePasswordRequest>,
) -> Result<Json<ApiResponse<UserCenterMutationView>>, AppError> {
    let service = UserCenterService::new(state);
    Ok(Json(ApiResponse::ok(
        service.change_password(&headers, request).await?,
    )))
}

/// 上传当前用户头像（`POST /api/v1/user-center/upload-avatar`，UPG-01 方案 A）。
///
/// Contract:
/// - multipart 字段 `op_token`（scope `user-center.profile.update`）与 `file`；
/// - **恰好消费一次** op-token：读到即消费，并用 `consumed` 防止重复；
/// - 不对字段顺序作假设（并发的两端谁先到都能消费）。
async fn upload_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<ApiResponse<UploadAvatarView>>, AppError> {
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
                let token = raw.trim();
                if token.is_empty() || token.len() > 512 {
                    return Err(AppError::BadRequest("invalid op token".to_string()));
                }
                AuthService::new(state.clone())
                    .consume_op_token(&headers, token, USER_CENTER_PROFILE_UPDATE)
                    .await?;
                consumed = true;
            }
            Some("file") if file_bytes.is_none() => {
                let data = field
                    .bytes()
                    .await
                    .map_err(|_| AppError::BadRequest("invalid avatar upload".to_string()))?;
                file_bytes = Some(data.to_vec());
            }
            _ => return Err(AppError::BadRequest("头像上传包含重复或未知字段".into())),
        }
    }
    let bytes = file_bytes
        .ok_or_else(|| AppError::BadRequest("missing file field in upload".to_string()))?;
    if !consumed {
        return Err(AppError::BadRequest(
            "missing op token field in upload".to_string(),
        ));
    }
    let service = UserCenterService::new(state);
    Ok(Json(ApiResponse::ok(
        service.upload_avatar(&headers, bytes).await?,
    )))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AvatarVersion {
    v: Option<uuid::Uuid>,
}

/// 读取当前用户头像字节（`GET /api/v1/user-center/avatar`）。
///
/// 只允许读**自己**的头像：身份完全来自会话，不接受任何用户 id 参数。
async fn read_avatar(
    axum::extract::Query(version): axum::extract::Query<AvatarVersion>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let service = UserCenterService::new(state);
    let (mime, bytes) = service.read_avatar(&headers, version.v).await?;
    Ok(([(axum::http::header::CONTENT_TYPE, mime)], bytes).into_response())
}
