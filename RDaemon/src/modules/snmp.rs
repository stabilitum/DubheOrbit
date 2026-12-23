use axum::extract::{DefaultBodyLimit, Extension, Multipart, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};

use crate::domain::iam::AuthorizedPrincipal;
use crate::domain::snmp::{
    SnmpConfigSaveRequest, SnmpConfigView, SnmpOidLibraryImportRequest, SnmpOidLibraryParseView,
    SnmpOidLibraryView, SnmpProbeRequest, SnmpPushRequest, SnmpPushResultView, SnmpRunnerTestView,
    SnmpTestResultView,
};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::input::normalize_required_single_line;
use crate::service::auth::AuthService;
use crate::service::snmp::SnmpService;
use crate::service::snmp_oid_import::{MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES};
use crate::state::AppState;

const SNMP_JSON_BODY_LIMIT_BYTES: usize = 512 * 1024;
const SNMP_IMPORT_BODY_LIMIT_BYTES: usize = MAX_TOTAL_BYTES + (MAX_FILES * 1024);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/config", get(get_config).post(save_config))
        .route("/test", post(test_config))
        .route("/runner-test", post(runner_test))
        .route("/push", post(push_config))
        .route("/oid-libraries", get(oid_libraries))
        .route("/oid-libraries/import", post(import_oid_library))
        .route("/oid-libraries/parse", post(parse_oid_library))
        .layer(DefaultBodyLimit::max(SNMP_JSON_BODY_LIMIT_BYTES))
        .layer(DefaultBodyLimit::max(SNMP_IMPORT_BODY_LIMIT_BYTES))
}

async fn get_config(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<SnmpConfigView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SnmpService::new(state).config().await?,
    )))
}

async fn save_config(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<SnmpConfigSaveRequest>,
) -> Result<Json<ApiResponse<SnmpConfigView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SnmpService::new(state)
            .save_config(&headers, &principal, payload)
            .await?,
    )))
}

async fn test_config(
    State(state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
    Json(payload): Json<SnmpProbeRequest>,
) -> Result<Json<ApiResponse<SnmpTestResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SnmpService::new(state).probe(payload).await?,
    )))
}

/// Runner test probes the SNMP-Watcher worker over its control socket (health + status).
async fn runner_test(
    State(state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
) -> Result<Json<ApiResponse<SnmpRunnerTestView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SnmpService::new(state).runner_test().await,
    )))
}

/// 根据已保存的配置提交候选快照；仅在执行器确认目标修订后激活。
///
/// 二次授权在此消费（scope `snmp.config.write`）：`SnmpService::push_config()` 另有内部
/// 调用者（设备批量动作），其授权已在各自入口处理，故不在服务层重复消费。
async fn push_config(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<SnmpPushRequest>,
) -> Result<Json<ApiResponse<SnmpPushResultView>>, AppError> {
    let op_token = normalize_required_single_line(
        payload.op_token.as_deref().unwrap_or_default(),
        "op token",
        512,
    )?;
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &op_token,
            crate::security::op_token_scope::SNMP_CONFIG_WRITE,
        )
        .await?;
    let result = SnmpService::new(state).push_config().await?;
    tracing::info!(user_id = %principal.user_id, revision = %result.desired_revision, status = %result.status, "平台下发 SNMP 采集配置");
    Ok(Json(ApiResponse::ok(result)))
}

async fn oid_libraries(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<SnmpOidLibraryView>>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SnmpService::new(state).oid_library_list().await?,
    )))
}

async fn import_oid_library(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<SnmpOidLibraryImportRequest>,
) -> Result<Json<ApiResponse<SnmpOidLibraryView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SnmpService::new(state)
            .import_oid_library(&headers, &principal, payload)
            .await?,
    )))
}

async fn parse_oid_library(
    State(_state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
    mut multipart: Multipart,
) -> Result<Json<ApiResponse<SnmpOidLibraryParseView>>, AppError> {
    let mut files = Vec::new();
    let mut format = "auto".to_string();
    let mut module = None;
    let mut include_non_pollable = false;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| AppError::BadRequest("invalid_oid_library_file".to_string()))?
    {
        match field.name() {
            Some("file") => {
                if files.len() >= MAX_FILES {
                    return Err(AppError::BadRequest(
                        "oid_library_limit_exceeded".to_string(),
                    ));
                }
                let name = field.file_name().unwrap_or("upload.txt").to_string();
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|_| AppError::BadRequest("invalid_oid_library_file".to_string()))?;
                if bytes.len() > MAX_FILE_BYTES {
                    return Err(AppError::BadRequest("oid_file_too_large".to_string()));
                }
                files.push((name, bytes.to_vec()));
            }
            Some("format") => {
                format = field
                    .text()
                    .await
                    .map_err(|_| AppError::BadRequest("invalid_oid_library_file".to_string()))?;
            }
            Some("module") => {
                let value = field
                    .text()
                    .await
                    .map_err(|_| AppError::BadRequest("invalid_oid_library_file".to_string()))?;
                module = (!value.trim().is_empty()).then(|| value.trim().to_string());
            }
            Some("includeNonPollable") => {
                include_non_pollable = field
                    .text()
                    .await
                    .map_err(|_| AppError::BadRequest("invalid_oid_library_file".to_string()))?
                    .trim()
                    .eq_ignore_ascii_case("true");
            }
            _ => {}
        }
    }
    let parsed = crate::service::snmp_oid_import::parse_files(
        &files,
        &format,
        module.as_deref(),
        include_non_pollable,
    )?;
    Ok(Json(ApiResponse::ok(parsed)))
}
