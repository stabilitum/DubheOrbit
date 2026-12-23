use axum::extract::{DefaultBodyLimit, Extension, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};

use crate::domain::iam::AuthorizedPrincipal;
use crate::domain::storage::{
    SaveStoragePolicyRequest, SaveStorageTargetRequest, StorageConfigurationView,
};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::input::normalize_required_single_line;
use crate::service::auth::AuthService;
use crate::service::storage_executor::StorageExecutorService;
use crate::state::AppState;

const STORAGE_JSON_BODY_LIMIT_BYTES: usize = 64 * 1024;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/configuration", get(configuration))
        .route("/targets", post(save_target))
        .route("/policies", post(save_policy))
        .route("/replicas/format", post(format_replica))
        .layer(DefaultBodyLimit::max(STORAGE_JSON_BODY_LIMIT_BYTES))
}

async fn configuration(
    State(_state): State<AppState>,
) -> Result<Json<ApiResponse<StorageConfigurationView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        StorageExecutorService::configuration().await?,
    )))
}

async fn save_target(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<SaveStorageTargetRequest>,
) -> Result<Json<ApiResponse<()>>, AppError> {
    // 二次授权：scope `storage.config.write`。服务层只把具名字段映射到 IPC 枚举，
    // 因此 token 不会随请求体转发到执行面。
    let op_token = normalize_required_single_line(
        payload.op_token.as_deref().unwrap_or_default(),
        "op token",
        512,
    )?;
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &op_token,
            crate::security::op_token_scope::STORAGE_CONFIG_WRITE,
        )
        .await?;
    tracing::info!(user_id = %principal.user_id, target = %payload.name, "更新存储目标策略");
    if payload.kind == "BACKUP_NODE"
        && !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM data.nodes WHERE id=$1 AND type='backup')",
        )
        .bind(&payload.endpoint)
        .fetch_one(state.data_access.database().pool())
        .await?
    {
        return Err(AppError::BadRequest("请选择已登记的备份节点".into()));
    }
    StorageExecutorService::save_target(&payload).await?;
    Ok(Json(ApiResponse::ok(())))
}

async fn save_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<SaveStoragePolicyRequest>,
) -> Result<Json<ApiResponse<()>>, AppError> {
    // 二次授权：scope `storage.config.write`（与 /storage/targets 共享同一授权目的）。
    let op_token = normalize_required_single_line(
        payload.op_token.as_deref().unwrap_or_default(),
        "op token",
        512,
    )?;
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &op_token,
            crate::security::op_token_scope::STORAGE_CONFIG_WRITE,
        )
        .await?;
    tracing::info!(user_id = %principal.user_id, policy = %payload.name, "更新存储副本策略");
    StorageExecutorService::save_policy(&payload).await?;
    Ok(Json(ApiResponse::ok(())))
}

async fn format_replica(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(req): Json<crate::domain::storage::FormatReplicaRequest>,
) -> Result<Json<ApiResponse<i64>>, AppError> {
    let policy = normalize_required_single_line(&req.policy, "策略", 64)?;
    let target = normalize_required_single_line(&req.target, "目标", 64)?;
    AuthService::new(state)
        .consume_op_token(
            &headers,
            &req.op_token,
            crate::security::op_token_scope::STORAGE_CONFIG_WRITE,
        )
        .await?;
    let queued = StorageExecutorService::format_replica(&policy, &target).await?;
    tracing::info!(user_id=%principal.user_id,%policy,%target,queued,"已提交副本格式化");
    Ok(Json(ApiResponse::ok(queued)))
}
