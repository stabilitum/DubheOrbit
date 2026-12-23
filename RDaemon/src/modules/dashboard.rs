use crate::domain::iam::AuthorizedPrincipal;
use axum::{
    Extension, Json,
    extract::{Path, State},
};
use serde_json::Value;
use uuid::Uuid;

use crate::{error::AppError, response::ApiResponse, state::AppState};

/// 返回当前已验证身份的汇总。身份域和主体由事务上下文提供，接口不接受目标租户。
pub async fn overview(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
) -> Result<Json<ApiResponse<Value>>, AppError> {
    let mut value = crate::service::read_models::dashboard(&state).await?;
    if actor.bootstrap_admin && actor.shadow_id.is_none() && value["scope"] == "platform" {
        value["readCache"] = crate::service::read_models::overview(&state).await;
    }
    Ok(Json(ApiResponse::ok(value)))
}

/// 仅读取该登录已接受的授权人的分析台，不允许指定用户或租户。
pub async fn delegated_overview(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<Value>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let value = sqlx::query_scalar("SELECT api.consented_dashboard_overview($1,$2)")
        .bind(id)
        .bind(&actor.session_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if e.as_database_error().and_then(|db| db.code()).as_deref() == Some("42501") {
                AppError::Forbidden("当前登录没有有效的分析台代办权限".into())
            } else {
                AppError::from(e)
            }
        })?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(value)))
}
