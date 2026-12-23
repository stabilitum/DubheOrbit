use super::{Page, ResultPage};
use crate::{
    error::AppError,
    response::ApiResponse,
    security::{input::normalize_required_single_line, op_token_scope::CUSTOMER_PACKAGE_PREFIX},
    service::auth::{AuthService, valid_tenant_code},
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;
use uuid::Uuid;

fn validate_code(code: &str) -> Result<(), AppError> {
    if valid_tenant_code(code) {
        Ok(())
    } else {
        Err(AppError::BadRequest("客户代码无效".into()))
    }
}
fn package_error(e: sqlx::Error) -> AppError {
    match e.as_database_error().and_then(|db| db.code()).as_deref() {
        Some("42501") => AppError::Forbidden("客户或套餐不在当前授权范围".into()),
        Some("P0001") => AppError::Conflict("客户或套餐已变更，请刷新后重试".into()),
        Some("22023") => AppError::BadRequest("套餐参数无效".into()),
        _ => AppError::from(e),
    }
}
pub(super) async fn options(
    State(state): State<AppState>,
    Path(code): Path<String>,
    Query(page): Query<Page>,
) -> ResultPage {
    validate_code(&code)?;
    if page.enabled.is_some() {
        return Err(AppError::BadRequest("套餐没有启停状态".into()));
    }
    let (limit, offset) = page.bounds()?;
    let mut tx = state.data_access.database().begin().await?;
    let result = sqlx::query_scalar("SELECT api.customer_package_options($1,$2,$3,$4)")
        .bind(code)
        .bind(page.keyword.trim())
        .bind(limit as i32)
        .bind(offset)
        .fetch_one(&mut *tx)
        .await
        .map_err(package_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(result)))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PackageChange {
    assignment_revision: String,
    session_epoch: String,
    package_id: Uuid,
    reason: String,
    op_token: String,
}
pub(super) async fn change(
    State(state): State<AppState>,
    Path(code): Path<String>,
    headers: HeaderMap,
    Json(input): Json<PackageChange>,
) -> ResultPage {
    validate_code(&code)?;
    let version = |value: &str| {
        value
            .parse::<i64>()
            .ok()
            .filter(|v| *v > 0)
            .ok_or_else(|| AppError::BadRequest("客户版本无效".into()))
    };
    let revision = version(&input.assignment_revision)?;
    let epoch = version(&input.session_epoch)?;
    let reason = normalize_required_single_line(&input.reason, "切换原因", 256)?;
    let package = input.package_id;
    let scope = format!(
        "{CUSTOMER_PACKAGE_PREFIX}{}:{revision}:{epoch}:{package}",
        code.to_ascii_lowercase()
    );
    AuthService::new(state.clone())
        .consume_op_token(&headers, &input.op_token, &scope)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.change_customer_package($1,$2,$3,$4,$5)")
        .bind(code)
        .bind(revision)
        .bind(epoch)
        .bind(package)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(package_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(
        serde_json::json!({"packageId":package}),
    )))
}
