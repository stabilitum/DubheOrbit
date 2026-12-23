use super::{ResultPage, authorize_tenant_change, resolve_tenant, tenant_change_error};
use crate::{
    domain::iam::AuthorizedPrincipal, error::AppError, response::ApiResponse, state::AppState,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::HeaderMap,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CodeChange {
    old_code: String,
    new_code: String,
    session_epoch: String,
    reason: String,
    op_token: String,
}

pub(super) async fn change_code(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(code): Path<String>,
    headers: HeaderMap,
    Json(input): Json<CodeChange>,
) -> ResultPage {
    if code != input.old_code
        || code == input.new_code
        || !crate::service::auth::valid_tenant_code(&code)
        || !crate::service::auth::valid_tenant_code(&input.new_code)
    {
        return Err(AppError::BadRequest(
            "请确认原代码并填写有效的新代码".into(),
        ));
    }
    let scope = format!(
        "{}{}:{}",
        crate::security::op_token_scope::PLATFORM_TENANT_RENAME_PREFIX,
        code,
        input.new_code
    );
    let (epoch, reason) = authorize_tenant_change(
        &state,
        &actor,
        &headers,
        &input.session_epoch,
        &input.reason,
        &input.op_token,
        &scope,
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    let id = resolve_tenant(&mut tx, &code).await?;
    sqlx::query("SELECT api.rename_tenant($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(&code)
        .bind(&input.new_code)
        .bind(epoch)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(tenant_change_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(
        serde_json::json!({"code":input.new_code}),
    )))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NameChange {
    old_name: String,
    new_name: String,
    session_epoch: String,
    reason: String,
    op_token: String,
}

pub(super) async fn change_name(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(code): Path<String>,
    headers: HeaderMap,
    Json(input): Json<NameChange>,
) -> ResultPage {
    if !crate::service::auth::valid_tenant_code(&code) {
        return Err(AppError::BadRequest("租户代码无效".into()));
    }
    let scope = format!(
        "{}{}",
        crate::security::op_token_scope::PLATFORM_TENANT_NAME_PREFIX,
        code.to_ascii_lowercase()
    );
    let (epoch, reason) = authorize_tenant_change(
        &state,
        &actor,
        &headers,
        &input.session_epoch,
        &input.reason,
        &input.op_token,
        &scope,
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    let id = resolve_tenant(&mut tx, &code).await?;
    let name: String = sqlx::query_scalar("SELECT api.change_tenant_name($1,$2,$3,$4,$5,$6)")
        .bind(id)
        .bind(code)
        .bind(input.old_name)
        .bind(input.new_name)
        .bind(epoch)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(tenant_change_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({"name":name}))))
}
