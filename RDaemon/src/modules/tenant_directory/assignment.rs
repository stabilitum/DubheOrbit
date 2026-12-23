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

pub(super) async fn read(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(code): Path<String>,
) -> ResultPage {
    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    let mut tx = state.data_access.database().begin().await?;
    let id = resolve_tenant(&mut tx, &code).await?;
    let current = sqlx::query_scalar("SELECT api.customer_asset_assignment($1) || jsonb_build_object('jurisdiction',api.platform_jurisdictions($1))")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(tenant_change_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(current)))
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Target {
    Department {
        department_id: String,
    },
    Employee {
        department_id: String,
        employee_id: String,
    },
    Jurisdiction {
        employee_id: String,
        duty: String,
        enabled: bool,
    },
    Withdraw,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Change {
    target: Target,
    revision: String,
    session_epoch: String,
    reason: String,
    op_token: String,
}

pub(super) async fn change(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(code): Path<String>,
    headers: HeaderMap,
    Json(input): Json<Change>,
) -> ResultPage {
    if !crate::service::auth::valid_tenant_code(&code) {
        return Err(AppError::BadRequest("租户代码无效".into()));
    }
    let revision = input
        .revision
        .parse::<i64>()
        .ok()
        .filter(|n| *n >= 0)
        .ok_or_else(|| AppError::BadRequest("分配版本无效".into()))?;
    let scope = format!(
        "{}{}:{revision}",
        crate::security::op_token_scope::PLATFORM_CUSTOMER_ASSIGN_PREFIX,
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
    let (department, employee) = match input.target {
        Target::Department { department_id } => (Some(department_id), None),
        Target::Employee {
            department_id,
            employee_id,
        } => (Some(department_id), Some(employee_id)),
        Target::Jurisdiction {
            employee_id,
            duty,
            enabled,
        } => {
            let employee =
                crate::security::input::normalize_identifier(&employee_id, "平台用户", 64)?;
            let result =
                sqlx::query_scalar("SELECT api.change_platform_jurisdiction($1,$2,$3,$4,$5,$6,$7)")
                    .bind(id)
                    .bind(epoch)
                    .bind(revision)
                    .bind(employee)
                    .bind(duty)
                    .bind(enabled)
                    .bind(reason)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(tenant_change_error)?;
            tx.commit().await?;
            return Ok(Json(ApiResponse::ok(result)));
        }
        Target::Withdraw => (None, None),
    };
    let updated: i64 = sqlx::query_scalar("SELECT api.assign_customer_asset($1,$2,$3,$4,$5,$6)")
        .bind(id)
        .bind(epoch)
        .bind(revision)
        .bind(department)
        .bind(employee)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(
            |e| match e.as_database_error().and_then(|db| db.code()).as_deref() {
                Some("P0002") => AppError::NotFound("客户或所选部门、员工不可用".into()),
                _ => tenant_change_error(e),
            },
        )?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(
        serde_json::json!({ "revision": updated.to_string() }),
    )))
}
