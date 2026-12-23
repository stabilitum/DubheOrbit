use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::domain::iam::AuthorizedPrincipal;
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::{audit::AuditService, auth::AuthService};
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Child {
    name: String,
    code: String,
    remark: Option<String>,
    sort_order: i32,
    status: bool,
    op_token: String,
}

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(parent): Path<String>,
    headers: HeaderMap,
    Json(input): Json<Child>,
) -> Result<Json<ApiResponse<Value>>, AppError> {
    if principal.tenant_id.is_none() || principal.bootstrap_admin {
        return Err(AppError::Forbidden("需要租户身份".into()));
    }
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &input.op_token,
            crate::security::op_token_scope::USAGE_USER_GROUP_WRITE,
        )
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let id: String = sqlx::query_scalar("SELECT api.create_department_child($1,$2,$3,$4,$5,$6)")
        .bind(&parent)
        .bind(&input.name)
        .bind(&input.code)
        .bind(&input.remark)
        .bind(input.sort_order)
        .bind(input.status)
        .fetch_one(&mut *tx)
        .await
        .map_err(
            |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                Some("22023") => AppError::BadRequest("部门名称、编码、排序或层级无效".into()),
                Some("23505") => AppError::Conflict("部门编码已被使用".into()),
                Some("P0002") => AppError::NotFound("上级部门不存在或不可用".into()),
                _ => error.into(),
            },
        )?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            &principal,
            "iam.department.create",
            "创建子部门",
            &id,
            &json!({"parentId":parent}),
        )
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"id":id}))))
}
