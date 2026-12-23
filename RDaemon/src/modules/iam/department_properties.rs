use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::json;

use crate::domain::iam::AuthorizedPrincipal;
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::op_token_scope::USAGE_USER_GROUP_WRITE;
use crate::service::{audit::AuditService, auth::AuthService};
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Properties {
    name: String,
    sort_order: i32,
    remark: String,
    status: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Change {
    before: Properties,
    after: Properties,
    op_token: String,
}

pub(super) async fn update(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    if actor.tenant_id.is_none() || actor.bootstrap_admin {
        return Err(AppError::Forbidden("需要租户身份".into()));
    }
    AuthService::new(state.clone())
        .consume_op_token(&headers, &change.op_token, USAGE_USER_GROUP_WRITE)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.edit_department_properties($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(&id)
        .bind(change.after.name)
        .bind(change.after.sort_order)
        .bind(change.after.remark)
        .bind(change.before.name)
        .bind(change.before.sort_order)
        .bind(change.before.remark)
        .bind(change.after.status)
        .bind(change.before.status)
        .execute(&mut *tx)
        .await
        .map_err(
            |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                Some("P0002") => AppError::NotFound("部门不存在或不可编辑".into()),
                Some("AD409") => AppError::Conflict("部门已被修改，请重新打开属性后再编辑".into()),
                Some("22023") => AppError::BadRequest("部门名称、排序或备注无效".into()),
                _ => error.into(),
            },
        )?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            &actor,
            "iam.department.properties",
            "修改部门属性",
            &id,
            &json!({"previousStatus":change.before.status,"status":change.after.status}),
        )
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(true)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Move {
    before_parent_id: String,
    parent_id: String,
    reason: String,
    op_token: String,
}

pub(super) async fn move_targets(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<Vec<String>>>, AppError> {
    let id = crate::security::input::normalize_identifier(&id, "部门标识", 64)?;
    let mut tx = state.data_access.database().begin().await?;
    let options = sqlx::query_scalar("SELECT p FROM api.department_move_targets($1) p JOIN data.visible_departments d ON d.id=p ORDER BY p")
        .bind(id).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(options)))
}

pub(super) async fn move_child(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(change): Json<Move>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    use crate::security::{
        input::normalize_identifier, op_token_scope::TENANT_DEPARTMENT_MOVE_PREFIX,
    };
    let group = normalize_identifier(&id, "部门标识", 64)?;
    let parent = normalize_identifier(&change.parent_id, "上级部门", 64)?;
    let before = normalize_identifier(&change.before_parent_id, "原上级部门", 64)?;
    if group.contains(':') || parent.contains(':') {
        return Err(AppError::BadRequest("部门标识无效".into()));
    }
    let auth = AuthService::new(state.clone());
    let session = auth.current_session(&headers).await?;
    auth.consume_op_token(
        &headers,
        &change.op_token,
        &format!("{TENANT_DEPARTMENT_MOVE_PREFIX}{group}:{parent}"),
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.move_tenant_department($1,$2,$3,$4,$5,$6)")
        .bind(session.session_epoch)
        .bind(session.authz_version_snapshot)
        .bind(group)
        .bind(before)
        .bind(parent)
        .bind(change.reason)
        .execute(&mut *tx)
        .await
        .map_err(
            |e| match e.as_database_error().and_then(|d| d.code()).as_deref() {
                Some("42501" | "P0002") => AppError::Forbidden("没有移动该部门的权限".into()),
                Some("P0001") => AppError::Conflict("部门或登录权限已改变，请刷新".into()),
                Some("22023" | "22001") => {
                    AppError::BadRequest("上级部门、移动原因或部门路径无效".into())
                }
                _ => e.into(),
            },
        )?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(true)))
}
