use super::{ResultPage, authorize_tenant_change, resolve_tenant, tenant_change_error};
use crate::security::input::normalize_required_single_line;
use crate::security::op_token_scope::{
    PLATFORM_DEPARTMENT_CHILD_PREFIX, PLATFORM_DEPARTMENT_ROOT_PREFIX,
};
use crate::{
    domain::iam::AuthorizedPrincipal, error::AppError, response::ApiResponse, state::AppState,
};
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RootInput {
    name: String,
    code: String,
    remark: Option<String>,
    sort_order: i32,
    status: bool,
    reason: String,
    session_epoch: String,
    op_token: String,
}
pub(super) async fn create(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(code): Path<String>,
    headers: HeaderMap,
    Json(input): Json<RootInput>,
) -> ResultPage {
    create_in_department(state, actor, code, None, headers, input).await
}

pub(super) async fn create_child(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path((code, parent)): Path<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<RootInput>,
) -> ResultPage {
    if parent.is_empty()
        || parent.len() > 64
        || !parent
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(AppError::BadRequest("上级部门标识无效".into()));
    }
    create_in_department(state, actor, code, Some(parent), headers, input).await
}

async fn create_in_department(
    state: AppState,
    actor: AuthorizedPrincipal,
    code: String,
    parent: Option<String>,
    headers: HeaderMap,
    input: RootInput,
) -> ResultPage {
    if !crate::service::auth::valid_tenant_code(&code) {
        return Err(AppError::BadRequest("租户代码无效".into()));
    }
    let tenant_key = code.to_ascii_lowercase();
    let scope = match &parent {
        Some(id) => format!("{PLATFORM_DEPARTMENT_CHILD_PREFIX}{tenant_key}:{id}"),
        None => format!("{PLATFORM_DEPARTMENT_ROOT_PREFIX}{tenant_key}"),
    };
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
    let tenant = resolve_tenant(&mut tx, &code).await?;
    let id: String =
        sqlx::query_scalar("SELECT api.create_platform_department($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(tenant)
            .bind(epoch)
            .bind(input.name)
            .bind(input.code)
            .bind(input.remark)
            .bind(input.sort_order)
            .bind(input.status)
            .bind(reason)
            .bind(parent)
            .fetch_one(&mut *tx)
            .await
            .map_err(
                |e| match e.as_database_error().and_then(|db| db.code()).as_deref() {
                    Some("23505") => AppError::Conflict("该租户的部门编码已被使用".into()),
                    Some("P0002") => AppError::NotFound("租户或上级部门不可用".into()),
                    Some("22023") => AppError::BadRequest("部门参数无效".into()),
                    _ => tenant_change_error(e),
                },
            )?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({"id":id}))))
}

/// 平台目录沿用租户部门树的排序和结构；以当前事务内的真实身份再次核验读取范围。
pub(super) async fn directory(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(code): Path<String>,
) -> Result<Json<ApiResponse<Vec<crate::domain::iam::DepartmentNodeView>>>, AppError> {
    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    let mut tx = state.data_access.database().begin().await?;
    let tenant = resolve_tenant(&mut tx, &code).await?;
    let rows = sqlx::query_as::<_, crate::domain::iam::DepartmentRecord>(
        "SELECT * FROM data.platform_department_directory WHERE tenant_id=$1 ORDER BY depth,sort_order,name,id",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let tree = crate::service::iam::build_department_tree(rows);
    Ok(Json(ApiResponse::ok(tree)))
}

/// 只读成员名册；服务端按目标归属分页，读审计与结果使用同一事务。
pub(super) async fn members(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path((code, department)): Path<(String, String)>,
    Query(page): Query<super::Page>,
) -> ResultPage {
    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    let (limit, offset) = page.bounds()?;
    let department = normalize_required_single_line(&department, "部门", 128)?;
    let mut tx = state.data_access.database().begin().await?;
    let tenant = resolve_tenant(&mut tx, &code).await?;
    let result = sqlx::query_scalar("SELECT api.platform_department_members($1,$2,$3,$4,$5,$6)")
        .bind(tenant)
        .bind(department)
        .bind(offset)
        .bind(limit)
        .bind(page.keyword.trim())
        .bind(page.enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(tenant_change_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(result)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DisplayFields {
    name: String,
    sort_order: i32,
    remark: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct EditInput {
    before: DisplayFields,
    after: DisplayFields,
    session_epoch: String,
    reason: String,
    op_token: String,
}

/// 只编辑展示属性；部门编码、成员、启停和移动不接受此票据。
pub(super) async fn properties(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path((code, department)): Path<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<EditInput>,
) -> ResultPage {
    if !crate::service::auth::valid_tenant_code(&code) {
        return Err(AppError::BadRequest("租户代码无效".into()));
    }
    let department = crate::security::input::normalize_identifier(&department, "部门标识", 64)?;
    let scope = format!(
        "{}{}:{department}",
        crate::security::op_token_scope::PLATFORM_DEPARTMENT_EDIT_PREFIX,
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
    let tenant = resolve_tenant(&mut tx, &code).await?;
    sqlx::query("SELECT api.edit_platform_department($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
        .bind(tenant)
        .bind(epoch)
        .bind(&department)
        .bind(input.before.name)
        .bind(input.before.sort_order)
        .bind(input.before.remark)
        .bind(input.after.name)
        .bind(input.after.sort_order)
        .bind(input.after.remark)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(tenant_change_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({"id":department}))))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct MoveInput {
    before_parent_id: String,
    parent_id: String,
    session_epoch: String,
    reason: String,
    op_token: String,
}

pub(super) async fn move_child(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path((code, department)): Path<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<MoveInput>,
) -> ResultPage {
    if !crate::service::auth::valid_tenant_code(&code) {
        return Err(AppError::BadRequest("租户代码无效".into()));
    }
    let department = crate::security::input::normalize_identifier(&department, "部门标识", 64)?;
    let parent = crate::security::input::normalize_identifier(&input.parent_id, "上级部门", 64)?;
    let before =
        crate::security::input::normalize_identifier(&input.before_parent_id, "原上级部门", 64)?;
    if department.contains(':') || parent.contains(':') {
        return Err(AppError::BadRequest("部门标识无效".into()));
    }
    let scope = move_scope(&code, &department, &before, &parent);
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
    let tenant = resolve_tenant(&mut tx, &code).await?;
    sqlx::query("SELECT api.move_platform_department($1,$2,$3,$4,$5,$6)")
        .bind(tenant)
        .bind(epoch)
        .bind(department)
        .bind(before)
        .bind(parent)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(
            |e| match e.as_database_error().and_then(|db| db.code()).as_deref() {
                Some("P0002") => AppError::NotFound("部门不存在或不允许移动".into()),
                Some("22023" | "22001") => {
                    AppError::BadRequest("不能移动到该部门，或移动后路径过长".into())
                }
                _ => tenant_change_error(e),
            },
        )?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!(true))))
}

fn move_scope(code: &str, department: &str, before: &str, parent: &str) -> String {
    let code = code.to_ascii_lowercase();
    let hash = Sha256::digest(format!("{code}\0{department}\0{before}\0{parent}").as_bytes());
    format!(
        "{}{hash:x}",
        crate::security::op_token_scope::PLATFORM_DEPARTMENT_MOVE_PREFIX
    )
}

#[cfg(test)]
mod tests {
    use super::move_scope;

    #[test]
    fn move_approval_binds_company_and_both_parents() {
        let scope = move_scope("East", "dept", "a", "b");
        assert_eq!(scope, move_scope("east", "dept", "a", "b"));
        assert_ne!(scope, move_scope("West", "dept", "a", "b"));
        assert_ne!(scope, move_scope("East", "other", "a", "b"));
        assert_ne!(scope, move_scope("East", "dept", "c", "b"));
        assert_ne!(scope, move_scope("East", "dept", "a", "c"));
    }
}
