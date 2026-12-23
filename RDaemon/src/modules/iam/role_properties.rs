use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::json;

use crate::domain::iam::AuthorizedPrincipal;
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::op_token_scope::USAGE_ROLE_WRITE;
use crate::service::credential_commit::{CredentialAdvance, CredentialCommit};
use crate::service::{audit::AuditService, auth::AuthService};
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Properties {
    name: String,
    description: String,
    group_id: String,
    scope: String,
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
        .consume_op_token(&headers, &change.op_token, USAGE_ROLE_WRITE)
        .await?;
    let mut tx = state.data_access.database().identity_write().await?;
    let members = sqlx::query_as::<_, (String, i64)>(
        "SELECT principal_id,previous_version FROM api.edit_role_members($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
        .bind(&id)
        .bind(change.after.name)
        .bind(change.after.description)
        .bind(change.before.name)
        .bind(change.before.description)
        .bind(change.after.group_id)
        .bind(change.after.scope)
        .bind(change.before.group_id)
        .bind(change.before.scope)
        .fetch_all(&mut *tx)
        .await
        .map_err(
            |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                Some("P0002") => AppError::NotFound("角色不存在或不可编辑".into()),
                Some("AD409") => AppError::Conflict("角色已被修改，请重新打开属性后再编辑".into()),
                Some("42501") => {
                    AppError::Forbidden("角色范围不可委派，或存在有效邀请或受保护成员".into())
                }
                Some("22023") => AppError::BadRequest("角色名称或备注无效".into()),
                _ => error.into(),
            },
        )?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            &actor,
            "iam.role.properties",
            "修改角色属性",
            &id,
            &json!({}),
        )
        .await?;
    let changes = members
        .into_iter()
        .map(|(principal_id, current_version)| CredentialAdvance {
            principal_id,
            current_version,
        })
        .collect();
    CredentialCommit::new(&state)
        .commit_advances(tx, changes)
        .await?;
    Ok(Json(ApiResponse::ok(true)))
}
