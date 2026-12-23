use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::json;

use crate::domain::iam::AuthorizedPrincipal;
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::op_token_scope::USAGE_USER_WRITE;
use crate::service::{audit::AuditService, auth::AuthService};
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Properties {
    nickname: Option<String>,
    email: String,
    phone: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Contacts {
    before: Properties,
    after: Properties,
    op_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RoleSelection {
    profile: Option<ProfileChange>,
    group_id: String,
    before: Vec<String>,
    after: Vec<String>,
    op_token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileChange {
    before: Properties,
    after: Properties,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ScopeChange {
    previous_scope: crate::domain::iam::MemberScope,
    default_scope: crate::domain::iam::MemberScope,
    op_token: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Change {
    Scope(ScopeChange),
    Contacts(Contacts),
    Roles(RoleSelection),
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
    let id = crate::security::input::normalize_identifier(&id, "用户标识", 64)?;
    let change = match change {
        Change::Contacts(change) => change,
        Change::Scope(input) => {
            AuthService::new(state.clone())
                .consume_op_token(&headers, &input.op_token, USAGE_USER_WRITE)
                .await?;
            let mut tx = state.data_access.database().identity_write().await?;
            let previous = input.previous_scope.as_str();
            let requested = input.default_scope.as_str();
            let changed = sqlx::query_as::<_, (String, bool, i64)>(
                "SELECT * FROM api.set_member_default_scope($1,$2,$3)",
            )
            .bind(&id)
            .bind(previous)
            .bind(requested)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| {
                match error.as_database_error().and_then(|e| e.code()).as_deref() {
                    Some("42501") => AppError::Forbidden("不可分配此范围".into()),
                    Some("P0002") => AppError::NotFound("成员不可管理".into()),
                    Some("AD409") => AppError::Conflict("成员数据范围已变更，请刷新".into()),
                    _ => error.into(),
                }
            })?;
            if let Some((_, _, current_version)) = changed {
                use crate::service::credential_commit::{CredentialAdvance, CredentialCommit};
                AuditService::new(state.clone())
                    .record_iam_mutation_in_transaction(
                        &mut tx,
                        &actor,
                        "iam.user.default-scope",
                        "修改成员数据范围",
                        &id,
                        &json!({"before":previous,"after":requested}),
                    )
                    .await?;
                CredentialCommit::new(&state)
                    .commit_advances(
                        tx,
                        vec![CredentialAdvance {
                            principal_id: id,
                            current_version,
                        }],
                    )
                    .await?;
            } else {
                tx.commit().await?;
            }
            return Ok(Json(ApiResponse::ok(true)));
        }
        Change::Roles(roles) => {
            let group =
                crate::security::input::normalize_identifier(&roles.group_id, "部门标识", 64)?;
            if roles.before.len() > 64 || roles.after.len() > 64 {
                return Err(AppError::BadRequest("选择数量超限".into()));
            }
            for entry in roles.before.iter().chain(&roles.after) {
                crate::security::input::normalize_identifier(entry, "角色标识", 64)?;
            }
            AuthService::new(state.clone())
                .consume_op_token(&headers, &roles.op_token, USAGE_USER_WRITE)
                .await?;
            let mut tx = state.data_access.database().identity_write().await?;
            if let Some(profile) = roles.profile {
                edit_profile(&mut tx, &id, profile).await?;
                AuditService::new(state.clone())
                    .record_iam_mutation_in_transaction(
                        &mut tx,
                        &actor,
                        "iam.user.contacts",
                        "导入用户资料",
                        &id,
                        &json!({}),
                    )
                    .await?;
            }
            let result = sqlx::query_as::<_, (String, bool, i64)>(
                "SELECT * FROM api.set_department_user_roles($1,$2,$3,$4)",
            )
            .bind(&id)
            .bind(group)
            .bind(roles.before)
            .bind(roles.after)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                match e.as_database_error().and_then(|d| d.code()).as_deref() {
                    Some("AD409") => AppError::Conflict("角色已被修改，请刷新".into()),
                    Some("42501") => AppError::Forbidden("角色不可分配".into()),
                    Some("P0002") => AppError::NotFound("账号或部门不可管理".into()),
                    _ => e.into(),
                }
            })?;
            if let Some((_, _, current_version)) = result {
                use crate::service::credential_commit::{CredentialAdvance, CredentialCommit};
                CredentialCommit::new(&state)
                    .commit_advances(
                        tx,
                        vec![CredentialAdvance {
                            principal_id: id,
                            current_version,
                        }],
                    )
                    .await?;
            } else {
                tx.commit().await?;
            }
            return Ok(Json(ApiResponse::ok(true)));
        }
    };
    AuthService::new(state.clone())
        .consume_op_token(&headers, &change.op_token, USAGE_USER_WRITE)
        .await?;
    let mut tx = state.data_access.database().identity_write().await?;
    edit_profile(
        &mut tx,
        &id,
        ProfileChange {
            before: change.before,
            after: change.after,
        },
    )
    .await?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            &actor,
            "iam.user.contacts",
            "修改用户联系方式",
            &id,
            &json!({}),
        )
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(true)))
}

async fn edit_profile(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
    change: ProfileChange,
) -> Result<(), AppError> {
    let email = crate::service::user_center::validate_email(
        (!change.after.email.is_empty()).then_some(change.after.email.as_str()),
    )?;
    let phone = crate::service::user_center::validate_phone(
        (!change.after.phone.is_empty()).then_some(change.after.phone.as_str()),
    )?;
    if change
        .after
        .nickname
        .as_ref()
        .is_some_and(|n| n.trim().chars().count() > 64 || n.chars().any(char::is_control))
        || change.after.nickname.is_some() != change.before.nickname.is_some()
    {
        return Err(AppError::BadRequest("昵称无效".into()));
    }
    sqlx::query("SELECT api.edit_department_account($1,$2,$3,$4,$5,$6,$7)")
        .bind(id)
        .bind(email)
        .bind(phone)
        .bind(change.before.email)
        .bind(change.before.phone)
        .bind(change.after.nickname)
        .bind(change.before.nickname)
        .execute(&mut **tx)
        .await
        .map_err(
            |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                Some("P0002") => AppError::NotFound("用户不存在或不可编辑".into()),
                Some("AD409") => {
                    AppError::Conflict("联系方式已被修改，请重新打开属性后再编辑".into())
                }
                Some("22023") => AppError::BadRequest("联系方式无效".into()),
                _ => error.into(),
            },
        )?;
    Ok(())
}
