use crate::{
    error::AppError,
    response::ApiResponse,
    security::{input::normalize_required_single_line, op_token_scope::BUSINESS_CONSENT_PREFIX},
    service::auth::{AuthService, valid_tenant_code},
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

type Reply = Result<Json<ApiResponse<Value>>, AppError>;

fn consent_error(error: sqlx::Error) -> AppError {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("42501") => AppError::Forbidden("账号状态或受托信息不符合授权条件".into()),
        Some("P0001") => AppError::Conflict("已有有效授权，不能延长其期限".into()),
        Some("22023") => AppError::BadRequest("授权参数无效".into()),
        _ => AppError::from(error),
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Page {
    page: u32,
    page_size: u32,
}
impl Page {
    pub(super) fn bounds(&self) -> Result<(i32, i64), AppError> {
        if !(1..=100).contains(&self.page_size) || !(1..=1_000_000).contains(&self.page) {
            return Err(AppError::BadRequest("分页参数无效".into()));
        }
        Ok((
            self.page_size as i32,
            i64::from(self.page - 1) * i64::from(self.page_size),
        ))
    }
}
pub(super) async fn list(State(state): State<AppState>, Query(q): Query<Page>) -> Reply {
    let (limit, offset) = q.bounds()?;
    let mut tx = state.data_access.database().begin().await?;
    let page: Value = sqlx::query_scalar("SELECT api.my_business_consents($1,$2)")
        .bind(limit)
        .bind(offset)
        .fetch_one(&mut *tx)
        .await
        .map_err(consent_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(page)))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Issue {
    operator_code: String,
    operator_login: String,
    reason: String,
    op_token: String,
}
pub(super) async fn issue(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(q): Json<Issue>,
) -> Reply {
    if !valid_tenant_code(&q.operator_code) {
        return Err(AppError::BadRequest("受托租户代码无效".into()));
    }
    let login = normalize_required_single_line(&q.operator_login, "受托用户名", 128)?;
    let reason = normalize_required_single_line(&q.reason, "原因", 256)?;
    // NUL 不可出现在单行字段中，因此元组拼接无歧义。摘要限制了票据长度，也绑定了具体原因。
    let digest = Sha256::digest(
        format!(
            "{}\0{login}\0{reason}",
            q.operator_code.to_ascii_lowercase()
        )
        .as_bytes(),
    );
    let auth = AuthService::new(state.clone());
    let session = auth.current_session(&headers).await?;
    auth.consume_op_token(
        &headers,
        &q.op_token,
        &format!("{BUSINESS_CONSENT_PREFIX}{digest:x}"),
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    let id: Uuid = sqlx::query_scalar("SELECT api.issue_business_consent($1,$2,$3,$4,$5)")
        .bind(q.operator_code)
        .bind(login)
        .bind(reason)
        .bind(session.authz_version_snapshot)
        .bind(session.session_epoch)
        .fetch_one(&mut *tx)
        .await
        .map_err(consent_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"id":id}))))
}
pub(super) async fn withdraw(State(state): State<AppState>, Path(id): Path<Uuid>) -> Reply {
    let mut tx = state.data_access.database().begin().await?;
    let removed: bool = sqlx::query_scalar("SELECT api.withdraw_business_consent($1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(consent_error)?;
    if !removed {
        return Err(AppError::NotFound("授权不存在或已经撤销".into()));
    }
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"withdrawn":true}))))
}

pub(super) async fn received(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<crate::domain::iam::AuthorizedPrincipal>,
    Query(q): Query<Page>,
) -> Reply {
    let (limit, offset) = q.bounds()?;
    let mut tx = state.data_access.database().begin().await?;
    let page: Value = sqlx::query_scalar("SELECT api.received_business_consents($1,$2,$3)")
        .bind(&actor.session_id)
        .bind(limit)
        .bind(offset)
        .fetch_one(&mut *tx)
        .await
        .map_err(consent_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(page)))
}

pub(super) async fn accept(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<crate::domain::iam::AuthorizedPrincipal>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Reply {
    let live = AuthService::new(state.clone())
        .current_session(&headers)
        .await?;
    if live.session_id != actor.session_id
        || live.user_id != actor.user_id
        || live.tenant_id != actor.tenant_id
    {
        return Err(AppError::Unauthorized);
    }
    let mut tx = state.data_access.database().begin().await?;
    let until: Value =
        sqlx::query_scalar("SELECT to_jsonb(api.accept_business_consent($1,$2,$3,$4,$5))")
            .bind(id)
            .bind(&live.session_id)
            .bind(live.expires_at)
            .bind(live.authz_version_snapshot)
            .bind(live.session_epoch)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                if e.as_database_error().and_then(|db| db.code()).as_deref() == Some("P0001") {
                    AppError::Conflict("同意已被接受，或本次登录已有代办授权".into())
                } else {
                    consent_error(e)
                }
            })?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"expiresAt":until}))))
}

pub(super) async fn leave(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<crate::domain::iam::AuthorizedPrincipal>,
    Path(id): Path<Uuid>,
) -> Reply {
    let mut tx = state.data_access.database().begin().await?;
    let ended: bool = sqlx::query_scalar("SELECT api.leave_business_consent($1,$2)")
        .bind(id)
        .bind(&actor.session_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(consent_error)?;
    if !ended {
        return Err(AppError::NotFound("本次登录没有此代办授权".into()));
    }
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"ended":true}))))
}
