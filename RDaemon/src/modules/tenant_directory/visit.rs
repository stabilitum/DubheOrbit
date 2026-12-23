use super::{ResultPage, authorize_change_input, tenant_change_error};
use crate::{
    domain::iam::AuthorizedPrincipal, error::AppError, response::ApiResponse,
    security::op_token_scope::PLATFORM_TENANT_VISIT_PREFIX, service::auth::AuthService,
    state::AppState,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Entry {
    session_epoch: String,
    reason: String,
    op_token: String,
}

pub(super) async fn enter(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(code): Path<String>,
    headers: HeaderMap,
    Json(input): Json<Entry>,
) -> ResultPage {
    let result = issue(&state, &actor, &code, &headers, input).await;
    if let Err(error) = &result {
        // 签发事务可能已经回滚；拒绝事件独立提交，不复制输入密码、票据或原始错误。
        let mut tx = state.data_access.database().begin().await?;
        let category = match error {
            AppError::Unauthorized => "authentication",
            AppError::Forbidden(_) => "forbidden",
            AppError::NotFound(_) => "unavailable_target",
            AppError::Conflict(_) => "conflict",
            AppError::BadRequest(_) => "invalid_request",
            _ => "service_error",
        };
        let target = crate::service::auth::valid_tenant_code(&code).then_some(code.as_str());
        crate::service::audit::AuditService::new(state.clone())
            .record_iam_mutation_in_transaction(
                &mut tx,
                &actor,
                "platform.emergency.entry_failed",
                "平台应急访问签发未成功",
                "platform.emergency",
                &serde_json::json!({"result":category,"targetTenantCode":target}),
            )
            .await?;
        tx.commit().await?;
    }
    result
}

async fn issue(
    state: &AppState,
    actor: &AuthorizedPrincipal,
    code: &str,
    headers: &HeaderMap,
    input: Entry,
) -> ResultPage {
    let (epoch, reason) = authorize_change_input(
        state,
        headers,
        &input.session_epoch,
        &input.reason,
        &input.op_token,
        &format!(
            "{PLATFORM_TENANT_VISIT_PREFIX}{}",
            code.to_ascii_lowercase()
        ),
    )
    .await?;
    let live = AuthService::new(state.clone())
        .current_session(headers)
        .await?;
    if live.user_id != actor.user_id
        || live.session_id != actor.session_id
        || live.tenant_id != actor.tenant_id
    {
        return Err(AppError::Unauthorized);
    }
    let mut tx = state.data_access.database().begin().await?;
    let id = super::resolve_tenant(&mut tx, code).await?;
    let value: Value = sqlx::query_scalar("SELECT api.begin_tenant_visit($1,$2,$3,$4,$5,$6)")
        .bind(&actor.session_id)
        .bind(id)
        .bind(epoch)
        .bind(reason)
        .bind(live.expires_at)
        .bind(live.authz_version_snapshot)
        .fetch_one(&mut *tx)
        .await
        .map_err(
            |e| match e.as_database_error().and_then(|d| d.code()).as_deref() {
                Some("P0403") => AppError::Forbidden("未配置可用的独立安全复核人".into()),
                Some("P0001") => AppError::Conflict("请先退出当前应急访问".into()),
                _ => tenant_change_error(e),
            },
        )?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(value)))
}

pub(super) async fn current(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
) -> ResultPage {
    let mut tx = state.data_access.database().begin().await?;
    let value: Value = sqlx::query_scalar("SELECT jsonb_build_object('visit',api.current_tenant_visit($1),'reviewReady',api.emergency_visit_ready())")
        .bind(&actor.session_id)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(value)))
}

pub(super) async fn exit(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(id): Path<Uuid>,
) -> ResultPage {
    let mut tx = state.data_access.database().begin().await?;
    let ended: bool = sqlx::query_scalar("SELECT api.end_tenant_visit($1,$2)")
        .bind(&actor.session_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if !ended {
        return Err(AppError::NotFound("临时授权不可用".into()));
    }
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(Value::Null)))
}
