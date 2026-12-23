use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;

use crate::domain::audit::AuditLogPageView;
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::audit::AuditService;
use crate::state::AppState;

/// Query parameters for the audit-log list endpoint, mirroring the frontend `GetAuditLogsParams`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditLogQuery {
    #[serde(default)]
    page: Option<i64>,
    #[serde(default)]
    page_size: Option<i64>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    event_type: Option<String>,
    #[serde(default)]
    keyword: Option<String>,
    #[serde(default)]
    start_time: Option<i64>,
    #[serde(default)]
    end_time: Option<i64>,
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/audit-logs", get(list_audit_logs))
}

async fn list_audit_logs(
    State(state): State<AppState>,
    Query(query): Query<AuditLogQuery>,
) -> Result<Json<ApiResponse<AuditLogPageView>>, AppError> {
    let params = crate::domain::audit::AuditLogQueryParams {
        page: query.page,
        page_size: query.page_size,
        level: query.level.as_deref(),
        source: query.source.as_deref(),
        event_type: query.event_type.as_deref(),
        keyword: query.keyword.as_deref(),
        start_time: query.start_time,
        end_time: query.end_time,
    };
    Ok(Json(ApiResponse::ok(
        AuditService::new(state).list_logs(&params).await?,
    )))
}
