use std::convert::Infallible;
use std::time::Duration;

use axum::extract::{Extension, Path, Query, State};
use axum::response::IntoResponse;
use axum::response::sse::{Event, Sse};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::stream;
use serde::Deserialize;

use crate::domain::alerts::{
    AlertChange, AlertEventView, AlertRecordPageView, AlertRecordQueryParams,
};
use crate::domain::iam::AuthorizedPrincipal;
use crate::error::AppError;
use crate::repository::alerts::AlertRepository;
use crate::response::ApiResponse;
use crate::security::audit_context;
use crate::service::alerts::AlertService;
use crate::service::auth::AuthService;
use crate::service::iam::IamService;
use crate::state::AppState;

const MAX_ALERT_ID_BYTES: usize = 64;
const STREAM_GRANT: &str = "GET:/api/v1/alerts/stream";
const STREAM_CHECK_SECS: u64 = 5;

/// Query parameters for the alert-records list endpoint, mirroring the frontend `AlertRecordQuery`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AlertRecordQuery {
    #[serde(default)]
    page: Option<i64>,
    #[serde(default)]
    page_size: Option<i64>,
    #[serde(default)]
    keyword: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    event_type: Option<String>,
    #[serde(default)]
    start_time: Option<i64>,
    #[serde(default)]
    end_time: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveBootstrapQuery {
    #[serde(default)]
    limit: Option<i64>,
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/records", get(list_records))
        .route("/live/bootstrap", get(live_bootstrap))
        .route("/stream", get(stream))
        .route("/{id}", get(detail))
}

async fn list_records(
    State(state): State<AppState>,
    Query(query): Query<AlertRecordQuery>,
) -> Result<Json<ApiResponse<AlertRecordPageView>>, AppError> {
    let params = AlertRecordQueryParams {
        page: query.page,
        page_size: query.page_size,
        keyword: query.keyword.as_deref(),
        level: query.level.as_deref(),
        event_type: query.event_type.as_deref(),
        start_time: query.start_time,
        end_time: query.end_time,
    };
    Ok(Json(ApiResponse::ok(
        AlertService::new(state).list_records(&params).await?,
    )))
}

async fn live_bootstrap(
    State(state): State<AppState>,
    Query(query): Query<LiveBootstrapQuery>,
) -> Result<Json<ApiResponse<Vec<AlertEventView>>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AlertService::new(state).live_bootstrap(query.limit).await?,
    )))
}

async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<AlertEventView>>, AppError> {
    // Defensive input validation before hitting the database (interface hardening).
    let id = crate::security::input::normalize_identifier(&id, "alert id", MAX_ALERT_ID_BYTES)?;
    Ok(Json(ApiResponse::ok(
        AlertService::new(state).detail(&id).await?,
    )))
}

struct AlertSubscription {
    owner: AuthorizedPrincipal,
    state: AppState,
    receiver: tokio::sync::broadcast::Receiver<AlertChange>,
    heartbeat: tokio::time::Interval,
    context: audit_context::AuditContext,
}

impl AlertSubscription {
    async fn still_authorized(&self) -> Result<bool, AppError> {
        let current = AuthService::new(self.state.clone())
            .current_session_by_hash(&self.owner.session_id)
            .await?;
        if current.user_id != self.owner.user_id || current.tenant_id != self.owner.tenant_id {
            return Ok(false);
        }
        IamService::new(self.state.clone())
            .has_api_grant(&self.owner, STREAM_GRANT)
            .await
    }

    async fn next_event(&mut self) -> Option<Event> {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            let change = tokio::select! {
                biased;
                _ = self.heartbeat.tick() => None,
                result = self.receiver.recv() => match result {
                    Ok(change) if Some(change.tenant_id) == self.owner.tenant_id => Some(change),
                    Ok(_) | Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => return None,
                }
            };
            if !self.still_authorized().await.ok()? {
                return None;
            }
            let Some(change) = change else {
                return Some(Event::default().comment("heartbeat"));
            };
            let alerts = AlertRepository::new(self.state.data_access.database().clone());
            if alerts.is_visible(&change.id).await.ok()? {
                return Some(Event::default().event("changed").data("refresh"));
            }
        }
    }
}

/// 订阅只提示刷新。每次发送前复核会话和权限；正文始终经受设备授权约束的查询读取。
async fn stream(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthorizedPrincipal>,
) -> Result<impl IntoResponse, AppError> {
    let context = audit_context::current().ok_or(AppError::Unauthorized)?;
    if owner.tenant_id.is_none() || owner.bootstrap_admin {
        return Err(AppError::Unauthorized);
    }
    let mut heartbeat = tokio::time::interval(Duration::from_secs(STREAM_CHECK_SECS));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let subscription = AlertSubscription {
        receiver: state.alert_broadcast.subscribe(),
        state,
        owner,
        context,
        heartbeat,
    };
    let events = stream::unfold(subscription, |mut sub| async move {
        // 流在中间件返回后才被轮询，必须在这里恢复该订阅独有的租户上下文。
        let event = audit_context::scope(sub.context.clone(), sub.next_event()).await?;
        Some((Ok::<_, Infallible>(event), sub))
    });
    Ok(([("x-accel-buffering", "no")], Sse::new(events)))
}
