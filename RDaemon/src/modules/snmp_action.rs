use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;

use crate::domain::iam::AuthorizedPrincipal;
use crate::domain::snmp_action::{
    ActionDispatchView, ActionRuleView, DeleteActionRuleRequest, ReplayActionDispatchRequest,
    SaveActionRuleRequest,
};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::snmp_action::ActionRuleService;
use crate::state::AppState;

const MAX_RULE_ID_BYTES: usize = 64;

/// SNMP action-rule CRUD, nested under `/snmp/action-rules`. Rules map matched alerts to actions
/// (email/webhook/sms/escalate/silence) via a plain-text DSL. Auth is enforced upstream by the API
/// grant middleware; write handlers additionally require an authorized principal.
/// Query for the dispatch log endpoint: the alert whose fired actions to list.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DispatchQuery {
    alert_id: String,
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(list_rules).post(save_rule))
        // Static sibling declared before `/{id}`; axum prefers the static match, so a request for
        // `/dispatches` never resolves to `get_rule`.
        .route("/dispatches", get(list_dispatches))
        .route(
            "/dispatches/{id}/replay",
            axum::routing::post(replay_dispatch),
        )
        .route("/{id}", get(get_rule).delete(delete_rule))
}

async fn replay_dispatch(
    State(state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<ReplayActionDispatchRequest>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    let id = crate::security::input::normalize_identifier(&id, "dispatch id", 64)?;
    let replayed = ActionRuleService::new(state)
        .replay_dead_letter(&headers, &payload.op_token, &payload.alert_id, &id)
        .await?;
    if !replayed {
        return Err(AppError::NotFound("告警或投递记录不存在".into()));
    }
    Ok(Json(ApiResponse::ok(true)))
}

async fn list_dispatches(
    State(state): State<AppState>,
    Query(query): Query<DispatchQuery>,
) -> Result<Json<ApiResponse<Vec<ActionDispatchView>>>, AppError> {
    Ok(Json(ApiResponse::ok(
        ActionRuleService::new(state)
            .list_alert_dispatches(&query.alert_id)
            .await?,
    )))
}

async fn list_rules(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<ActionRuleView>>>, AppError> {
    Ok(Json(ApiResponse::ok(
        ActionRuleService::new(state).list_rules().await?,
    )))
}

async fn get_rule(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<ActionRuleView>>, AppError> {
    let id = crate::security::input::normalize_identifier(&id, "rule id", MAX_RULE_ID_BYTES)?;
    Ok(Json(ApiResponse::ok(
        ActionRuleService::new(state).get_rule(&id).await?,
    )))
}

async fn save_rule(
    State(state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<crate::domain::StatusOrSave<SaveActionRuleRequest>>,
) -> Result<Json<ApiResponse<ActionRuleView>>, AppError> {
    let service = ActionRuleService::new(state);
    let result = match payload {
        crate::domain::StatusOrSave::Save(full) => service.save_rule(&headers, *full).await?,
        crate::domain::StatusOrSave::Status(patch) => service.set_status(&headers, patch).await?,
    };
    Ok(Json(ApiResponse::ok(result)))
}

async fn delete_rule(
    State(state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DeleteActionRuleRequest>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    let id = crate::security::input::normalize_identifier(&id, "rule id", MAX_RULE_ID_BYTES)?;
    let deleted = ActionRuleService::new(state)
        .delete_rule(&headers, &payload.op_token, &id)
        .await?;
    if !deleted {
        return Err(AppError::NotFound("action rule not found".to_string()));
    }
    Ok(Json(ApiResponse::ok(true)))
}
