use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};

use crate::domain::iam::AuthorizedPrincipal;
use crate::domain::snmp_trigger::{
    DeleteTriggerRuleRequest, SaveTriggerRuleRequest, TriggerRuleSummary, TriggerRuleView,
};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::snmp_trigger::TriggerService;
use crate::state::AppState;

const MAX_RULE_ID_BYTES: usize = 64;

/// SNMP trigger-rule CRUD, nested under `/snmp/triggers`. Rules drive the background alerter, which
/// evaluates them against the latest samples and raises/resolves alerts. Auth is enforced upstream
/// by the API grant middleware; write handlers additionally require an authorized principal.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(list_rules).post(save_rule))
        .route("/options", get(target_options))
        .route("/{id}", get(get_rule).delete(delete_rule))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OptionsQuery {
    #[serde(default)]
    keyword: String,
    device_id: Option<String>,
}
async fn target_options(
    State(state): State<AppState>,
    Query(q): Query<OptionsQuery>,
) -> Result<Json<ApiResponse<crate::domain::snmp_trigger::TargetOptions>>, AppError> {
    Ok(Json(ApiResponse::ok(
        TriggerService::new(state)
            .target_options(&q.keyword, q.device_id.as_deref())
            .await?,
    )))
}

async fn list_rules(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<TriggerRuleSummary>>>, AppError> {
    Ok(Json(ApiResponse::ok(
        TriggerService::new(state).list_rules().await?,
    )))
}

async fn get_rule(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<TriggerRuleView>>, AppError> {
    let id = crate::security::input::normalize_identifier(&id, "rule id", MAX_RULE_ID_BYTES)?;
    Ok(Json(ApiResponse::ok(
        TriggerService::new(state).get_rule(&id).await?,
    )))
}

async fn save_rule(
    State(state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<crate::domain::StatusOrSave<SaveTriggerRuleRequest>>,
) -> Result<Json<ApiResponse<crate::domain::snmp_trigger::TriggerWriteResult>>, AppError> {
    let service = TriggerService::new(state);
    let result = match payload {
        crate::domain::StatusOrSave::Save(full) => {
            crate::domain::snmp_trigger::TriggerWriteResult::Detail(Box::new(
                service.save_rule(&headers, *full).await?,
            ))
        }
        crate::domain::StatusOrSave::Status(patch) => service.set_status(&headers, patch).await?,
    };
    Ok(Json(ApiResponse::ok(result)))
}

async fn delete_rule(
    State(state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DeleteTriggerRuleRequest>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    let id = crate::security::input::normalize_identifier(&id, "rule id", MAX_RULE_ID_BYTES)?;
    let deleted = TriggerService::new(state)
        .delete_rule(&headers, &payload.op_token, &id)
        .await?;
    if !deleted {
        return Err(AppError::NotFound("trigger rule not found".to_string()));
    }
    Ok(Json(ApiResponse::ok(true)))
}
