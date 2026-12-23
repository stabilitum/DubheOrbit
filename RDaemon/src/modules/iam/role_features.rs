use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use serde::Deserialize;

use crate::domain::iam::AuthorizedPrincipal;
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::op_token_scope::USAGE_ROLE_WRITE;
use crate::service::auth::AuthService;
use crate::service::iam::IamService;
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Change {
    features: Vec<String>,
    revision: i64,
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
    let changed = IamService::new(state)
        .update_role_features(&id, change.revision, &change.features)
        .await?;
    Ok(Json(ApiResponse::ok(changed)))
}
