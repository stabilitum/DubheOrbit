use axum::{Extension, Json, Router, extract::State};

use crate::domain::iam::{AuthorizedPrincipal, CurrentUserView};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::iam::IamService;
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/me", axum::routing::get(current_user))
}

async fn current_user(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
) -> Result<Json<ApiResponse<CurrentUserView>>, AppError> {
    let service = IamService::new(state);
    Ok(Json(ApiResponse::ok(
        service.current_user(principal).await?,
    )))
}
