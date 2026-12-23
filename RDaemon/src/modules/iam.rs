use axum::extract::Query;
use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::http::HeaderMap;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;

use crate::domain::iam::{
    AuthorizedPrincipal, BatchDeleteResultView, DepartmentNodeView, IamMutationResultView,
    InvitationCreateRequest, InvitationCreateResultView, InvitationRowView,
    InvitationStatusUpdateRequest, ResetPasswordResultView, RoleDeleteRequest, RoleDetailView,
    RoleSaveRequest, RoleSummaryView, UserBatchDeleteRequest, UserGroupSaveRequest, UserRowView,
    UserSaveRequest, UserStatusUpdateRequest,
};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::iam::IamService;
use crate::state::AppState;

const IAM_JSON_BODY_LIMIT_BYTES: usize = 128 * 1024;

mod department_create;
mod department_properties;
mod directory;
mod role_creation;
mod role_features;
mod role_properties;
mod user_creation;
mod user_properties;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/user-groups/{id}/children",
            post(department_create::create),
        )
        .route(
            "/user-groups/{id}/properties",
            patch(department_properties::update),
        )
        .route(
            "/user-groups/{id}/move",
            get(department_properties::move_targets).post(department_properties::move_child),
        )
        .route("/user-groups/tree", get(user_group_tree))
        .route("/user-groups/{id}/members", get(user_group_members))
        .route("/user-groups", post(write_user_group))
        .route(
            "/user-groups/{id}",
            get(user_group_detail).delete(delete_user_group),
        )
        .route("/users/{id}/properties", patch(user_properties::update))
        .route("/roles", get(role_list).post(write_role))
        .route("/roles/{id}/features", patch(role_features::update))
        .route("/roles/{id}/properties", patch(role_properties::update))
        .route(
            "/role-creation",
            get(role_creation::targets).post(role_creation::create),
        )
        .route("/roles/{id}", get(role_detail).delete(delete_role))
        .route("/users", get(directory::list).post(write_user))
        .route(
            "/user-creation",
            get(user_creation::targets).post(user_creation::create),
        )
        .route("/users/batch-delete", post(batch_delete_users))
        .route("/users/{id}/status", patch(update_user_status))
        .route("/users/{id}/reset-password", post(reset_user_password))
        .route("/users/{id}", get(directory::detail).delete(delete_user))
        .route("/invitations", get(invitation_list).post(create_invitation))
        .route("/invitations/{id}/status", patch(update_invitation_status))
        .route("/invitations/{id}", delete(delete_invitation))
        .layer(DefaultBodyLimit::max(IAM_JSON_BODY_LIMIT_BYTES))
}

async fn user_group_tree(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<DepartmentNodeView>>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state).department_tree().await?,
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct MemberQuery {
    page: u32,
    page_size: u32,
    #[serde(default)]
    keyword: String,
    status: Option<bool>,
}

async fn user_group_members(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<MemberQuery>,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .department_members(
                &id,
                query.page,
                query.page_size,
                &query.keyword,
                query.status,
            )
            .await?,
    )))
}

async fn user_group_detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<DepartmentNodeView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state).department_detail(&id).await?,
    )))
}

async fn role_list(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<RoleSummaryView>>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state).role_list().await?,
    )))
}

async fn role_detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<RoleDetailView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state).role_detail(&id).await?,
    )))
}

async fn invitation_list(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<InvitationRowView>>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state).invitation_list().await?,
    )))
}

async fn write_user_group(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<UserGroupSaveRequest>,
) -> Result<Json<ApiResponse<DepartmentNodeView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .save_user_group(&headers, &principal, payload)
            .await?,
    )))
}

async fn delete_user_group(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<RoleDeleteRequest>,
) -> Result<Json<ApiResponse<IamMutationResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .delete_user_group(&headers, &principal, &id, &payload.op_token)
            .await?,
    )))
}

async fn write_role(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<crate::domain::StatusOrSave<RoleSaveRequest>>,
) -> Result<Json<ApiResponse<RoleDetailView>>, AppError> {
    let service = IamService::new(state);
    let result = match payload {
        crate::domain::StatusOrSave::Save(full) => {
            service.save_role(&headers, &principal, *full).await?
        }
        crate::domain::StatusOrSave::Status(patch) => {
            service.set_status(&headers, &principal, patch).await?
        }
    };
    Ok(Json(ApiResponse::ok(result)))
}

async fn delete_role(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<RoleDeleteRequest>,
) -> Result<Json<ApiResponse<IamMutationResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .delete_role(&headers, &principal, &id, &payload.op_token)
            .await?,
    )))
}

async fn write_user(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<UserSaveRequest>,
) -> Result<Json<ApiResponse<UserRowView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .save_user(&headers, &principal, payload)
            .await?,
    )))
}

async fn update_user_status(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<UserStatusUpdateRequest>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .update_user_status(&headers, &principal, &id, payload)
            .await?,
    )))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResetCredential {
    op_token: String,
    new_password: Option<String>,
}

async fn reset_user_password(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<ResetCredential>,
) -> Result<Json<ApiResponse<ResetPasswordResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .reset_user_password(
                &headers,
                &principal,
                &id,
                &payload.op_token,
                payload.new_password,
            )
            .await?,
    )))
}

async fn delete_user(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<RoleDeleteRequest>,
) -> Result<Json<ApiResponse<IamMutationResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .delete_user(&headers, &principal, &id, &payload.op_token)
            .await?,
    )))
}

async fn batch_delete_users(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<UserBatchDeleteRequest>,
) -> Result<Json<ApiResponse<BatchDeleteResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .batch_delete_users(&headers, &principal, payload)
            .await?,
    )))
}

async fn create_invitation(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<InvitationCreateRequest>,
) -> Result<Json<ApiResponse<InvitationCreateResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .create_invitation(&headers, &principal, payload)
            .await?,
    )))
}

async fn update_invitation_status(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<InvitationStatusUpdateRequest>,
) -> Result<Json<ApiResponse<InvitationRowView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .update_invitation_status(&headers, &principal, &id, payload)
            .await?,
    )))
}

async fn delete_invitation(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<RoleDeleteRequest>,
) -> Result<Json<ApiResponse<IamMutationResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IamService::new(state)
            .delete_invitation(&headers, &principal, &id, &payload.op_token)
            .await?,
    )))
}
