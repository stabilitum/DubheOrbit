use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};

use crate::domain::remote::{
    RecordingListQuery, RecordingListView, RecordingPlaybackOpenRequest, RecordingPlaybackOpenView,
    RemoteSessionOpenRequest, RemoteSessionOpenView, RemoteSessionStateView,
};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::remote::RemoteService;
use crate::state::AppState;

const REMOTE_JSON_BODY_LIMIT_BYTES: usize = 64 * 1024;

pub fn routes() -> Router<AppState> {
    let router = Router::new().merge(super::session_supervision::routes());
    #[cfg(unix)]
    let router = router.merge(super::database_workspace::routes());
    router
        .route("/directory", get(directory))
        .route("/sessions", post(open_session))
        .route(
            "/sessions/{session_id}",
            get(session_state).delete(close_session),
        )
        .route("/recordings", get(list_recordings))
        .route("/recordings/{recording_id}/hold", post(hold_recording))
        .route(
            "/recordings/{recording_id}",
            axum::routing::delete(delete_recording),
        )
        .route(
            "/recordings/{recording_id}/audit",
            post(recording_audit_page),
        )
        .route(
            "/recordings/{recording_id}/audit/{object_id}/body",
            post(recording_audit_body),
        )
        .route("/recordings/{recording_id}/media", get(recording_manifest))
        .route(
            "/recordings/{recording_id}/media/{object_id}",
            get(recording_media),
        )
        .route("/recordings/{recording_id}/export", post(recording_export))
        .route(
            "/recordings/{recording_id}/export/{object_id}",
            get(recording_export_stream),
        )
        .route(
            "/recordings/{recording_id}/playback",
            post(open_recording_playback),
        )
        .layer(DefaultBodyLimit::max(REMOTE_JSON_BODY_LIMIT_BYTES))
        .route(
            "/sessions/{session_id}/files",
            post(super::remote_files::handle)
                .layer(DefaultBodyLimit::max(super::remote_files::BODY_LIMIT)),
        )
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DirectoryQuery {
    keyword: String,
    cursor: String,
    device: String,
}

async fn directory(
    State(state): State<AppState>,
    Extension(principal): Extension<crate::domain::iam::AuthorizedPrincipal>,
    Query(q): Query<DirectoryQuery>,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    if q.keyword.chars().count() > 128
        || q.cursor.chars().count() > 64
        || q.device.chars().count() > 64
        || [&q.keyword, &q.cursor, &q.device]
            .iter()
            .any(|s| s.chars().any(char::is_control))
    {
        return Err(AppError::BadRequest("目录搜索条件无效".into()));
    }
    const OPEN: &str = "POST:/api/v1/remote/sessions";
    let can_connect = crate::security::authz::domain_allows(
        OPEN,
        principal.tenant_id.is_some(),
        principal.bootstrap_admin,
    ) && crate::service::iam::IamService::new(state.clone())
        .has_api_grant(&principal, OPEN)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let mut value: serde_json::Value =
        sqlx::query_scalar(include_str!("../repository/remote-directory.sql"))
            .bind(q.keyword.trim())
            .bind(q.cursor)
            .bind(q.device)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    value["canConnect"] = can_connect.into();
    Ok(Json(ApiResponse::ok(value)))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordingHoldRequest {
    until_ms: i64,
    authorization_token: String,
}

/// 只登记已交互授权且完成审计的限期保留意图；跨执行面失败由持久队列重试。
async fn hold_recording(
    State(state): State<AppState>,
    Path(recording): Path<String>,
    headers: HeaderMap,
    Json(request): Json<RecordingHoldRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    let now = crate::time::now_epoch_millis();
    if request.until_ms <= now
        || request.until_ms - now > 30_i64 * 86400000
        || request.authorization_token.len() > 512
    {
        return Err(AppError::BadRequest("保留期限必须在未来 30 天内".into()));
    }
    let principal = crate::service::iam::IamService::new(state.clone())
        .authenticate(&headers)
        .await?;
    crate::service::auth::AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &request.authorization_token,
            &format!("remote.recording.hold:{recording}"),
        )
        .await?;
    let id = uuid::Uuid::new_v4();
    let mut transaction = state.data_access.database().begin().await?;
    let accepted =
        sqlx::query_scalar::<_, bool>("SELECT api.recordings_v2_request_hold($1,$2,$3,$4,$5)")
            .bind(id)
            .bind(&recording)
            .bind(&principal.user_id)
            .bind(request.until_ms)
            .bind(now)
            .fetch_one(&mut *transaction)
            .await?;
    if !accepted {
        return Err(AppError::Conflict("来源不可保留或期限未延长".into()));
    }
    crate::service::audit::AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut transaction,
            &principal,
            "remote.recording.hold_requested",
            "申请录像来源限期保留",
            &recording,
            &serde_json::json!({"request":id,"untilMs":request.until_ms}),
        )
        .await?;
    transaction.commit().await?;
    Ok(Json(ApiResponse::ok(
        serde_json::json!({"request":id,"state":"pending","untilMs":request.until_ms}),
    )))
}

async fn delete_recording(
    State(state): State<AppState>,
    Path(recording): Path<String>,
    headers: HeaderMap,
    Json(request): Json<RecordingPlaybackOpenRequest>,
) -> Result<Json<ApiResponse<()>>, AppError> {
    let principal = crate::service::iam::IamService::new(state.clone())
        .authenticate(&headers)
        .await?;
    let scope = format!("remote.recording.delete:{recording}");
    crate::service::auth::AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            request
                .authorization_token
                .as_deref()
                .ok_or(AppError::Unauthorized)?,
            &scope,
        )
        .await?;
    let mut transaction = state.data_access.database().begin().await?;
    let deleted = sqlx::query_scalar::<_, bool>("SELECT api.recordings_v2_delete($1,$2,$3)")
        .bind(&recording)
        .bind(&principal.user_id)
        .bind(crate::time::now_epoch_millis())
        .fetch_one(&mut *transaction)
        .await?;
    if !deleted {
        return Err(AppError::Conflict("录像仍在录制或不可删除".into()));
    }
    crate::service::audit::AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut transaction,
            &principal,
            "remote.recording.deleted",
            "删除录像及派生对象",
            &recording,
            &serde_json::json!({"recording":recording}),
        )
        .await?;
    transaction.commit().await?;
    Ok(Json(ApiResponse::ok(())))
}

async fn recording_audit_body(
    State(state): State<AppState>,
    Path((recording, object)): Path<(String, uuid::Uuid)>,
    headers: HeaderMap,
    Json(request): Json<crate::service::recording_audit::AuditBodyRequest>,
) -> Result<impl axum::response::IntoResponse, AppError> {
    crate::service::recording_audit::body(&state, &headers, &recording, object, request).await
}

async fn recording_audit_page(
    State(state): State<AppState>,
    Path(recording): Path<String>,
    headers: HeaderMap,
    Json(request): Json<crate::service::recording_audit::AuditPageRequest>,
) -> Result<impl axum::response::IntoResponse, AppError> {
    let page = crate::service::recording_audit::page(&state, &headers, &recording, request).await?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "private, no-store")],
        Json(ApiResponse::ok(page)),
    ))
}

async fn recording_export(
    State(state): State<AppState>,
    Path(recording_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    let owner = RemoteService::new(state.clone())
        .authorize_media(&headers, &recording_id)
        .await?;
    Ok(Json(ApiResponse::ok(
        crate::service::recordings::request_export(&state, &recording_id, &owner).await?,
    )))
}

async fn recording_export_stream(
    axum::Extension(principal): axum::Extension<crate::domain::iam::AuthorizedPrincipal>,
    State(state): State<AppState>,
    Path((recording_id, object)): Path<(String, uuid::Uuid)>,
    headers: HeaderMap,
) -> Result<axum::response::Response, AppError> {
    RemoteService::new(state.clone())
        .authorize_media(&headers, &recording_id)
        .await?;
    let grant = crate::service::recordings::export_grant(&state, &recording_id, object).await?;
    let length = grant
        .accepted_bytes
        .filter(|&n| n > 0)
        .ok_or(AppError::Internal)?;
    let stream = futures_util::stream::try_unfold(
        (
            state.clone(),
            recording_id,
            headers,
            grant.capability,
            grant.chunk_count,
            0_u64,
            object,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        ),
        move |(state, recording, headers, mut capability, count, next, object, mut refresh_at)| async move {
            if next == count {
                return Ok::<_, AppError>(None);
            }
            // 流式下载期间也检查撤权/会话过期，取消请求后不再读取后续分块。
            RemoteService::new(state.clone())
                .authorize_media(&headers, &recording)
                .await?;
            if tokio::time::Instant::now() >= refresh_at {
                let grant =
                    crate::service::recordings::export_grant(&state, &recording, object).await?;
                if grant.chunk_count != count || grant.accepted_bytes != Some(length) {
                    return Err(AppError::Internal);
                }
                capability = grant.capability;
                refresh_at = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            }
            let bytes =
                crate::service::storage_executor::StorageExecutorService::read_granted_chunk(
                    &capability,
                    next,
                )
                .await?;
            RemoteService::new(state.clone())
                .authorize_media(&headers, &recording)
                .await?;
            Ok(Some((
                bytes,
                (
                    state,
                    recording,
                    headers,
                    capability,
                    count,
                    next + 1,
                    object,
                    refresh_at,
                ),
            )))
        },
    );
    let stream = crate::service::recordings::guarded_download(
        state,
        principal,
        "GET:/api/v1/remote/recordings/{recordingId}/export/{objectId}",
        stream,
    )?;
    let response = axum::http::Response::builder()
        .header("content-type", "video/mp4")
        .header("cache-control", "private, no-store")
        .header("content-disposition", "attachment; filename=recording.mp4")
        .header("content-length", length)
        .body(axum::body::Body::from_stream(stream))
        .map_err(AppError::internal_from)?;
    Ok(response)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MediaPosition {
    #[serde(default)]
    position_ms: u64,
    #[serde(default)]
    next_sequence: Option<u64>,
}

async fn recording_manifest(
    State(state): State<AppState>,
    Path(recording_id): Path<String>,
    Query(query): Query<MediaPosition>,
    headers: HeaderMap,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    RemoteService::new(state.clone())
        .authorize_media(&headers, &recording_id)
        .await?;
    Ok(Json(ApiResponse::ok(
        crate::service::recordings::manifest(
            &state,
            &recording_id,
            query.position_ms,
            query.next_sequence,
        )
        .await?,
    )))
}

async fn recording_media(
    State(state): State<AppState>,
    Path((recording_id, object_id)): Path<(String, uuid::Uuid)>,
    method: axum::http::Method,
    headers: HeaderMap,
) -> Result<impl axum::response::IntoResponse, AppError> {
    RemoteService::new(state.clone())
        .authorize_media(&headers, &recording_id)
        .await?;
    let bytes = crate::service::recordings::media_object(&state, &recording_id, object_id).await?;
    Ok(super::recording_range::media_response(
        &method, &headers, bytes,
    ))
}

async fn open_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RemoteSessionOpenRequest>,
) -> Result<Json<ApiResponse<RemoteSessionOpenView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        RemoteService::new(state)
            .open_session(&headers, payload)
            .await?,
    )))
}

async fn session_state(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ApiResponse<RemoteSessionStateView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        RemoteService::new(state)
            .session_state(&headers, &session_id)
            .await?,
    )))
}

async fn close_session(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ApiResponse<RemoteSessionStateView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        RemoteService::new(state)
            .close_session(&headers, &session_id)
            .await?,
    )))
}

async fn list_recordings(
    State(state): State<AppState>,
    Query(query): Query<RecordingListQuery>,
    headers: HeaderMap,
) -> Result<Json<ApiResponse<RecordingListView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        RemoteService::new(state)
            .list_recordings(&headers, query)
            .await?,
    )))
}

async fn open_recording_playback(
    State(state): State<AppState>,
    Path(recording_id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<RecordingPlaybackOpenRequest>,
) -> Result<Json<ApiResponse<RecordingPlaybackOpenView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        RemoteService::new(state)
            .open_recording_playback(&headers, &recording_id, payload)
            .await?,
    )))
}
