//! 影子身份必须同时具有未锁定的父登录和有效的目标凭据。
use super::{PgConnection, Request, Response, is_session_digest, now_millis, parse_payload};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShadowRequest {
    action: String,
    session_id: String,
    shadow_id: Uuid,
    tenant_id: Option<Uuid>,
    subject_id: Option<String>,
    subject_version: Option<i64>,
}

pub(super) async fn manage(request: &Request, connection: &mut PgConnection) -> Response {
    let Ok(payload) = parse_payload::<ShadowRequest>(request) else {
        return Response::error(&request.request_id, "invalid_request");
    };
    let valid = match payload.action.as_str() {
        "start" | "check" => {
            payload.tenant_id.is_some_and(|id| !id.is_nil())
                && payload.subject_version.is_some_and(|version| version >= 0)
                && payload.subject_id.as_ref().is_some_and(|id| {
                    (1..=64).contains(&id.len()) && !id.chars().any(char::is_control)
                })
        }
        "end" => {
            payload.tenant_id.is_none()
                && payload.subject_version.is_none()
                && payload.subject_id.is_none()
        }
        _ => false,
    };
    if !valid || payload.shadow_id.is_nil() || !is_session_digest(&payload.session_id) {
        return Response::error(&request.request_id, "invalid_request");
    }
    let sql = "SELECT identity.manage_shadow_session($1,$2,$3,$4,$5,$6,$7)";
    let result = sqlx::query_scalar::<_, bool>(sql)
        .bind(&payload.action)
        .bind(&payload.session_id)
        .bind(payload.shadow_id)
        .bind(payload.tenant_id)
        .bind(payload.subject_id)
        .bind(payload.subject_version)
        .bind(now_millis())
        .fetch_one(&mut *connection)
        .await;
    match result {
        Ok(true) if payload.action == "check" => {
            super::session_response(request, connection, &payload.session_id, now_millis()).await
        }
        Ok(true) => Response::ok(&request.request_id),
        Ok(false) => Response::error(&request.request_id, "unauthorized"),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}
