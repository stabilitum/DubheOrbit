//! 只接受由控制面按登记代码解析出的租户 UUID。
use super::{PgConnection, Request, Response, normalize_username, parse_payload};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LoginIdentity {
    tenant_id: Option<Uuid>,
    username: String,
}

pub(super) async fn query(request: &Request, connection: &mut PgConnection) -> Response {
    let Ok(payload) = parse_payload::<LoginIdentity>(request) else {
        return Response::error(&request.request_id, "invalid_request");
    };
    let Some(username) = normalize_username(&payload.username) else {
        return Response::error(&request.request_id, "invalid_request");
    };
    let result = sqlx::query_scalar::<_, Option<String>>("SELECT identity.login_identity($1,$2)")
        .bind(payload.tenant_id)
        .bind(username)
        .fetch_one(connection)
        .await;
    let Ok(id) = result else {
        return Response::error(&request.request_id, "storage_error");
    };
    Response::ok_with_data(&request.request_id, serde_json::json!({"principalId":id}))
}
