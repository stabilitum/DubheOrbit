//! 仅传递身份事件信封。主体、凭据及审计正文留在身份库。
use super::{PgConnection, Request, Response, now_millis, parse_payload};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    lease: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    lease: Uuid,
    events: Vec<Uuid>,
    committed: bool,
}

pub(super) async fn claim(request: &Request, connection: &mut PgConnection) -> Response {
    let Ok(Claim { lease }) = parse_payload(request) else {
        return Response::error(&request.request_id, "invalid_request");
    };
    if lease.is_nil() {
        return Response::error(&request.request_id, "invalid_request");
    }
    let result = sqlx::query_scalar::<_, serde_json::Value>(
        "SELECT coalesce(jsonb_agg(jsonb_build_object('eventId',event_id,
          'operationId',operation_id,'eventType',event_type,'schemaVersion',schema_version)), '[]')
         FROM identity.claim_outbox_events($1,$2,$2+30000::bigint,64)",
    )
    .bind(lease.to_string())
    .bind(now_millis())
    .fetch_one(connection)
    .await;
    match result {
        Ok(events) => Response::ok_with_data(&request.request_id, events),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

pub(super) async fn ack(request: &Request, connection: &mut PgConnection) -> Response {
    let Ok(ack) = parse_payload::<Ack>(request) else {
        return Response::error(&request.request_id, "invalid_request");
    };
    if ack.lease.is_nil() || !(1..=64).contains(&ack.events.len()) {
        return Response::error(&request.request_id, "invalid_request");
    }
    let sql = "SELECT identity.finish_identity_delivery($1,$2,$3,$4)";
    let result = sqlx::query_scalar::<_, bool>(sql)
        .bind(ack.lease.to_string())
        .bind(ack.events)
        .bind(ack.committed)
        .bind(now_millis())
        .fetch_one(connection)
        .await;
    match result {
        Ok(true) => Response::ok(&request.request_id),
        _ => Response::error(&request.request_id, "storage_error"),
    }
}
