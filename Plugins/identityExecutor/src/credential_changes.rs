use super::{
    App, Request, Response, hash_password_with_budget, is_safe_token, normalize_username,
    parse_payload, valid_password_input,
};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Prepare {
    operation_id: Uuid,
    actor: Option<String>,
    tenant_id: Option<Uuid>,
    invitation_id: Option<String>,
    policy: super::password_policy::PasswordPolicy,
    principal_id: Option<String>,
    expected: Option<i64>,
    username: String,
    password: String,
}

/// 历史读取和准备写入各自使用短连接。慢密码运算期间不持有连接和事务锁。
pub(super) async fn prepare(app: &App, request: &Request) -> Response {
    let fail = |code| Response::error(&request.request_id, code);
    let Ok(change) = parse_payload::<Prepare>(request) else {
        return fail("invalid_request");
    };
    let Some(login) = normalize_username(&change.username) else {
        return fail("invalid_request");
    };
    if change.operation_id.is_nil()
        || change.tenant_id.is_some_and(|id| id.is_nil())
        || change.actor.is_none() != change.invitation_id.is_some()
        || change.invitation_id.as_deref().is_some_and(|id| {
            !is_safe_token(id, 64) || change.tenant_id.is_none() || change.principal_id.is_some()
        })
        || change.username.trim() != change.username
        || change.principal_id.is_some() != change.expected.is_some()
        || change.expected.is_some_and(|v| v < 0)
        || change
            .principal_id
            .as_deref()
            .is_some_and(|v| !is_safe_token(v, 64))
        || change
            .actor
            .as_deref()
            .is_some_and(|v| !is_safe_token(v, 64))
        || !valid_password_input(&change.password)
        || !change.policy.valid()
    {
        return fail("invalid_request");
    }
    if !change.policy.accepts_password(&login, &change.password) {
        return fail("password_policy");
    }
    let previous = if let Some(id) = &change.principal_id {
        match sqlx::query_scalar::<_, String>(
            "SELECT * FROM identity.recent_password_hashes($1,$2)",
        )
        .bind(id)
        .bind(change.policy.history_count as i32)
        .fetch_all(&app.pool)
        .await
        {
            Ok(rows) if rows.iter().all(|v| super::valid_password_hash(v)) => rows,
            _ => return fail("storage_error"),
        }
    } else {
        Vec::new()
    };
    let hash = match hash_password_with_budget(app, change.password, previous).await {
        Ok(Some(hash)) => hash,
        Ok(None) => return fail("password_policy"),
        Err(_) => return fail("storage_error"),
    };
    match sqlx::query("SELECT identity.stage_password($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(change.operation_id)
        .bind(change.actor)
        .bind(change.principal_id)
        .bind(change.expected)
        .bind(change.username)
        .bind(hash)
        .bind(change.tenant_id)
        .bind(change.invitation_id)
        .execute(&app.pool)
        .await
    {
        Ok(_) => Response::ok(&request.request_id),
        Err(error) => match error.as_database_error().and_then(|e| e.code()).as_deref() {
            Some("40001" | "23505") => fail("credential_version_conflict"),
            _ => fail("storage_error"),
        },
    }
}
