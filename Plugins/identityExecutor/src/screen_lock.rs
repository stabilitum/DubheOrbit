use super::{
    App, PgConnection, Request, Response, clear_login_attempts, hash_password_with_budget,
    hmac_digest, is_session_digest, login_lock_until, now_millis, parse_payload,
    rate_limited_response, record_login_failure, valid_password_hash, valid_password_input,
    verify_password,
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetLock {
    session_id: String,
    current_password: String,
    lock_password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Unlock {
    marker: uuid::Uuid,
    session_id: String,
    lock_password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Lock {
    session_id: String,
    marker: uuid::Uuid,
}

pub(super) async fn lock(_app: &App, request: &Request, connection: &mut PgConnection) -> Response {
    let Ok(input) = parse_payload::<Lock>(request) else {
        return Response::error(&request.request_id, "invalid_request");
    };
    if !is_session_digest(&input.session_id) {
        return Response::error(&request.request_id, "invalid_request");
    }
    match sqlx::query_scalar::<_, Option<String>>("SELECT identity.lock_screen_session($1,$2,$3)")
        .bind(input.session_id)
        .bind(now_millis())
        .bind(input.marker)
        .fetch_one(connection)
        .await
    {
        Ok(Some(marker)) => {
            Response::ok_with_data(&request.request_id, serde_json::json!({"marker":marker}))
        }
        Ok(None) => Response::error(&request.request_id, "unauthorized"),
        Err(_) => Response::error(&request.request_id, "storage_error"),
    }
}

/// 两个动作由 RDaemon 通过已签名的 IPC 请求进入。凭据只在执行器内使用；
/// 最终写入由 SQL 再次核验会话、版本及验证时读取的哈希。
pub(super) async fn handle(
    app: &App,
    request: &Request,
    connection: &mut PgConnection,
) -> Response {
    let fail = |code| Response::error(&request.request_id, code);
    let (session, supplied, new_secret, marker) = match request.action.as_str() {
        "set_screen_lock" => {
            let Ok(input) = parse_payload::<SetLock>(request) else {
                return fail("invalid_request");
            };
            if !valid_password_input(&input.lock_password)
                || input.lock_password.chars().count()
                    < super::password_policy::PasswordPolicy::default().min_length as usize
            {
                return fail("password_policy");
            }
            (
                input.session_id,
                input.current_password,
                Some(input.lock_password),
                None,
            )
        }
        "unlock_screen" => {
            let Ok(input) = parse_payload::<Unlock>(request) else {
                return fail("invalid_request");
            };
            (
                input.session_id,
                input.lock_password,
                None,
                Some(input.marker),
            )
        }
        _ => return fail("invalid_request"),
    };
    if !is_session_digest(&session) || !valid_password_input(&supplied) {
        return fail("invalid_request");
    }
    let record = sqlx::query_as::<_, (String, String, Option<String>)>(
        "SELECT principal_id, password_hash, lock_hash FROM identity.screen_lock_secrets($1,$2)",
    )
    .bind(&session)
    .bind(now_millis())
    .fetch_optional(&mut *connection)
    .await;
    let (principal, login_hash, lock_hash) = match record {
        Ok(Some(row)) => row,
        Ok(None) => return fail("unauthorized"),
        Err(_) => return fail("storage_error"),
    };
    let expected = match new_secret {
        Some(_) => login_hash,
        None => match lock_hash {
            Some(hash) => hash,
            None => return fail("unauthorized"),
        },
    };
    if !valid_password_hash(&expected) {
        return fail("storage_error");
    }
    let Ok(key) = hmac_digest(
        &app.config.security.hmac_secret,
        "screen-lock-attempts",
        &principal,
    ) else {
        return fail("storage_error");
    };
    // 同一账号可有多个标签页和会话。事务锁使并发尝试也遵守相同的失败次数上限。
    let Ok(lock_id) = <[u8; 8]>::try_from(&key[..8]) else {
        return fail("storage_error");
    };
    if sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(i64::from_be_bytes(lock_id))
        .execute(&mut *connection)
        .await
        .is_err()
    {
        return fail("storage_error");
    }
    let now = now_millis();
    match login_lock_until(connection, &key, now).await {
        Ok(until) if until > now => return rate_limited_response(request, until, now),
        Ok(_) => {}
        Err(_) => return fail("storage_error"),
    }

    let Ok(permit) = Arc::clone(&app.password_checks).acquire_owned().await else {
        return fail("storage_error");
    };
    let hash = expected.clone();
    let verified = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_password(&supplied, &hash)
    })
    .await;
    match verified {
        Ok(true) => {}
        Ok(false) => {
            return if record_login_failure(app, connection, &key, "username", now_millis(), None)
                .await
                .is_ok()
            {
                fail("screen_lock_mismatch")
            } else {
                fail("storage_error")
            };
        }
        Err(_) => return fail("storage_error"),
    }

    let accepted = if let Some(new_secret) = new_secret {
        let Ok(Some(new_hash)) = hash_password_with_budget(app, new_secret, Vec::new()).await
        else {
            return fail("storage_error");
        };
        sqlx::query_scalar::<_, bool>("SELECT identity.set_screen_lock($1,$2,$3,$4)")
            .bind(&session)
            .bind(now_millis())
            .bind(&expected)
            .bind(new_hash)
            .fetch_one(&mut *connection)
            .await
    } else {
        sqlx::query_scalar::<_, bool>("SELECT identity.confirm_screen_unlock($1,$2,$3,$4)")
            .bind(&session)
            .bind(now_millis())
            .bind(&expected)
            .bind(marker)
            .fetch_one(&mut *connection)
            .await
    };
    match accepted {
        Ok(true) => match clear_login_attempts(connection, &key, None).await {
            Ok(()) => Response::ok(&request.request_id),
            Err(_) => fail("storage_error"),
        },
        Ok(false) => fail("unauthorized"),
        Err(_) => fail("storage_error"),
    }
}

#[cfg(test)]
mod tests {
    use super::{SetLock, Unlock};
    use crate::{GATEWAY_USER, RDAEMON_USER, action_allowed_for_peer};
    use serde_json::json;

    #[test]
    fn only_rdaemon_may_manage_lock_credentials() {
        for action in ["set_screen_lock", "unlock_screen"] {
            assert!(action_allowed_for_peer(RDAEMON_USER, action));
            assert!(!action_allowed_for_peer(GATEWAY_USER, action));
        }
    }

    #[test]
    fn lock_requests_reject_client_selected_identity_and_expiry() {
        assert!(
            serde_json::from_value::<SetLock>(json!({
                "sessionId": "session", "lockPassword": "example", "currentPassword": "current",
                "principalId": "selected"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<Unlock>(json!({
                "sessionId": "session", "lockPassword": "example", "expiresAt": 1
            }))
            .is_err()
        );
    }
}
