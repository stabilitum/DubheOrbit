use super::Reply;
use crate::{
    error::AppError,
    response::ApiResponse,
    security::{
        crypto::{generate_url_token, hmac_token_hash},
        op_token_scope::PERSONAL_APP_KEY_PREFIX,
    },
    service::auth::AuthService,
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NewKey {
    name: String,
    description: Option<String>,
    expires_at_ms: Option<i64>,
    op_token: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Proof {
    op_token: String,
}

pub(super) async fn issue(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<NewKey>,
) -> Reply {
    let name = body.name.trim();
    let description = body.description.as_deref().unwrap_or("").trim();
    if name.is_empty()
        || name.chars().count() > 100
        || description.chars().count() > 200
        || name
            .chars()
            .chain(description.chars())
            .any(char::is_control)
    {
        return Err(AppError::BadRequest("应用名称或描述无效".into()));
    }
    let expiry = body
        .expires_at_ms
        .map(|i| i.to_string())
        .unwrap_or_default();
    let hash = Sha256::digest(format!("{name}\0{description}\0{expiry}").as_bytes());
    change(
        state,
        headers,
        &body.op_token,
        Change::Issue {
            name,
            description,
            expires: body.expires_at_ms,
            hash: format!("{hash:x}"),
        },
    )
    .await
}
pub(super) async fn rotate(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(proof): Json<Proof>,
) -> Reply {
    change(state, headers, &proof.op_token, Change::Rotate(id)).await
}
pub(super) async fn disable(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(proof): Json<Proof>,
) -> Reply {
    change(state, headers, &proof.op_token, Change::Disable(id)).await
}
enum Change<'a> {
    Issue {
        name: &'a str,
        description: &'a str,
        expires: Option<i64>,
        hash: String,
    },
    Rotate(Uuid),
    Disable(Uuid),
}
async fn change(state: AppState, headers: HeaderMap, proof: &str, change: Change<'_>) -> Reply {
    let (action, id, binding, name, description, expires) = match change {
        Change::Issue {
            name,
            description,
            expires,
            hash,
        } => (
            "issue",
            Uuid::new_v4(),
            hash,
            Some(name),
            Some(description),
            expires,
        ),
        Change::Rotate(id) => ("rotate", id, id.to_string(), None, None, None),
        Change::Disable(id) => ("disable", id, id.to_string(), None, None, None),
    };
    let auth = AuthService::new(state.clone());
    let session = auth.current_session(&headers).await?;
    auth.consume_op_token(
        &headers,
        proof,
        &format!("{PERSONAL_APP_KEY_PREFIX}{action}:{binding}"),
    )
    .await?;
    let secret = (action != "disable")
        .then(|| generate_url_token(32))
        .transpose()?;
    let digest = secret
        .as_deref()
        .map(|raw| {
            hmac_token_hash(
                &state.config.backend.session.op_token_secret,
                super::machine::DIGEST_CONTEXT,
                raw,
            )
        })
        .transpose()?;
    // 公开标签只用于识别签发代次，不能用于机器认证。
    let issuance = digest.as_deref().map(|value| {
        format!(
            "{:x}",
            Sha256::digest(format!("ADMS personal app issuance v1:{value}"))
        )
    });
    let mut tx = state.data_access.database().begin().await?;
    let access_key = sqlx::query_scalar::<_, Option<Uuid>>(
        "SELECT api.change_personal_app_key($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(action)
    .bind(id)
    .bind(digest)
    .bind(name)
    .bind(description)
    .bind(expires)
    .bind(session.authz_version_snapshot)
    .bind(session.session_epoch)
    .fetch_one(&mut *tx)
    .await
    .map_err(
        |e| match e.as_database_error().and_then(|e| e.code()).as_deref() {
            Some("42501") => AppError::Forbidden("没有个人应用密钥管理权限".into()),
            Some("22023") => AppError::BadRequest("密钥参数或失效时间无效".into()),
            _ => AppError::from(e),
        },
    )?
    .ok_or_else(|| AppError::NotFound("应用不存在或已停用".into()))?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(match secret {
        Some(raw) => json!({"id":id,"accessKey":access_key,"secretKey":raw,"issuance":issuance}),
        None => json!({"disabled":true}),
    })))
}
