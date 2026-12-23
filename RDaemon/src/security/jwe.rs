use std::fs;

use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{Method, Request};
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use deadpool_redis::redis::cmd;
use josekit::jwe::alg::ecdh_es::EcdhEsJweDecrypter;
use josekit::jwe::{self, ECDH_ES};
use josekit::jwk::Jwk;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::config::JweSection;
use crate::error::AppError;
use crate::http::defense::REQUEST_ID_HEADER;
use crate::state::AppState;

const JWE_CONTENT_TYPE: &str = "application/jose";
const JSON_CONTENT_TYPE: &str = "application/json";
const JWE_VERSION: u8 = 1;
const JWE_ALGORITHM: &str = "ECDH-ES";
const JWE_ENCRYPTION: &str = "A256GCM";
const JWE_TYPE: &str = "JWE";
const MAX_COMPACT_JWE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
struct DecryptionKey {
    kid: String,
    expires_at: Option<i64>,
    decrypter: EcdhEsJweDecrypter,
}

/// 统一的 JWE 请求解密边界。
///
/// 输入是 `application/jose` Compact JWE；输出是经算法、密钥、时间窗、HTTP 方法、路径、
/// 请求 ID 和 Redis nonce 校验后的原始 JSON 请求体。任何状态存储或解密异常都失败关闭。
#[derive(Clone)]
pub struct JweRequestProtector {
    enabled: bool,
    active_kid: String,
    public_jwk: Value,
    keys: Vec<DecryptionKey>,
    max_age_seconds: i64,
    clock_skew_seconds: i64,
    public_key_fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JwePublicKeyView {
    pub version: u8,
    pub algorithm: &'static str,
    pub encryption: &'static str,
    pub kid: String,
    pub max_age_seconds: i64,
    pub jwk: Value,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EncryptedRequestEnvelope {
    version: u8,
    kid: String,
    iat: i64,
    exp: i64,
    nonce: String,
    request_id: String,
    method: String,
    path: String,
    body: Value,
}

impl JweRequestProtector {
    pub fn from_config(config: &JweSection) -> anyhow::Result<Self> {
        if !config.enabled {
            anyhow::bail!(
                "backend.jwe.enabled=false is not supported; refusing to start without request encryption"
            );
        }
        validate_config(config)?;

        let public_jwk_bytes = fs::read(&config.public_jwk_path)?;
        let public_jwk = Jwk::from_bytes(&public_jwk_bytes)
            .map_err(|_| anyhow::anyhow!("backend.jwe.publicJwkPath is not a valid JWK"))?;
        validate_public_jwk(&public_jwk, &config.active_kid)?;

        let mut keys = Vec::with_capacity(1 + config.previous_keys.len());
        let active_key = load_key(&config.active_kid, &config.private_key_path, None)?;
        ensure_private_key_matches_public(
            &config.private_key_path,
            &config.active_kid,
            &public_jwk,
        )?;
        keys.push(active_key);
        for previous in &config.previous_keys {
            keys.push(load_key(
                &previous.kid,
                &previous.private_key_path,
                Some(previous.expires_at),
            )?);
        }

        Ok(Self {
            enabled: true,
            active_kid: config.active_kid.clone(),
            public_jwk: serde_json::to_value(&public_jwk)?,
            keys,
            max_age_seconds: config.max_age_seconds,
            clock_skew_seconds: config.clock_skew_seconds,
            public_key_fingerprint: public_key_fingerprint(&public_jwk)?,
        })
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }
    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }
    pub fn public_key_fingerprint(&self) -> &str {
        &self.public_key_fingerprint
    }

    pub fn public_key_view(&self) -> Result<JwePublicKeyView, AppError> {
        if !self.enabled {
            return Err(AppError::Config(
                "JWE request protection is disabled".to_string(),
            ));
        }
        Ok(JwePublicKeyView {
            version: JWE_VERSION,
            algorithm: JWE_ALGORITHM,
            encryption: JWE_ENCRYPTION,
            kid: self.active_kid.clone(),
            max_age_seconds: self.max_age_seconds,
            jwk: self.public_jwk.clone(),
        })
    }

    fn decrypt(
        &self,
        compact: &[u8],
        method: &Method,
        path: &str,
        request_id: &str,
        now: i64,
    ) -> Result<EncryptedRequestEnvelope, AppError> {
        let compact = std::str::from_utf8(compact)
            .map_err(|_| invalid_encrypted_request("invalid_utf8", method, path, request_id))?;
        let (plaintext, header) = jwe::deserialize_compact_with_selector(compact, |header| {
            if header.algorithm() != Some(JWE_ALGORITHM)
                || header.content_encryption() != Some(JWE_ENCRYPTION)
                || header.token_type() != Some(JWE_TYPE)
                || header.content_type() != Some(JSON_CONTENT_TYPE)
            {
                return Ok(None);
            }
            let Some(kid) = header.key_id() else {
                return Ok(None);
            };
            Ok(self
                .keys
                .iter()
                .find(|key| {
                    key.kid == kid && key.expires_at.is_none_or(|expires_at| now <= expires_at)
                })
                .map(|key| &key.decrypter as _))
        })
        .map_err(|_| invalid_encrypted_request("decrypt_failed", method, path, request_id))?;

        let envelope: EncryptedRequestEnvelope = serde_json::from_slice(&plaintext)
            .map_err(|_| invalid_encrypted_request("envelope_invalid", method, path, request_id))?;
        if header.key_id() != Some(envelope.kid.as_str()) {
            return Err(invalid_encrypted_request(
                "kid_mismatch",
                method,
                path,
                request_id,
            ));
        }
        validate_envelope(
            &envelope,
            method,
            path,
            request_id,
            now,
            self.max_age_seconds,
            self.clock_skew_seconds,
        )?;
        Ok(envelope)
    }
}

/// 前端安全审计上报的豁免后缀（FIX-16）。
const AUDIT_REPORT_SUFFIX: &str = "/security/audit";

/// 判断是否为「安全审计上报」的受限豁免请求。
///
/// 该端点由 `navigator.sendBeacon` 调用：**无法设置自定义请求头**，且必须在页面卸载的极短
/// 窗口内送达，无法可靠地先异步构造 JWE 信封。若不放行，请求会在本中间件被拒，
/// `report_audit` 永不执行——生产环境的安全事件将 100% 静默丢失。
///
/// 豁免面刻意收窄到**一条路径**（`POST <api_prefix>/security/audit`），其余
/// POST/PUT/PATCH/DELETE 仍强制 `application/jose`。该路径的额外约束由
/// `modules::security::report_audit` 承担：catalog 标记为 `Authenticated`（仍需会话）、
/// 顶层字段白名单、批量记录上限、包体上限与全局速率窗口。
fn is_audit_report_exemption(api_prefix: &str, method: &Method, path: &str) -> bool {
    if method != Method::POST {
        return false;
    }
    path.strip_prefix(api_prefix)
        .is_some_and(|rest| rest == AUDIT_REPORT_SUFFIX)
}

/// 在 axum JSON extractor 与鉴权中间件之前解密受保护请求体。
pub async fn decrypt_request(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    if !requires_encrypted_body(request.method()) {
        return Ok(next.run(request).await);
    }
    if is_audit_report_exemption(
        state.config.api_prefix(),
        request.method(),
        request.uri().path(),
    ) {
        return Ok(next.run(request).await);
    }
    if !state.jwe_request_protector.enabled {
        return Err(AppError::Config(
            "JWE request protection is disabled".to_string(),
        ));
    }
    if is_multipart(request.headers()) {
        return Ok(next.run(request).await);
    }
    if !has_jwe_content_type(request.headers()) {
        return Err(AppError::BadRequest(
            "encrypted request body is required".to_string(),
        ));
    }

    let (mut parts, body) = request.into_parts();
    let compact = to_bytes(body, MAX_COMPACT_JWE_BYTES).await.map_err(|_| {
        invalid_encrypted_request("body_read_failed", &parts.method, parts.uri.path(), "")
    })?;
    let request_id = parts
        .headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            invalid_encrypted_request("request_id_missing", &parts.method, parts.uri.path(), "")
        })?
        .to_string();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let request_target = parts
        .uri
        .path_and_query()
        .map_or(parts.uri.path(), |value| value.as_str());
    let envelope = state.jwe_request_protector.decrypt(
        &compact,
        &parts.method,
        request_target,
        &request_id,
        now,
    )?;
    consume_nonce(&state, &envelope, now).await?;

    let plaintext = serde_json::to_vec(&envelope.body).map_err(AppError::internal_from)?;
    parts.headers.insert(
        CONTENT_TYPE,
        JSON_CONTENT_TYPE.parse().expect("static content type"),
    );
    parts.headers.remove(CONTENT_LENGTH);
    Ok(next
        .run(Request::from_parts(parts, Body::from(plaintext)))
        .await)
}

async fn consume_nonce(
    state: &AppState,
    envelope: &EncryptedRequestEnvelope,
    now: i64,
) -> Result<(), AppError> {
    let digest = Sha256::digest(format!("{}:{}", envelope.kid, envelope.nonce).as_bytes());
    let digest = URL_SAFE_NO_PAD.encode(digest);
    let key = state.data_access.redis().key(&["jwe-replay", &digest])?;
    let ttl =
        u64::try_from((envelope.exp - now).max(1) + state.jwe_request_protector.clock_skew_seconds)
            .map_err(|_| {
                invalid_encrypted_request(
                    "nonce_ttl_invalid",
                    &Method::POST,
                    "",
                    &envelope.request_id,
                )
            })?;
    let mut connection = state.data_access.redis().acquire().await?;
    let result: Option<String> = cmd("SET")
        .arg(key.as_str())
        .arg("1")
        .arg("NX")
        .arg("EX")
        .arg(ttl)
        .query_async(&mut connection)
        .await
        .map_err(|error| AppError::Cache(error.to_string()))?;
    if result.as_deref() != Some("OK") {
        return Err(AppError::BadRequest(
            "encrypted request was already used".to_string(),
        ));
    }
    Ok(())
}

fn load_key(kid: &str, path: &str, expires_at: Option<i64>) -> anyhow::Result<DecryptionKey> {
    validate_kid(kid)?;
    let pem = fs::read(path)?;
    let mut decrypter = ECDH_ES
        .decrypter_from_pem(&pem)
        .map_err(|_| anyhow::anyhow!("backend.jwe private key is invalid"))?;
    decrypter.set_key_id(kid);
    Ok(DecryptionKey {
        kid: kid.to_string(),
        expires_at,
        decrypter,
    })
}

fn ensure_private_key_matches_public(path: &str, kid: &str, public: &Jwk) -> anyhow::Result<()> {
    let pem = fs::read(path)?;
    let mut decrypter = ECDH_ES
        .decrypter_from_pem(&pem)
        .map_err(|_| anyhow::anyhow!("backend.jwe private key is invalid"))?;
    decrypter.set_key_id(kid);
    let encrypter = ECDH_ES
        .encrypter_from_jwk(public)
        .map_err(|_| anyhow::anyhow!("backend.jwe public JWK is invalid"))?;
    let mut header = josekit::jwe::JweHeader::new();
    header.set_algorithm(JWE_ALGORITHM);
    header.set_content_encryption(JWE_ENCRYPTION);
    header.set_token_type(JWE_TYPE);
    header.set_content_type(JSON_CONTENT_TYPE);
    header.set_key_id(kid);
    let compact = jwe::serialize_compact(b"adms-jwe-startup-check", &header, &encrypter)
        .map_err(|_| anyhow::anyhow!("backend.jwe public JWK cannot encrypt"))?;
    jwe::deserialize_compact_with_selector(&compact, |candidate| {
        if candidate.key_id() == Some(kid) {
            Ok(Some(&decrypter as _))
        } else {
            Ok(None)
        }
    })
    .map_err(|_| anyhow::anyhow!("backend.jwe private key does not match public JWK"))?;
    Ok(())
}

fn public_key_fingerprint(jwk: &Jwk) -> anyhow::Result<String> {
    let value = serde_json::json!({
        "crv": jwk.curve(),
        "kty": jwk.key_type(),
        "x": jwk.parameter("x"),
        "y": jwk.parameter("y")
    });
    let canonical = serde_json::to_vec(&value)?;
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical)))
}

fn validate_config(config: &JweSection) -> anyhow::Result<()> {
    validate_kid(&config.active_kid)?;
    if config.max_age_seconds < 10 || config.max_age_seconds > 300 {
        anyhow::bail!("backend.jwe.maxAgeSeconds must be between 10 and 300");
    }
    if !(0..=30).contains(&config.clock_skew_seconds) {
        anyhow::bail!("backend.jwe.clockSkewSeconds must be between 0 and 30");
    }
    let mut kids = std::collections::HashSet::new();
    kids.insert(config.active_kid.as_str());
    for key in &config.previous_keys {
        validate_kid(&key.kid)?;
        if !kids.insert(key.kid.as_str()) {
            anyhow::bail!("backend.jwe key IDs must be unique");
        }
    }
    Ok(())
}

fn validate_kid(kid: &str) -> anyhow::Result<()> {
    if !(16..=128).contains(&kid.len())
        || !kid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        anyhow::bail!("backend.jwe key ID contains invalid characters or length");
    }
    Ok(())
}

fn validate_public_jwk(jwk: &Jwk, active_kid: &str) -> anyhow::Result<()> {
    if jwk.key_type() != "EC"
        || jwk.curve() != Some("P-256")
        || jwk.key_id() != Some(active_kid)
        || jwk.algorithm() != Some(JWE_ALGORITHM)
        || jwk.parameter("d").is_some()
    {
        anyhow::bail!(
            "backend.jwe public JWK must be an ECDH-ES P-256 public key matching activeKid"
        );
    }
    Ok(())
}

fn validate_envelope(
    envelope: &EncryptedRequestEnvelope,
    method: &Method,
    path: &str,
    request_id: &str,
    now: i64,
    max_age_seconds: i64,
    clock_skew_seconds: i64,
) -> Result<(), AppError> {
    let valid_nonce = (22..=86).contains(&envelope.nonce.len())
        && envelope
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if envelope.version != JWE_VERSION
        || !valid_nonce
        || envelope.request_id != request_id
        || envelope.method != method.as_str()
        || envelope.path != path
        || envelope.exp <= envelope.iat
        || envelope.exp - envelope.iat > max_age_seconds
        || envelope.iat > now + clock_skew_seconds
        || envelope.exp < now - clock_skew_seconds
    {
        return Err(invalid_encrypted_request(
            "binding_mismatch",
            method,
            path,
            request_id,
        ));
    }
    Ok(())
}

fn requires_encrypted_body(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn has_jwe_content_type(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|value| value.trim() == JWE_CONTENT_TYPE)
        })
}

fn is_multipart(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .to_ascii_lowercase()
                .starts_with("multipart/form-data;")
        })
}

fn invalid_encrypted_request(
    reason: &str,
    method: &Method,
    path: &str,
    request_id: &str,
) -> AppError {
    tracing::warn!(target = "adms_rdaemon::jwe", reason, method = %method, path, request_id, "JWE request rejected");
    AppError::BadRequest("invalid encrypted request".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use josekit::jwe::JweHeader;
    use josekit::jwk::{Jwk, P_256};

    fn envelope() -> EncryptedRequestEnvelope {
        EncryptedRequestEnvelope {
            version: 1,
            kid: "0123456789abcdef".to_string(),
            iat: 1_000,
            exp: 1_060,
            nonce: "0123456789abcdef012345".to_string(),
            request_id: "request-0123456789".to_string(),
            method: "POST".to_string(),
            path: "/api/v1/auth/login".to_string(),
            body: serde_json::json!({"username": "user"}),
        }
    }

    #[test]
    fn accepts_bound_fresh_envelope() {
        assert!(
            validate_envelope(
                &envelope(),
                &Method::POST,
                "/api/v1/auth/login",
                "request-0123456789",
                1_030,
                60,
                5,
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_cross_endpoint_and_expired_envelopes() {
        let envelope = envelope();
        assert!(
            validate_envelope(
                &envelope,
                &Method::POST,
                "/api/v1/auth/register",
                "request-0123456789",
                1_030,
                60,
                5,
            )
            .is_err()
        );
        assert!(
            validate_envelope(
                &envelope,
                &Method::POST,
                "/api/v1/auth/login",
                "request-0123456789",
                1_070,
                60,
                5,
            )
            .is_err()
        );
    }

    #[test]
    fn only_mutating_methods_require_jwe() {
        assert!(requires_encrypted_body(&Method::POST));
        assert!(requires_encrypted_body(&Method::DELETE));
        assert!(!requires_encrypted_body(&Method::GET));
        assert!(!requires_encrypted_body(&Method::OPTIONS));
    }

    #[test]
    fn decrypts_standard_ecdh_es_a256gcm_compact_jwe() {
        let mut private_key = Jwk::generate_ec_key(P_256).expect("generate P-256 key");
        private_key.set_key_id("0123456789abcdef");
        private_key.set_algorithm(JWE_ALGORITHM);
        let public_key = private_key.to_public_key().expect("derive public JWK");
        let mut decrypter = ECDH_ES
            .decrypter_from_jwk(&private_key)
            .expect("build decrypter");
        decrypter.set_key_id("0123456789abcdef");
        let encrypter = ECDH_ES
            .encrypter_from_jwk(&public_key)
            .expect("build encrypter");
        let mut header = JweHeader::new();
        header.set_algorithm(JWE_ALGORITHM);
        header.set_content_encryption(JWE_ENCRYPTION);
        header.set_token_type(JWE_TYPE);
        header.set_content_type(JSON_CONTENT_TYPE);
        header.set_key_id("0123456789abcdef");
        let payload = serde_json::to_vec(&envelope()).expect("serialize envelope");
        let compact =
            jwe::serialize_compact(&payload, &header, &encrypter).expect("serialize compact JWE");
        let protector = JweRequestProtector {
            enabled: true,
            active_kid: "0123456789abcdef".to_string(),
            public_jwk: serde_json::to_value(public_key).expect("serialize public JWK"),
            keys: vec![DecryptionKey {
                kid: "0123456789abcdef".to_string(),
                expires_at: None,
                decrypter,
            }],
            max_age_seconds: 60,
            clock_skew_seconds: 5,
            public_key_fingerprint: "test".to_string(),
        };

        let decrypted = protector
            .decrypt(
                compact.as_bytes(),
                &Method::POST,
                "/api/v1/auth/login",
                "request-0123456789",
                1_030,
            )
            .expect("decrypt standard compact JWE");
        assert_eq!(decrypted.body, serde_json::json!({"username": "user"}));
    }

    #[test]
    fn audit_report_exemption_is_limited_to_the_exact_post_path() {
        // 唯一被豁免的形态：POST 且路径完全等于 <prefix>/security/audit。
        assert!(is_audit_report_exemption(
            "/api/v1",
            &Method::POST,
            "/api/v1/security/audit"
        ));
    }

    #[test]
    fn audit_report_exemption_rejects_other_methods() {
        for method in [Method::GET, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(
                !is_audit_report_exemption("/api/v1", &method, "/api/v1/security/audit"),
                "{method} 不得被豁免"
            );
        }
    }

    #[test]
    fn audit_report_exemption_rejects_neighbouring_paths() {
        for path in [
            "/api/v1/security/audit/extra",
            "/api/v1/security/audits",
            "/api/v1/security",
            "/api/v1/other/security/audit",
            "/api/v2/security/audit",
            "/api/v1/security/audit/",
        ] {
            assert!(
                !is_audit_report_exemption("/api/v1", &Method::POST, path),
                "{path} 不得被豁免"
            );
        }
    }

    #[test]
    fn audit_report_exemption_follows_the_configured_prefix() {
        // 前缀可配置：豁免必须跟随配置，而不是硬编码 /api/v1。
        assert!(is_audit_report_exemption(
            "/internal",
            &Method::POST,
            "/internal/security/audit"
        ));
        assert!(!is_audit_report_exemption(
            "/api/v1",
            &Method::POST,
            "/internal/security/audit"
        ));
    }
}
