//! 执行面 IPC 请求的签名信封（FIX-12）。
//!
//! 该模块是**签名算法与线路格式的单一事实源**：`service::storage_executor`（RDaemon 控制面）
//! 与 recordingsManager（录像/回放执行面）都必须经它构造请求，避免两处各写一份
//! 导致同一条 socket 上出现两种信封。
//!
//! ## 契约
//!
//! 线路格式为单行 JSON：
//! `{"requestId":…,"nonce":…,"iat":…,"exp":…,"signature":…,"request":{…}}`
//!
//! - `signature` = HMAC-SHA256(secret, JSON(信封去掉 signature))，base64url 无填充；
//! - SNMP 按对象键递归排序；存储与录像执行面沿用其原有线路编码；
//! - 时间窗 `MAX_CLOCK_SKEW_SECONDS`，与各执行面的校验值一致。
//!
//! 生成 `nonce` 使用 `Uuid::new_v4`（密码学安全随机源），长度 32 字符，满足执行面
//! 16–128 的要求；`requestId` 为带连字符的 UUID，满足 8–128 且字符集受限的要求。

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use hmac::Mac;
use serde::Serialize;
use serde_json::Value;

/// 信封有效期（秒）。必须与执行面的 `MAX_CLOCK_SKEW_SECONDS` 保持一致。
pub const MAX_CLOCK_SKEW_SECONDS: i64 = 30;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SignedEnvelope<'a, T> {
    request_id: String,
    nonce: String,
    iat: i64,
    exp: i64,
    signature: String,
    request: &'a T,
}

/// 当前 Unix 时间（秒）。取不到时返回 0，使 `exp <= now` 判定失败、请求被拒（fail-closed）。
pub fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// 构造可直接写入 socket 的签名载荷（含结尾换行）。
///
/// 调用方负责提供**该调用方身份对应的** secret；secret 为空视为配置错误。
pub fn sign_envelope<T: Serialize>(secret: &str, request: &T) -> anyhow::Result<Vec<u8>> {
    sign_with(secret, request, serde_json::to_vec)
}

/// 为 SNMP 发送方生成按对象键排序的信封；空密钥或无法编码的请求返回错误。
pub fn sign_canonical_envelope<T: Serialize>(secret: &str, request: &T) -> anyhow::Result<Vec<u8>> {
    sign_with(secret, request, canonical_json_bytes)
}

fn sign_with<T: Serialize>(
    secret: &str,
    request: &T,
    encode: impl FnOnce(&Value) -> serde_json::Result<Vec<u8>>,
) -> anyhow::Result<Vec<u8>> {
    if secret.is_empty() {
        anyhow::bail!("IPC 签名密钥不得为空");
    }
    let now = now_seconds();
    let mut envelope = SignedEnvelope {
        request_id: uuid::Uuid::new_v4().to_string(),
        nonce: uuid::Uuid::new_v4().simple().to_string(),
        iat: now,
        exp: now.saturating_add(MAX_CLOCK_SKEW_SECONDS),
        signature: String::new(),
        request,
    };
    let mut unsigned = serde_json::to_value(&envelope)?;
    unsigned
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("签名信封不是对象"))?
        .remove("signature");
    let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(secret.as_bytes())
        .map_err(|_| anyhow::anyhow!("IPC 签名密钥无效"))?;
    mac.update(&encode(&unsigned)?);
    envelope.signature =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    let mut payload = serde_json::to_vec(&envelope)?;
    payload.push(b'\n');
    Ok(payload)
}

/// 执行器反序列化后会重新构造 JSON 对象；递归按键排序保证两端 HMAC 输入一致。
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> serde_json::Result<Vec<u8>> {
    fn canonicalize(value: Value) -> Value {
        match value {
            Value::Object(object) => {
                let mut entries: Vec<_> = object.into_iter().collect();
                entries.sort_by(|left, right| left.0.cmp(&right.0));
                let mut sorted = serde_json::Map::new();
                for (key, value) in entries {
                    sorted.insert(key, canonicalize(value));
                }
                Value::Object(sorted)
            }
            Value::Array(values) => Value::Array(values.into_iter().map(canonicalize).collect()),
            value => value,
        }
    }
    serde_json::to_vec(&canonicalize(serde_json::to_value(value)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(payload: &[u8]) -> serde_json::Value {
        let text = std::str::from_utf8(payload).expect("utf8");
        serde_json::from_str(text.trim_end()).expect("json")
    }

    #[test]
    fn envelope_has_exactly_the_contract_fields() {
        let payload =
            sign_envelope("secret", &serde_json::json!({ "action": "health" })).expect("sign");
        let value = parse(&payload);
        let object = value.as_object().expect("object");

        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["exp", "iat", "nonce", "request", "requestId", "signature"]
        );
        assert!(payload.ends_with(b"\n"), "载荷必须以换行结尾");
    }

    #[test]
    fn timestamps_match_the_shared_skew_contract() {
        let payload = sign_envelope("secret", &()).expect("sign");
        let value = parse(&payload);
        let iat = value["iat"].as_i64().expect("iat");
        let exp = value["exp"].as_i64().expect("exp");
        assert_eq!(exp - iat, MAX_CLOCK_SKEW_SECONDS);
        assert!(iat > 0);
    }

    #[test]
    fn identifiers_satisfy_the_executor_length_bounds() {
        let payload = sign_envelope("secret", &()).expect("sign");
        let value = parse(&payload);
        let request_id = value["requestId"].as_str().expect("requestId");
        let nonce = value["nonce"].as_str().expect("nonce");

        // 执行面要求：requestId 8–128 且仅 [A-Za-z0-9._:-]；nonce 16–128。
        assert!((8..=128).contains(&request_id.len()));
        assert!(
            request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'_' | b'.' | b':'))
        );
        assert!((16..=128).contains(&nonce.len()));
    }

    #[test]
    fn each_envelope_is_unique() {
        let first = sign_envelope("secret", &()).expect("sign");
        let second = sign_envelope("secret", &()).expect("sign");
        assert_ne!(
            first, second,
            "nonce/requestId 必须每次不同，否则会被判重放"
        );
    }

    #[test]
    fn signature_covers_the_request_body() {
        let one = sign_envelope("secret", &serde_json::json!({ "action": "a" })).expect("sign");
        let two = sign_envelope("secret", &serde_json::json!({ "action": "b" })).expect("sign");
        assert_ne!(parse(&one)["signature"], parse(&two)["signature"]);
    }

    #[test]
    fn empty_secret_is_rejected() {
        assert!(sign_envelope("", &()).is_err());
    }
}
