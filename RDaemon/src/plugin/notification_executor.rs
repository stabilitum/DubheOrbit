//! NotificationExecutor 的受限 Unix socket 客户端。
//!
//! 每个调用服务只读取自己的 HMAC 凭据文件；服务端再通过 `peer_cred` 将该凭据与 Unix
//! 身份绑定。调用方不读取 NotificationExecutor 配置、adapter 凭据或其他服务的凭据。

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use uuid::Uuid;

use crate::error::AppError;

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_SOCKET_PATH: &str = "/run/devicemanage/notification-executor/control.sock";
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const REQUEST_TTL_SECONDS: i64 = 30;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

/// A single externally deliverable intent. The caller supplies a stable `idempotency_key` from
/// its durable outbox so a timeout after remote acceptance can safely be retried.
#[derive(Debug, Clone)]
pub struct DeliveryIntent<'a> {
    pub idempotency_key: &'a str,
    pub channel: &'a str,
    pub profile: &'a str,
    pub target: &'a str,
    pub subject: Option<&'a str>,
    pub body: &'a str,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub delivery_id: Option<String>,
    pub retryable: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Request<'a> {
    request_id: String,
    nonce: String,
    iat: i64,
    exp: i64,
    signature: String,
    action: &'static str,
    idempotency_key: &'a str,
    channel: &'a str,
    profile: &'a str,
    target: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a str>,
    body: &'a str,
}

#[derive(Clone)]
pub struct NotificationExecutorClient {
    socket_path: String,
    hmac_secret: String,
}

impl NotificationExecutorClient {
    /// Loads the caller-specific secret from a root-owned, non-symlink credential file.
    pub fn from_environment() -> Result<Self, AppError> {
        let socket_path = std::env::var("ADMS_NOTIFICATION_SOCKET_PATH")
            .unwrap_or_else(|_| DEFAULT_SOCKET_PATH.to_string());
        let credential_path = std::env::var("ADMS_NOTIFICATION_CREDENTIAL_PATH").map_err(|_| {
            AppError::Config("notification caller credential path is missing".to_string())
        })?;
        Self::from_credential_file(&socket_path, &credential_path)
    }

    pub fn from_credential_file(
        socket_path: &str,
        credential_path: &str,
    ) -> Result<Self, AppError> {
        if socket_path != DEFAULT_SOCKET_PATH || credential_path.is_empty() {
            return Err(AppError::Config(
                "notification executor client configuration is invalid".to_string(),
            ));
        }
        let path = Path::new(credential_path);
        let metadata = std::fs::symlink_metadata(path).map_err(|_| {
            AppError::Config("notification caller credential is unavailable".to_string())
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(AppError::Config(
                "notification caller credential is not a regular file".to_string(),
            ));
        }
        let hmac_secret = std::fs::read_to_string(path).map_err(|_| {
            AppError::Config("notification caller credential is unreadable".to_string())
        })?;
        let hmac_secret = hmac_secret.trim().to_string();
        if hmac_secret.len() < 32 || hmac_secret.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err(AppError::Config(
                "notification caller credential is invalid".to_string(),
            ));
        }
        Ok(Self {
            socket_path: socket_path.to_string(),
            hmac_secret,
        })
    }

    pub async fn send(&self, intent: DeliveryIntent<'_>) -> Result<DeliveryResponse, AppError> {
        let now = now_seconds();
        let mut request = Request {
            request_id: format!("notify-request-{}", Uuid::new_v4()),
            nonce: format!("notify-nonce-{}", Uuid::new_v4()),
            iat: now,
            exp: now.saturating_add(REQUEST_TTL_SECONDS),
            signature: String::new(),
            action: "send",
            idempotency_key: intent.idempotency_key,
            channel: intent.channel,
            profile: intent.profile,
            target: intent.target,
            subject: intent.subject,
            body: intent.body,
        };
        request.signature = sign_request(&request, &self.hmac_secret)?;
        self.exchange(&request).await
    }

    async fn exchange(&self, request: &Request<'_>) -> Result<DeliveryResponse, AppError> {
        let mut payload = serde_json::to_vec(request).map_err(AppError::internal_from)?;
        payload.push(b'\n');
        let socket_path = self.socket_path.clone();
        let exchange = async move {
            let mut stream = UnixStream::connect(&socket_path).await.map_err(|_| {
                AppError::Config("notification executor socket is unavailable".to_string())
            })?;
            stream.write_all(&payload).await.map_err(|_| {
                AppError::Config("notification executor socket write failed".to_string())
            })?;
            let response = crate::plugin::socket::read_control_line(stream, MAX_RESPONSE_BYTES)
                .await
                .map_err(|_| AppError::Config("通知执行面响应帧无效".to_string()))?;
            serde_json::from_slice::<DeliveryResponse>(&response).map_err(|_| {
                AppError::Config("notification executor response is invalid".to_string())
            })
        };
        tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
            .await
            .map_err(|_| AppError::Config("notification executor exchange timed out".to_string()))?
    }
}

fn sign_request(request: &Request<'_>, secret: &str) -> Result<String, AppError> {
    let mut unsigned = serde_json::to_value(request).map_err(AppError::internal_from)?;
    unsigned
        .as_object_mut()
        .ok_or(AppError::Internal)?
        .remove("signature");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(AppError::internal_from)?;
    mac.update(&serde_json::to_vec(&unsigned).map_err(AppError::internal_from)?);
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_changes_when_delivery_target_changes() {
        let request = Request {
            request_id: "notify-request-00000001".to_string(),
            nonce: "notify-nonce-00000001".to_string(),
            iat: 100,
            exp: 130,
            signature: String::new(),
            action: "send",
            idempotency_key: "dispatch-00000001",
            channel: "email",
            profile: "default",
            target: "ops@example.test",
            subject: Some("ADMS"),
            body: "CPU high",
        };
        let first = sign_request(&request, "a-very-long-test-secret-that-is-not-production")
            .expect("signature");
        let mut changed = request;
        changed.target = "other@example.test";
        let second = sign_request(&changed, "a-very-long-test-secret-that-is-not-production")
            .expect("signature");
        assert_ne!(first, second);
    }
}
