//! S3 与 MinIO 共用的 SigV4 Adapter。
//!
//! Target endpoint 可以采用虚拟主机或 path-style bucket；`base_path` 只允许受限相对段。
//! 凭据通过 `credential_ref` 派生的环境变量注入，不进入数据库、日志或任务错误。

use std::collections::BTreeMap;
use std::time::Duration;

use hmac::{Hmac, Mac};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use url::Url;

use super::{
    App, ClaimedJob, JobError, load_verified_ciphertext_chunks, normalize_target_base_path,
};

const MAX_CREDENTIAL_BYTES: usize = 256;
const REQUEST_TIMEOUT_SECONDS: u64 = 60;

struct S3Credentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    region: String,
}

pub(super) async fn execute(app: &App, job: &ClaimedJob) -> Result<(), JobError> {
    let endpoint = job
        .target_endpoint
        .as_deref()
        .ok_or(JobError::InvalidTarget)?;
    let credential_ref = job
        .credential_ref
        .as_deref()
        .ok_or(JobError::CredentialUnavailable)?;
    let credentials = load_credentials(credential_ref)?;
    let client = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECONDS))
        .build()
        .map_err(|_| JobError::AdapterUnavailable)?;
    match job.action.as_str() {
        "REPLICATE" | "REPAIR" => {
            let chunks = load_verified_ciphertext_chunks(app, job).await?;
            for chunk in chunks {
                let url = object_url(
                    endpoint,
                    &job.target_base_path,
                    job.operation_id,
                    chunk.sequence,
                )?;
                send_signed(
                    &client,
                    Method::PUT,
                    url.clone(),
                    Some(chunk.bytes),
                    Some(&chunk.ciphertext_sha256),
                    &credentials,
                )
                .await?;
                let response =
                    send_signed(&client, Method::HEAD, url, None, None, &credentials).await?;
                let remote_digest = response
                    .headers()
                    .get("x-amz-meta-ciphertext-sha256")
                    .and_then(|value| value.to_str().ok());
                if remote_digest != Some(chunk.ciphertext_sha256.as_str()) {
                    return Err(JobError::IntegrityMismatch);
                }
            }
            Ok(())
        }
        "DELETE" => {
            let sequences = sqlx::query_scalar::<_, i64>(
                "SELECT sequence FROM storage_chunks WHERE operation_id = $1 ORDER BY sequence",
            )
            .bind(job.operation_id)
            .fetch_all(&app.pool)
            .await
            .map_err(|_| JobError::StorageUnavailable)?;
            for sequence in sequences {
                let url = object_url(endpoint, &job.target_base_path, job.operation_id, sequence)?;
                send_signed(&client, Method::DELETE, url, None, None, &credentials).await?;
            }
            Ok(())
        }
        _ => Err(JobError::InvalidTarget),
    }
}

async fn send_signed(
    client: &Client,
    method: Method,
    url: Url,
    body: Option<Vec<u8>>,
    metadata_digest: Option<&str>,
    credentials: &S3Credentials,
) -> Result<reqwest::Response, JobError> {
    let payload_hash = body
        .as_deref()
        .map(sha256_hex)
        .unwrap_or_else(|| sha256_hex(&[]));
    let timestamp = OffsetDateTime::now_utc();
    let headers = signed_headers(
        &method,
        &url,
        &payload_hash,
        metadata_digest,
        timestamp,
        credentials,
    )?;
    let mut request = client.request(method.clone(), url).headers(headers);
    if let Some(body) = body {
        request = request.body(body);
    }
    let response = request
        .send()
        .await
        .map_err(|_| JobError::AdapterUnavailable)?;
    if response.status().is_success()
        || (method == Method::DELETE && response.status() == StatusCode::NOT_FOUND)
    {
        Ok(response)
    } else {
        Err(JobError::RemoteRejected)
    }
}

fn signed_headers(
    method: &Method,
    url: &Url,
    payload_hash: &str,
    metadata_digest: Option<&str>,
    timestamp: OffsetDateTime,
    credentials: &S3Credentials,
) -> Result<HeaderMap, JobError> {
    let host = canonical_host(url)?;
    let date = format!(
        "{:04}{:02}{:02}",
        timestamp.year(),
        u8::from(timestamp.month()),
        timestamp.day()
    );
    let amz_date = format!(
        "{date}T{:02}{:02}{:02}Z",
        timestamp.hour(),
        timestamp.minute(),
        timestamp.second()
    );
    let mut canonical = BTreeMap::from([
        ("host".to_string(), host),
        ("x-amz-content-sha256".to_string(), payload_hash.to_string()),
        ("x-amz-date".to_string(), amz_date.clone()),
    ]);
    if let Some(metadata_digest) = metadata_digest {
        canonical.insert(
            "x-amz-meta-ciphertext-sha256".to_string(),
            metadata_digest.to_string(),
        );
    }
    if let Some(session_token) = &credentials.session_token {
        canonical.insert("x-amz-security-token".to_string(), session_token.clone());
    }
    if canonical.values().any(|value| {
        value.is_empty()
            || value.len() > MAX_CREDENTIAL_BYTES * 4
            || value.contains('\r')
            || value.contains('\n')
    }) {
        return Err(JobError::CredentialUnavailable);
    }
    let signed_names = canonical.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_headers = canonical
        .iter()
        .map(|(name, value)| format!("{name}:{}\n", value.trim()))
        .collect::<String>();
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.as_str(),
        canonical_uri(url),
        url.query().unwrap_or(""),
        canonical_headers,
        signed_names,
        payload_hash
    );
    let scope = format!("{date}/{}/s3/aws4_request", credentials.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let date_key = hmac_sha256(
        format!("AWS4{}", credentials.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let region_key = hmac_sha256(&date_key, credentials.region.as_bytes());
    let service_key = hmac_sha256(&region_key, b"s3");
    let signing_key = hmac_sha256(&service_key, b"aws4_request");
    let signature = hex(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_names}, Signature={signature}",
        credentials.access_key_id
    );
    let mut headers = HeaderMap::new();
    for (name, value) in canonical {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| JobError::InvalidTarget)?;
        let value = HeaderValue::from_str(value.trim()).map_err(|_| JobError::InvalidTarget)?;
        headers.insert(name, value);
    }
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&authorization).map_err(|_| JobError::CredentialUnavailable)?,
    );
    Ok(headers)
}

fn object_url(
    endpoint: &str,
    base_path: &str,
    operation_id: uuid::Uuid,
    sequence: i64,
) -> Result<Url, JobError> {
    if sequence < 0 {
        return Err(JobError::InvalidTarget);
    }
    let mut url = Url::parse(endpoint).map_err(|_| JobError::InvalidTarget)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(JobError::InvalidTarget);
    }
    let base_path = normalize_target_base_path(base_path)?;
    let endpoint_path = url.path().trim_end_matches('/');
    let path = format!("{endpoint_path}/{base_path}/{operation_id}/{sequence:020}.chunk");
    url.set_path(&path);
    Ok(url)
}

fn canonical_host(url: &Url) -> Result<String, JobError> {
    let host = url.host_str().ok_or(JobError::InvalidTarget)?;
    match url.port() {
        Some(443) | None => Ok(host.to_string()),
        Some(port) => Ok(format!("{host}:{port}")),
    }
}

fn canonical_uri(url: &Url) -> String {
    let path = url.path();
    if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    }
}

fn load_credentials(credential_ref: &str) -> Result<S3Credentials, JobError> {
    if credential_ref.is_empty()
        || credential_ref.len() > 64
        || !credential_ref
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(JobError::CredentialUnavailable);
    }
    let required = |suffix: &str| {
        std::env::var(format!("{credential_ref}_{suffix}"))
            .ok()
            .filter(|value| !value.is_empty() && value.len() <= MAX_CREDENTIAL_BYTES)
            .ok_or(JobError::CredentialUnavailable)
    };
    let access_key_id = required("ACCESS_KEY_ID")?;
    let secret_access_key = required("SECRET_ACCESS_KEY")?;
    let session_token = std::env::var(format!("{credential_ref}_SESSION_TOKEN"))
        .ok()
        .filter(|value| !value.is_empty() && value.len() <= MAX_CREDENTIAL_BYTES * 4);
    let region = std::env::var(format!("{credential_ref}_REGION"))
        .unwrap_or_else(|_| "us-east-1".to_string());
    if region.is_empty()
        || region.len() > 64
        || !region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(JobError::CredentialUnavailable);
    }
    Ok(S3Credentials {
        access_key_id,
        secret_access_key,
        session_token,
        region,
    })
}

fn hmac_sha256(key: &[u8], value: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
    mac.update(value);
    mac.finalize().into_bytes().into()
}

fn sha256_hex(value: &[u8]) -> String {
    hex(&Sha256::digest(value))
}

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_url_requires_https_and_restricted_base_path() {
        let operation_id = uuid::Uuid::nil();
        assert!(object_url("http://minio.local/bucket", "recordings", operation_id, 0).is_err());
        assert!(
            object_url(
                "https://minio.local/bucket",
                "../recordings",
                operation_id,
                0
            )
            .is_err()
        );
        let url = object_url(
            "https://minio.local/bucket",
            "recordings/archive",
            operation_id,
            7,
        )
        .expect("受限 S3 目标应合法");
        assert_eq!(
            url.as_str(),
            "https://minio.local/bucket/recordings/archive/00000000-0000-0000-0000-000000000000/00000000000000000007.chunk"
        );
    }

    #[test]
    fn signing_is_deterministic_and_binds_metadata() {
        let credentials = S3Credentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "example-secret".to_string(),
            session_token: None,
            region: "us-east-1".to_string(),
        };
        let timestamp =
            OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("固定时间戳应合法");
        let url = Url::parse("https://bucket.example.com/a.chunk").expect("固定 URL 应合法");
        let first = signed_headers(
            &Method::PUT,
            &url,
            &"a".repeat(64),
            Some(&"b".repeat(64)),
            timestamp,
            &credentials,
        )
        .expect("签名应成功");
        let second = signed_headers(
            &Method::PUT,
            &url,
            &"a".repeat(64),
            Some(&"b".repeat(64)),
            timestamp,
            &credentials,
        )
        .expect("签名应成功");
        assert_eq!(first.get(AUTHORIZATION), second.get(AUTHORIZATION));
        assert!(
            first
                .get(AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains("x-amz-meta-ciphertext-sha256"))
        );
    }
}
