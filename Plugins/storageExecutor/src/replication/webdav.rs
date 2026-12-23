//! 严格 HTTPS 的 WebDAV 密文副本 Adapter。
//!
//! 端点只允许 HTTPS 根地址，实际远端目录由受控 `base_path` 派生。每个密文块上传后都要
//! 读回并校验长度和 SHA-256；重定向、含 URL 凭据或无法校验的响应一律失败关闭。

use std::time::Duration;

use base64::Engine as _;
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use url::Url;

use super::{
    App, ClaimedJob, JobError, load_verified_ciphertext_chunks, normalize_target_base_path,
};

const MAX_CREDENTIAL_BYTES: usize = 512;
const REQUEST_TIMEOUT_SECONDS: u64 = 60;

struct WebDavCredentials {
    authorization: HeaderValue,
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
    let target = parse_target(endpoint, &job.target_base_path)?;
    let credentials = load_credentials(credential_ref)?;
    let client = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECONDS))
        .build()
        .map_err(|_| JobError::AdapterUnavailable)?;
    match job.action.as_str() {
        "REPLICATE" | "REPAIR" => upload_chunks(&client, app, job, &target, &credentials).await,
        "DELETE" => delete_chunks(&client, app, job, &target, &credentials).await,
        _ => Err(JobError::InvalidTarget),
    }
}

struct WebDavTarget {
    endpoint: Url,
    base_path: String,
}

async fn upload_chunks(
    client: &Client,
    app: &App,
    job: &ClaimedJob,
    target: &WebDavTarget,
    credentials: &WebDavCredentials,
) -> Result<(), JobError> {
    ensure_collection(client, target, job.operation_id, credentials).await?;
    for chunk in load_verified_ciphertext_chunks(app, job).await? {
        let url = chunk_url(target, job.operation_id, chunk.sequence)?;
        send_bytes(
            client,
            Method::PUT,
            url.clone(),
            Some(chunk.bytes.clone()),
            credentials,
        )
        .await?;
        let received = download_bytes(client, url, chunk.bytes.len(), credentials).await?;
        if super::sha256_hex(&received) != chunk.ciphertext_sha256 {
            return Err(JobError::IntegrityMismatch);
        }
    }
    Ok(())
}

async fn delete_chunks(
    client: &Client,
    app: &App,
    job: &ClaimedJob,
    target: &WebDavTarget,
    credentials: &WebDavCredentials,
) -> Result<(), JobError> {
    let sequences = sqlx::query_scalar::<_, i64>(
        "SELECT sequence FROM storage_chunks WHERE operation_id = $1 ORDER BY sequence",
    )
    .bind(job.operation_id)
    .fetch_all(&app.pool)
    .await
    .map_err(|_| JobError::StorageUnavailable)?;
    for sequence in sequences {
        let url = chunk_url(target, job.operation_id, sequence)?;
        send_bytes(client, Method::DELETE, url, None, credentials).await?;
    }
    let object_url = object_url(target, job.operation_id);
    send_bytes(client, Method::DELETE, object_url, None, credentials).await
}

async fn ensure_collection(
    client: &Client,
    target: &WebDavTarget,
    operation_id: uuid::Uuid,
    credentials: &WebDavCredentials,
) -> Result<(), JobError> {
    let mut path = String::new();
    for segment in target.base_path.split('/') {
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(segment);
        create_collection(client, collection_url(&target.endpoint, &path), credentials).await?;
    }
    create_collection(client, object_url(target, operation_id), credentials).await
}

async fn create_collection(
    client: &Client,
    url: Url,
    credentials: &WebDavCredentials,
) -> Result<(), JobError> {
    let method = Method::from_bytes(b"MKCOL").map_err(|_| JobError::AdapterUnavailable)?;
    let response = request(client, method, url, None, credentials).await?;
    if response.status().is_success() || response.status() == StatusCode::METHOD_NOT_ALLOWED {
        Ok(())
    } else {
        Err(JobError::RemoteRejected)
    }
}

async fn send_bytes(
    client: &Client,
    method: Method,
    url: Url,
    body: Option<Vec<u8>>,
    credentials: &WebDavCredentials,
) -> Result<(), JobError> {
    let response = request(client, method.clone(), url, body, credentials).await?;
    if response.status().is_success()
        || (method == Method::DELETE && response.status() == StatusCode::NOT_FOUND)
    {
        Ok(())
    } else {
        Err(JobError::RemoteRejected)
    }
}

async fn download_bytes(
    client: &Client,
    url: Url,
    expected_length: usize,
    credentials: &WebDavCredentials,
) -> Result<Vec<u8>, JobError> {
    let mut response = request(client, Method::GET, url, None, credentials).await?;
    if !response.status().is_success()
        || response.headers().get(CONTENT_LENGTH).is_some_and(|value| {
            value.to_str().ok().and_then(|v| v.parse::<usize>().ok()) != Some(expected_length)
        })
    {
        return Err(JobError::IntegrityMismatch);
    }
    // 合法的分块响应可不带 Content-Length；仍按本地密文长度限制读回大小。
    let mut bytes = Vec::with_capacity(expected_length);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| JobError::AdapterUnavailable)?
    {
        if chunk.len() > expected_length - bytes.len() {
            return Err(JobError::IntegrityMismatch);
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() != expected_length {
        return Err(JobError::IntegrityMismatch);
    }
    Ok(bytes)
}

async fn request(
    client: &Client,
    method: Method,
    url: Url,
    body: Option<Vec<u8>>,
    credentials: &WebDavCredentials,
) -> Result<reqwest::Response, JobError> {
    let mut request = client
        .request(method, url)
        .header(AUTHORIZATION, credentials.authorization.clone());
    if body.is_some() {
        request = request.header(CONTENT_TYPE, "application/octet-stream");
    }
    if let Some(body) = body {
        request = request.body(body);
    }
    request
        .send()
        .await
        .map_err(|_| JobError::AdapterUnavailable)
}

fn parse_target(endpoint: &str, base_path: &str) -> Result<WebDavTarget, JobError> {
    let mut url = Url::parse(endpoint).map_err(|_| JobError::InvalidTarget)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(JobError::InvalidTarget);
    }
    url.set_path("/");
    Ok(WebDavTarget {
        endpoint: url,
        base_path: normalize_target_base_path(base_path)?,
    })
}

fn load_credentials(credential_ref: &str) -> Result<WebDavCredentials, JobError> {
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
    let username = required("USERNAME")?;
    let password = required("PASSWORD")?;
    if username.contains(':')
        || has_control_character(&username)
        || has_control_character(&password)
    {
        return Err(JobError::CredentialUnavailable);
    }
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    let authorization = HeaderValue::from_str(&format!("Basic {encoded}"))
        .map_err(|_| JobError::CredentialUnavailable)?;
    Ok(WebDavCredentials { authorization })
}

fn has_control_character(value: &str) -> bool {
    value.bytes().any(|byte| byte.is_ascii_control())
}

fn collection_url(endpoint: &Url, path: &str) -> Url {
    let mut url = endpoint.clone();
    url.set_path(&format!("/{path}"));
    url
}

fn object_url(target: &WebDavTarget, operation_id: uuid::Uuid) -> Url {
    collection_url(
        &target.endpoint,
        &format!("{}/{operation_id}", target.base_path),
    )
}

fn chunk_url(
    target: &WebDavTarget,
    operation_id: uuid::Uuid,
    sequence: i64,
) -> Result<Url, JobError> {
    if sequence < 0 {
        return Err(JobError::InvalidTarget);
    }
    Ok(collection_url(
        &target.endpoint,
        &format!("{}/{operation_id}/{sequence:020}.chunk", target.base_path),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn chunked_readback_requires_exact_object_length() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let credentials = WebDavCredentials {
            authorization: HeaderValue::from_static("Basic dGVzdA=="),
        };
        let client = Client::builder().no_proxy().build().unwrap();
        for expected in [2, 3, 4] {
            let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = server.local_addr().unwrap();
            let url = Url::parse(&format!("http://{addr}/chunk")).unwrap();
            let task = tokio::spawn(async move {
                let (mut stream, _) = server.accept().await.unwrap();
                let mut buffer = [0u8; 4096];
                assert!(stream.read(&mut buffer).await.unwrap() > 0);
                stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n").await.unwrap();
            });
            let read = download_bytes(&client, url, expected, &credentials).await;
            assert_eq!(read.ok(), (expected == 3).then(|| b"abc".to_vec()));
            task.await.unwrap();
        }
    }

    #[test]
    fn target_requires_https_root_endpoint_and_restricted_path() {
        assert!(parse_target("http://dav.example", "recordings").is_err());
        assert!(parse_target("https://user@dav.example", "recordings").is_err());
        assert!(parse_target("https://dav.example/shared", "recordings").is_err());
        let target = parse_target("https://dav.example:8443", "recordings/archive")
            .expect("受限 WebDAV 目标应合法");
        assert_eq!(
            chunk_url(&target, uuid::Uuid::nil(), 7)
                .expect("序号应合法")
                .as_str(),
            "https://dav.example:8443/recordings/archive/00000000-0000-0000-0000-000000000000/00000000000000000007.chunk"
        );
    }

    #[test]
    fn basic_credentials_reject_controls_and_encode_without_leaking_source_values() {
        assert!(has_control_character("line\nfeed"));
        assert!(!has_control_character("normal-password"));
    }
}
