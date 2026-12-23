use axum::Json;
use axum::body::Body;
use axum::extract::{OriginalUri, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use uuid::Uuid;

use crate::response::ApiResponse;

pub const REQUEST_ID_HEADER: &str = "x-request-id";
#[cfg(feature = "iam-benchmark")]
tokio::task_local! {
    pub(crate) static DIRECTORY_SOURCE: std::cell::Cell<&'static str>;
}
const MIN_REQUEST_ID_BYTES: usize = 16;
const MAX_REQUEST_ID_BYTES: usize = 64;

/// 头像上传在认证提前返回前读完受限 body，避免代理把未读请求体转换为 502。
/// 只缓冲指定头像路径，最大内存由启动校验后的 limit 决定，不改变授权流程。
pub async fn buffer_avatar_upload(
    State((path, limit)): State<(String, usize)>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let original_path = request
        .extensions()
        .get::<OriginalUri>()
        .map(|uri| uri.0.path())
        .unwrap_or_else(|| request.uri().path());
    if original_path != path || request.method() != axum::http::Method::POST {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let mut stream = body.into_data_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ApiResponse::<()>::error(400, "invalid avatar request body")),
                )
                    .into_response();
            }
        };
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(ApiResponse::<()>::error(
                    413,
                    "avatar request body too large",
                )),
            )
                .into_response();
        }
        bytes.extend_from_slice(&chunk);
    }
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

/// Establishes one validated request identifier for logs, upstream correlation, and responses.
///
/// Contract:
/// - Nginx overwrites the public client's header before proxying to RDaemon.
/// - Direct loopback requests may supply a safe identifier; malformed values are replaced.
/// - The identifier is observability metadata and is never used for authentication or authorization.
/// - Complexity: O(n), where `n` is the supplied identifier length and `n <= 64`.
pub async fn attach_request_id(mut request: Request<Body>, next: Next) -> Response {
    let request_id = canonical_request_id(request.headers());
    request
        .headers_mut()
        .insert(REQUEST_ID_HEADER, request_id.clone());

    #[cfg(not(feature = "iam-benchmark"))]
    let mut response = next.run(request).await;
    #[cfg(feature = "iam-benchmark")]
    let mut response = DIRECTORY_SOURCE
        .scope(std::cell::Cell::new("unknown"), async {
            let started = std::time::Instant::now();
            let mut result = next.run(request).await;
            result.headers_mut().insert(
                "x-adms-server-us",
                HeaderValue::from(started.elapsed().as_micros() as u64),
            );
            result.headers_mut().insert(
                "x-adms-directory",
                HeaderValue::from_static(DIRECTORY_SOURCE.with(std::cell::Cell::get)),
            );
            result
        })
        .await;
    // 包括认证失败和错误响应。内容指纹静态资源的公开缓存由 HTTPS 边缘统一设置。
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    response.headers_mut().insert(REQUEST_ID_HEADER, request_id);
    response
}

/// Converts framework-generated text/empty errors into the shared JSON API envelope.
///
/// Contract:
/// - Existing JSON errors from application handlers are preserved.
/// - Internal framework details are discarded and replaced with status-specific generic messages.
/// - Safe response metadata such as `Allow` and `Retry-After` is preserved.
/// - Complexity: O(h), where `h` is response header count.
pub async fn normalize_error_response(request: Request<Body>, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let request_id = request
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unavailable")
        .to_string();
    let response = next.run(request).await;
    let status = response.status();
    if !status.is_client_error() && !status.is_server_error() {
        return response;
    }
    if response_has_json_content_type(response.headers()) {
        if status.is_server_error() {
            tracing::error!(
                method = %method,
                path = %path,
                request_id = %request_id,
                status = status.as_u16(),
                "request returned server error"
            );
        }
        return response;
    }

    let original_headers = response.headers().clone();
    let body = ApiResponse::<()>::error(status.as_u16(), public_status_message(status));
    let mut normalized = (status, Json(body)).into_response();
    for (name, value) in &original_headers {
        if name != CONTENT_TYPE && name != CONTENT_LENGTH {
            normalized.headers_mut().append(name, value.clone());
        }
    }
    normalized
}

fn canonical_request_id(headers: &HeaderMap) -> HeaderValue {
    let request_id = headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_request_id(value))
        .map(str::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    HeaderValue::from_str(&request_id).expect("validated or generated request identifier")
}

fn valid_request_id(value: &str) -> bool {
    (MIN_REQUEST_ID_BYTES..=MAX_REQUEST_ID_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn response_has_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.split(';').next().is_some_and(|media_type| {
                media_type.trim().eq_ignore_ascii_case("application/json")
            })
        })
}

fn public_status_message(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "bad request",
        StatusCode::UNAUTHORIZED => "authentication required",
        StatusCode::FORBIDDEN => "request forbidden",
        StatusCode::NOT_FOUND => "resource not found",
        StatusCode::METHOD_NOT_ALLOWED => "method not allowed",
        StatusCode::REQUEST_TIMEOUT => "request timeout",
        StatusCode::PAYLOAD_TOO_LARGE => "request body too large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported media type",
        StatusCode::UNPROCESSABLE_ENTITY => "invalid request payload",
        StatusCode::TOO_MANY_REQUESTS => "too many requests",
        StatusCode::BAD_GATEWAY => "backend gateway unavailable",
        StatusCode::SERVICE_UNAVAILABLE => "service unavailable",
        StatusCode::GATEWAY_TIMEOUT => "backend gateway timeout",
        _ if status.is_client_error() => "request rejected",
        _ => "internal server error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn avatar_body_is_buffered_before_authentication_rejects() {
        use tower::ServiceExt;

        let routes = axum::Router::new()
            .route(
                "/upload",
                axum::routing::post(|| async { StatusCode::UNAUTHORIZED }),
            )
            .layer(axum::middleware::from_fn_with_state(
                ("/api/v1/user-center/upload".to_string(), 128 * 1024),
                buffer_avatar_upload,
            ));
        let app = axum::Router::new().nest("/api/v1/user-center", routes);
        let response = app
            .oneshot(
                Request::post("/api/v1/user-center/upload")
                    .body(Body::from(vec![0_u8; 64 * 1024]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn avatar_buffer_rejects_oversize_body_before_handler() {
        use tower::ServiceExt;

        let routes = axum::Router::new()
            .route("/upload", axum::routing::post(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(
                ("/api/v1/user-center/upload".to_string(), 16),
                buffer_avatar_upload,
            ));
        let app = axum::Router::new().nest("/api/v1/user-center", routes);
        let response = app
            .oneshot(
                Request::post("/api/v1/user-center/upload")
                    .body(Body::from(vec![0_u8; 17]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn accepts_bounded_request_identifier() {
        assert!(valid_request_id("0123456789abcdef"));
        assert!(valid_request_id("019f-request_id-0123456789"));
    }

    #[test]
    fn rejects_unsafe_request_identifier() {
        assert!(!valid_request_id("short"));
        assert!(!valid_request_id("0123456789abcde/"));
        assert!(!valid_request_id(&"a".repeat(MAX_REQUEST_ID_BYTES + 1)));
    }
}
