pub(crate) mod defense;
pub mod health;

use std::time::Duration;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, MatchedPath};
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::{Router, middleware};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::modules;
use crate::security::authz;
use crate::state::AppState;

pub fn router(state: AppState) -> anyhow::Result<Router> {
    let api_prefix = state.config.api_prefix().to_string();
    let cors_layer = build_cors_layer(&state)?;
    let request_timeout = Duration::from_secs(state.config.backend.http.request_timeout_seconds);
    let transfer_route = format!("{api_prefix}/remote/sessions/{{session_id}}/files");
    let json_body_limit = state.config.backend.http.json_body_limit_bytes;
    // 外层限额是未声明专用限额的路由的默认值；内层 DefaultBodyLimit 会覆盖它，
    // 而非自动取较小值。Json 与 Multipart 均消费限额；logo 使用独立的配置值，
    // 由启动校验确保不超过 uploadBodyLimitBytes，业务层另行校验文件大小与类型。
    let logo_file_limit = state.config.backend.uploads.logo.max_bytes;
    let logo_body_limit = logo_file_limit
        .saturating_add(crate::config::AVATAR_MULTIPART_OVERHEAD_BYTES)
        .min(state.config.backend.http.upload_body_limit_bytes);
    // 用户头像的上限与 LOGO 同源（`backend.uploads.avatar.maxBytes`），同样由启动校验确保
    // 不超过 `uploadBodyLimitBytes`；业务层另行校验文件大小与 MIME（UPG-01 方案 A）。
    // multipart 还包含字段头、boundary 和 op_token；业务层仍按文件字节数执行 1.2 MiB 上限。
    let avatar_body_limit = state
        .config
        .backend
        .uploads
        .avatar
        .max_bytes
        .saturating_add(crate::config::AVATAR_MULTIPART_OVERHEAD_BYTES);
    let api = api_router(logo_body_limit, avatar_body_limit)
        .layer(DefaultBodyLimit::max(json_body_limit))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            authz::authorize_request,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            crate::security::jwe::decrypt_request,
        ))
        .route_layer(middleware::from_fn_with_state(
            (
                format!("{api_prefix}/user-center/upload-avatar"),
                avatar_body_limit,
            ),
            defense::buffer_avatar_upload,
        ));
    Ok(Router::new()
        .route("/internal/panel-access", axum::routing::get(panel_access))
        .route("/healthz/live", axum::routing::get(health::liveness))
        .route("/healthz/ready", axum::routing::get(health::readiness))
        .nest(&api_prefix, api)
        .with_state(state)
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &Request<Body>| {
                let request_id = request
                    .headers()
                    .get(defense::REQUEST_ID_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("unavailable");
                tracing::info_span!(
                    "http_request",
                    method = %request.method(),
                    uri = %request.uri().path(),
                    request_id = %request_id
                )
            }),
        )
        .layer(middleware::from_fn_with_state(
            (transfer_route, request_timeout),
            request_deadline,
        ))
        .layer(cors_layer)
        .layer(middleware::from_fn(defense::normalize_error_response))
        .layer(middleware::from_fn(defense::attach_request_id)))
}

/// 仅供本机 HTTPS 反向代理核验外部 Host。此端点不使用 Cookie 或转发头。
async fn panel_access(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> StatusCode {
    use crate::security::panel_origin::{normalize_origin, origin_matches_any};
    let mut hosts = headers.get_all(axum::http::header::HOST).iter();
    let Some(host) = hosts.next().and_then(|value| value.to_str().ok()) else {
        return StatusCode::FORBIDDEN;
    };
    let Some(origin) = normalize_origin(&format!("https://{host}")) else {
        return StatusCode::FORBIDDEN;
    };
    if hosts.next().is_some() {
        return StatusCode::FORBIDDEN;
    }
    let panel_ip = headers.get("x-adms-panel-ip").is_some_and(|v| v == "1");
    let source = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok()?.parse::<std::net::IpAddr>().ok());
    let ip_host = host
        .split(':')
        .next()
        .is_some_and(|h| h.parse::<std::net::IpAddr>().is_ok());
    match crate::service::system::SystemService::new(state)
        .get_panel_whitelist()
        .await
    {
        Ok(view)
            if panel_ip
                && source.is_some_and(|ip| {
                    view.entries.iter().any(|entry| {
                        entry.parse::<std::net::IpAddr>() == Ok(ip)
                            || crate::security::connection_target::Cidr::parse(entry)
                                .is_ok_and(|cidr| cidr.contains(ip))
                    })
                }) =>
        {
            StatusCode::NO_CONTENT
        }
        Ok(view) if !ip_host && origin_matches_any(&view.effective_origin_patterns, &origin) => {
            StatusCode::NO_CONTENT
        }
        Ok(_) => StatusCode::FORBIDDEN,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn request_deadline(
    axum::extract::State((route, default)): axum::extract::State<(String, Duration)>,
    req: Request<Body>,
    next: middleware::Next,
) -> axum::response::Response {
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    let timeout = if req.method() == Method::POST && path == Some(route.as_str()) {
        Duration::from_secs(900)
    } else {
        default
    };
    tokio::time::timeout(timeout, next.run(req))
        .await
        .unwrap_or_else(|_| StatusCode::REQUEST_TIMEOUT.into_response())
}

fn api_router(logo_body_limit: usize, avatar_body_limit: usize) -> Router<AppState> {
    Router::new()
        .route("/system/runtime", axum::routing::get(health::runtime))
        .route("/system/health", axum::routing::get(health::health))
        .nest("/auth", modules::auth::routes())
        .route(
            "/dashboard/overview",
            axum::routing::get(modules::dashboard::overview),
        )
        .route(
            "/dashboard/delegations/{consent}/overview",
            axum::routing::get(modules::dashboard::delegated_overview),
        )
        .nest("/open/app", modules::personal_apps::routes())
        .nest("/usage", modules::iam::routes())
        .nest("/notices", modules::tenant_notices::routes())
        .nest("/tenant", modules::tenant_directory::customer_routes())
        .nest("/platform", modules::tenant_directory::routes())
        .nest("/users", modules::users::routes())
        .nest(
            "/user-center",
            modules::user_center::routes(avatar_body_limit),
        )
        .nest("/my-assets", modules::assets::routes())
        .nest("/remote", modules::remote::routes())
        .nest("/snmp", modules::snmp::routes())
        .nest("/snmp/triggers", modules::snmp_trigger::routes())
        .nest("/snmp/action-rules", modules::snmp_action::routes())
        .nest("/idcl", modules::idcl::routes())
        .nest("/alerts", modules::alerts::routes())
        .nest("/storage", modules::storage::routes())
        .nest("/security", modules::security::routes())
        .nest("/system", modules::system::routes(logo_body_limit))
        .nest("/public", modules::system::public_routes())
}

/// Builds a CORS layer from validated configuration.
///
/// Contract:
/// - Disabled CORS produces a closed/default layer, not a permissive wildcard layer.
/// - Enabled CORS uses explicit origin, method and header allow-lists.
/// - Complexity: O(o + m + h + e), where `o`, `m`, `h`, and `e` are configured origin,
///   method, allowed-header, and exposed-header counts.
fn build_cors_layer(state: &AppState) -> anyhow::Result<CorsLayer> {
    let cors = &state.config.backend.cors;
    if !cors.enabled {
        return Ok(CorsLayer::new());
    }

    let origins = cors
        .allowed_origins
        .iter()
        .map(|origin| {
            HeaderValue::from_str(origin).map_err(|error| {
                anyhow::anyhow!("invalid backend.cors.allowedOrigins entry: {error}")
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let methods = cors
        .allowed_methods
        .iter()
        .map(|method| {
            method.parse::<Method>().map_err(|error| {
                anyhow::anyhow!("invalid backend.cors.allowedMethods entry: {error}")
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let headers = cors
        .allowed_headers
        .iter()
        .map(|header| {
            HeaderName::from_bytes(header.trim().as_bytes()).map_err(|error| {
                anyhow::anyhow!("invalid backend.cors.allowedHeaders entry: {error}")
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let exposed_headers = cors
        .exposed_headers
        .iter()
        .map(|header| {
            HeaderName::from_bytes(header.trim().as_bytes()).map_err(|error| {
                anyhow::anyhow!("invalid backend.cors.exposedHeaders entry: {error}")
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    Ok(CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods(methods)
        .allow_headers(headers)
        .expose_headers(exposed_headers)
        .allow_credentials(cors.allow_credentials)
        .max_age(Duration::from_secs(cors.max_age_seconds)))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::extract::{DefaultBodyLimit, Multipart};
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};
    use tower::ServiceExt;

    #[tokio::test]
    async fn only_file_post_uses_transfer_deadline() {
        async fn slow() {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }
        let files = "/remote/sessions/{session_id}/files";
        let app = Router::new()
            .nest(
                "/custom",
                Router::new()
                    .route(files, post(slow).get(slow))
                    .route("/other", post(slow)),
            )
            .layer(axum::middleware::from_fn_with_state(
                (
                    format!("/custom{files}"),
                    std::time::Duration::from_millis(1),
                ),
                super::request_deadline,
            ));
        for (method, uri, status) in [
            ("POST", "/custom/remote/sessions/id/files", StatusCode::OK),
            (
                "GET",
                "/custom/remote/sessions/id/files",
                StatusCode::REQUEST_TIMEOUT,
            ),
            ("POST", "/custom/other", StatusCode::REQUEST_TIMEOUT),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), status);
        }
    }

    /// 复现生产路由的默认限额与模块专用限额；后执行的内层覆盖请求扩展中的值。
    fn body_limit_layer(bytes: usize) -> DefaultBodyLimit {
        DefaultBodyLimit::max(bytes)
    }

    /// 必须真正消费 multipart 体：`Multipart` 是惰性 extractor，
    /// `DefaultBodyLimit` 只在请求体被实际轮询时才生效；若 handler 直接返回，
    /// 超限请求会得到 200 而不是 413。
    async fn accept_any_multipart(mut multipart: Multipart) -> Result<&'static str, StatusCode> {
        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?
        {
            let _ = field
                .bytes()
                .await
                .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        }
        Ok("ok")
    }

    fn global_then_route_router(global: usize, route: usize) -> Router {
        let nested = Router::new()
            .route("/upload", post(accept_any_multipart))
            .layer(body_limit_layer(route));
        Router::new()
            .nest("/api/v1", nested)
            .layer(body_limit_layer(global))
    }

    fn route_then_global_router(global: usize, route: usize) -> Router {
        let nested = Router::new()
            .route("/upload", post(accept_any_multipart))
            .layer(body_limit_layer(global));
        Router::new()
            .nest("/api/v1", nested)
            .layer(body_limit_layer(route))
    }

    /// 只有全局一层限制（对照：判断 `DefaultBodyLimit` 机制本身是否可用）。
    fn global_only_router(global: usize) -> Router {
        Router::new()
            .route("/api/v1/upload", post(accept_any_multipart))
            .layer(body_limit_layer(global))
    }

    /// 限制直接挂在同一条路由上（无嵌套，仅路由级）。
    fn route_only_router(route: usize) -> Router {
        Router::new()
            .route("/api/v1/upload", post(accept_any_multipart))
            .route_layer(body_limit_layer(route))
    }

    fn multipart_body(payload_bytes: usize) -> Vec<u8> {
        const BOUNDARY: &str = "admsboundary";
        let mut body = Vec::with_capacity(payload_bytes + 256);
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\
                 Content-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend(std::iter::repeat_n(b'x', payload_bytes));
        body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
        body
    }

    /// 支持省略长度头，确保限额也约束实际读取的字节数。
    async fn request_status_with_body(router: Router, body: Vec<u8>, with_length: bool) -> u16 {
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/upload")
            .header(
                axum::http::header::CONTENT_TYPE,
                "multipart/form-data; boundary=admsboundary",
            );
        let request = if with_length {
            request.header(axum::http::header::CONTENT_LENGTH, body.len().to_string())
        } else {
            request
        };
        let request = request.body(Body::from(body)).expect("build request");

        let response = router.oneshot(request).await.expect("oneshot");
        response.status().as_u16()
    }

    async fn request_status(router: Router, payload_bytes: usize) -> u16 {
        request_status_with_body(router, multipart_body(payload_bytes), true).await
    }

    /// 只有默认限额时，超限的 multipart 体必须被拒绝。
    #[tokio::test]
    async fn global_body_limit_rejects_oversized_multipart() {
        let status = request_status(global_only_router(1024), 4096).await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
            "全局 1024 字节上限必须拒绝 4096 字节的 multipart 体；得到 {status}"
        );
    }

    /// 机制自检：限制直接挂在同一条路由上（无嵌套）时同样必须拒绝。
    #[tokio::test]
    async fn route_body_limit_rejects_oversized_multipart() {
        let status = request_status(route_only_router(1024), 4096).await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
            "路由级 1024 字节上限必须拒绝 4096 字节的 multipart 体；得到 {status}"
        );
    }

    /// logo 专用限额可以大于外层 JSON 默认值，内层配置优先生效。
    #[tokio::test]
    async fn inner_upload_limit_overrides_smaller_outer_default() {
        let status = request_status(global_then_route_router(1024, 8192), 4096).await;
        assert_eq!(
            status,
            StatusCode::OK.as_u16(),
            "内层 8192 字节限额应覆盖外层 1024 字节默认值；得到 {status}"
        );
    }

    /// 交换限额声明所在层级后，仍由靠近 handler 的内层决定。
    #[tokio::test]
    async fn inner_default_overrides_smaller_outer_upload_limit() {
        let status = request_status(route_then_global_router(8192, 1024), 4096).await;
        assert_eq!(
            status,
            StatusCode::OK.as_u16(),
            "内层 8192 字节默认值应覆盖外层 1024 字节限额；得到 {status}"
        );
    }

    #[tokio::test]
    async fn smaller_inner_limit_rejects_oversized_multipart() {
        for router in [
            global_then_route_router(8192, 1024),
            route_then_global_router(1024, 8192),
        ] {
            assert_eq!(request_status(router, 4096).await, 413);
        }
    }

    /// multipart 限额包含边界与字段头，按完整请求体长度验证 ±1 字节。
    #[tokio::test]
    async fn multipart_limit_checks_exact_body_length_without_trusting_headers() {
        for payload_bytes in [0, 1024] {
            let body = multipart_body(payload_bytes);
            for with_length in [false, true] {
                for (limit, expected) in [
                    (body.len() - 1, 413),
                    (body.len(), 200),
                    (body.len() + 1, 200),
                ] {
                    let status = request_status_with_body(
                        global_then_route_router(64, limit),
                        body.clone(),
                        with_length,
                    )
                    .await;
                    assert_eq!(status, expected);
                }
            }
        }
    }

    #[tokio::test]
    async fn json_extractor_enforces_default_and_module_limits() {
        async fn accept_json(_: Json<serde_json::Value>) -> StatusCode {
            StatusCode::OK
        }

        for module_limit in [None, Some(8), Some(128)] {
            let mut nested = Router::new().route("/json", post(accept_json));
            if let Some(limit) = module_limit {
                nested = nested.layer(body_limit_layer(limit));
            }
            let router = Router::new()
                .nest("/api/v1", nested)
                .layer(body_limit_layer(64));
            for payload_bytes in [0, 64, 128] {
                let body = format!("\"{}\"", "x".repeat(payload_bytes));
                let expected = if body.len() > module_limit.unwrap_or(64) {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::OK
                };
                let request = Request::builder()
                    .method("POST")
                    .uri("/api/v1/json")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .expect("构造 JSON 请求");
                let response = router.clone().oneshot(request).await.expect("发送请求");
                assert_eq!(response.status(), expected);
            }
        }
    }
}
