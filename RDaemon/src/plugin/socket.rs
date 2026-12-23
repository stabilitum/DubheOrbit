//! Minimal Unix-domain-socket HTTP client for plugin control APIs.
//!
//! The SNMP-Watcher worker speaks a tiny HTTP/1.1 dialect over an `AF_UNIX` stream socket: the
//! daemon writes a single request line plus headers, the worker replies with `Connection: close`
//! and shuts the connection, so the response body is everything after the header terminator.
//!
//! This is intentionally not a general HTTP client — it avoids adding an HTTP client dependency
//! for a loopback, fixed-shape protocol. On non-Unix hosts the transport is unavailable and every
//! call returns [`AppError::NotImplemented`]; the code still compiles so Windows `cargo check`
//! passes while the real path is Linux-only.

use crate::error::AppError;

/// 读取一个换行结尾的控制响应；上限包含分隔符。超长或提前关闭返回 InvalidData。
#[cfg(unix)]
pub(crate) async fn read_control_line(
    stream: impl tokio::io::AsyncRead + Unpin,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    let mut reader = BufReader::new(stream.take((limit + 1) as u64));
    let mut bytes = Vec::new();
    reader.read_until(b'\n', &mut bytes).await?;
    if bytes.len() > limit || bytes.last() != Some(&b'\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC 响应超长或缺少分隔符",
        ));
    }
    Ok(bytes)
}

/// A parsed plugin control-API response: HTTP status code and raw body bytes as a string.
#[derive(Debug, Clone)]
pub struct PluginResponse {
    pub status: u16,
    pub body: String,
}

impl PluginResponse {
    /// Returns the body when the status is 2xx, otherwise a generic upstream error. Callers that
    /// need the raw status can inspect [`PluginResponse`] directly.
    pub fn ok_body(self) -> Result<String, AppError> {
        if (200..300).contains(&self.status) {
            Ok(self.body)
        } else {
            Err(AppError::Config(format!(
                "plugin control API returned status {}",
                self.status
            )))
        }
    }
}

/// Sends one request to a plugin control API over its Unix socket and returns the parsed response.
///
/// `method` is `GET` or `POST`; `path` is an absolute request path such as `/status`. The
/// connection uses `Host: localhost` and `Connection: close` so the worker closes the socket after
/// replying. `timeout` bounds the whole exchange.
#[cfg(unix)]
pub async fn request(
    socket_path: &str,
    method: &str,
    path: &str,
    timeout: std::time::Duration,
) -> Result<PluginResponse, AppError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    let socket_path = socket_path.to_string();
    let request_line = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );

    let exchange = async move {
        let mut stream = UnixStream::connect(&socket_path)
            .await
            .map_err(|error| AppError::Config(format!("plugin socket connect failed: {error}")))?;
        stream
            .write_all(request_line.as_bytes())
            .await
            .map_err(|error| AppError::Config(format!("plugin socket write failed: {error}")))?;
        stream
            .flush()
            .await
            .map_err(|error| AppError::Config(format!("plugin socket flush failed: {error}")))?;
        // Worker 每页最多 1000 条、每条最多 8192 字节，另留 HTTP 头与 JSON 信封空间。
        const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
        let mut raw = Vec::new();
        stream
            .take((MAX_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .await
            .map_err(|error| AppError::Config(format!("plugin socket read failed: {error}")))?;
        if raw.len() > MAX_RESPONSE_BYTES {
            return Err(AppError::Config("SNMP worker 响应超限".into()));
        }
        Ok::<Vec<u8>, AppError>(raw)
    };

    let raw = tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| AppError::Config("plugin socket exchange timed out".to_string()))??;
    parse_response(&raw)
}

#[cfg(not(unix))]
pub async fn request(
    _socket_path: &str,
    _method: &str,
    _path: &str,
    _timeout: std::time::Duration,
) -> Result<PluginResponse, AppError> {
    Err(AppError::NotImplemented(
        "plugin socket IPC requires a unix host",
    ))
}

/// Parses a minimal HTTP/1.1 response: status line + headers, blank line, then the body. Tolerant
/// of the worker's fixed output; rejects anything without a status line or header terminator.
#[cfg_attr(not(unix), allow(dead_code))]
fn parse_response(raw: &[u8]) -> Result<PluginResponse, AppError> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| AppError::Config("plugin response missing header terminator".to_string()))?;
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| AppError::Config("plugin response missing status line".to_string()))?;
    // Status line: HTTP/1.1 200 OK — the code is the second whitespace-separated token.
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| AppError::Config("plugin response has no status code".to_string()))?;
    Ok(PluginResponse {
        status,
        body: body.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn control_line_rejects_oversize_and_unterminated_frames() {
        assert_eq!(read_control_line(&b"ok\n"[..], 3).await.unwrap(), b"ok\n");
        assert!(read_control_line(&b"ok"[..], 3).await.is_err());
        assert!(read_control_line(&b"abcdefghij"[..], 3).await.is_err());
    }

    #[test]
    fn parses_status_and_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let response = parse_response(raw).expect("parse");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "{\"ok\":true}");
    }

    #[test]
    fn parses_non_2xx_status() {
        let raw = b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n{\"error\":\"not_found\"}";
        let response = parse_response(raw).expect("parse");
        assert_eq!(response.status, 404);
        assert!(response.ok_body().is_err());
    }

    #[test]
    fn rejects_malformed_response() {
        assert!(parse_response(b"garbage-without-terminator").is_err());
    }

    #[test]
    fn ok_body_returns_body_for_2xx() {
        let response = PluginResponse {
            status: 200,
            body: "{\"reloaded\":true}".to_string(),
        };
        assert_eq!(response.ok_body().unwrap(), "{\"reloaded\":true}");
    }
}
