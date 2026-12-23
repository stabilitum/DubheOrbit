use axum::{
    body::Bytes,
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::ops::Range;

// 只提供单个字节区间。未支持的单位、多段或格式错误按普通 GET 处理；有效但无交集才返回 416。
fn byte_interval(spec: &str, len: usize) -> Option<Range<usize>> {
    fn offset(s: &str) -> Option<usize> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(s.parse().unwrap_or(usize::MAX))
    }
    let (unit, spec) = spec.trim().split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (first, last) = spec.split_once('-')?;
    if first.is_empty() {
        return Some(len.saturating_sub(offset(last)?)..len);
    }
    let start = offset(first)?;
    let end = if last.is_empty() {
        len
    } else {
        let last = offset(last)?;
        if last < start {
            return None;
        }
        len.min(last.saturating_add(1))
    };
    Some(start.min(len)..end)
}

/// 对已鉴权、已解密且大小有界的单个媒体对象生成响应，不单独提供资源查询入口。
/// 没有可供比对的验证器，因此携带 If-Range 的请求回退为完整响应。
pub(super) fn media_response(method: &Method, headers: &HeaderMap, bytes: Vec<u8>) -> Response {
    let bytes = Bytes::from(bytes);
    let len = bytes.len();
    let all_ranges = headers.get_all(header::RANGE);
    let mut ranges = all_ranges.iter();
    let range = ranges
        .next()
        .filter(|_| {
            *method == Method::GET
                && !headers.contains_key(header::IF_RANGE)
                && ranges.next().is_none()
        })
        .and_then(|h| h.to_str().ok())
        .and_then(|s| byte_interval(s, len));
    let (status, content_range, body) = match range {
        Some(r) if r.is_empty() => (
            StatusCode::RANGE_NOT_SATISFIABLE,
            Some(format!("bytes */{len}")),
            Bytes::new(),
        ),
        Some(r) => (
            StatusCode::PARTIAL_CONTENT,
            Some(format!("bytes {}-{}/{len}", r.start, r.end - 1)),
            bytes.slice(r),
        ),
        None => (StatusCode::OK, None, bytes),
    };
    let mut response = (
        status,
        [
            (header::CONTENT_TYPE, "video/mp4"),
            (header::CACHE_CONTROL, "private, no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::ACCEPT_RANGES, "bytes"),
        ],
        body,
    )
        .into_response();
    if let Some(value) = content_range {
        response.headers_mut().insert(
            header::CONTENT_RANGE,
            value
                .parse()
                .expect("字节范围仅由数字和固定 ASCII 文本组成"),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn authorized_object_ranges_match_the_wire_body() {
        for (spec, conditional, status, range, body) in [
            ("bytes=1-3", false, 206, Some("bytes 1-3/5"), "bcd"),
            ("bytes=-2", false, 206, Some("bytes 3-4/5"), "de"),
            (
                "bytes=4-9999999999999999999999",
                false,
                206,
                Some("bytes 4-4/5"),
                "e",
            ),
            ("bytes=5-", false, 416, Some("bytes */5"), ""),
            ("bytes=-0", false, 416, Some("bytes */5"), ""),
            ("bytes=2-1", false, 200, None, "abcde"),
            ("bytes=0-1,3-4", false, 200, None, "abcde"),
            ("bytes=0-1", true, 200, None, "abcde"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::RANGE, spec.parse().unwrap());
            if conditional {
                headers.insert(header::IF_RANGE, "\"old\"".parse().unwrap());
            }
            let res = media_response(&Method::GET, &headers, b"abcde".to_vec());
            assert_eq!(res.status().as_u16(), status);
            assert_eq!(
                res.headers()
                    .get(header::CONTENT_RANGE)
                    .map(|h| h.to_str().unwrap()),
                range
            );
            assert_eq!(res.headers()[header::CACHE_CONTROL], "private, no-store");
            assert_eq!(
                to_bytes(res.into_body(), 5).await.unwrap().as_ref(),
                body.as_bytes()
            );
        }
    }
}
