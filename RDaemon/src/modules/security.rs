use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Map, Value};

use crate::error::AppError;
use crate::response::ApiResponse;
use crate::state::AppState;

/// Maximum accepted frontend security-report body size (bytes) after serialization. The report is
/// untrusted client telemetry, so it is bounded and never persisted to the audit source of truth.
const MAX_REPORT_BYTES: usize = 16 * 1024;

/// 单条上报记录允许出现的顶层字段（与前端 `AuditRecord` 一一对应）。
///
/// 该端点对 JWE 信封有受限豁免（见 `security::jwe`），因此必须自己把住形状：
/// 只接受固定字段集，杜绝把任意 JSON 当作透传通道。
const ALLOWED_REPORT_FIELDS: [&str; 5] = ["type", "timestamp", "detail", "url", "userAgent"];

/// 单次请求最多接受的记录条数。前端在页面卸载/定时 flush 时会批量发送。
const MAX_REPORT_RECORDS: usize = 32;

/// 全局速率窗口：每分钟最多接受的请求数。
///
/// **为何是全局而非按调用方**：本 handler 不持有会话标识，按调用方限流需要额外提取会话
/// 上下文。安全事件属**可丢弃遥测**，滥用时整体降级、避免日志被刷爆是可接受取舍；
/// 按会话限流列为后续增强（台账 FIX-16 残留项）。
const MAX_REPORTS_PER_WINDOW: u32 = 240;

/// 速率窗口长度（秒）。
const REPORT_WINDOW_SECONDS: i64 = 60;

/// 固定窗口计数器。用 `std::sync::Mutex` 而非异步锁：临界区只做几次整数运算，不跨 await。
#[derive(Debug, Default)]
struct ReportWindow {
    window_start: i64,
    count: u32,
}

static REPORT_WINDOW: std::sync::OnceLock<std::sync::Mutex<ReportWindow>> =
    std::sync::OnceLock::new();

/// 固定窗口判定的纯函数：可在不触碰全局状态的情况下被测试。
///
/// 语义：距窗口起点达到 `period` 秒即重置；未达上限则计数并放行。
fn window_allows(window: &mut ReportWindow, now: i64, limit: u32, period: i64) -> bool {
    if now.saturating_sub(window.window_start) >= period {
        window.window_start = now;
        window.count = 0;
    }
    if window.count >= limit {
        return false;
    }
    window.count += 1;
    true
}

/// 在固定窗口内登记一次上报；超限返回 `false`。
fn allow_report(now: i64) -> bool {
    let guard = REPORT_WINDOW.get_or_init(|| std::sync::Mutex::new(ReportWindow::default()));
    let Ok(mut window) = guard.lock() else {
        // 锁中毒（此前有人 panic 且持有锁）：拒绝本次上报，绝不放行。
        return false;
    };
    window_allows(
        &mut window,
        now,
        MAX_REPORTS_PER_WINDOW,
        REPORT_WINDOW_SECONDS,
    )
}

/// 校验单条记录：只允许固定字段集。
fn validate_record(record: &Map<String, Value>) -> Result<(), AppError> {
    for field in record.keys() {
        if !ALLOWED_REPORT_FIELDS.contains(&field.as_str()) {
            return Err(AppError::BadRequest(format!(
                "unexpected security report field: {field}"
            )));
        }
    }
    Ok(())
}

/// 校验上报体：单条对象或批量数组，字段与条数均受限。
fn validate_report(payload: &Value) -> Result<(), AppError> {
    match payload {
        Value::Object(record) => validate_record(record),
        Value::Array(records) => {
            if records.is_empty() {
                return Err(AppError::BadRequest(
                    "security report batch must not be empty".to_string(),
                ));
            }
            if records.len() > MAX_REPORT_RECORDS {
                return Err(AppError::BadRequest(
                    "security report batch too large".to_string(),
                ));
            }
            for record in records {
                let Value::Object(fields) = record else {
                    return Err(AppError::BadRequest(
                        "security report record must be an object".to_string(),
                    ));
                };
                validate_record(fields)?;
            }
            Ok(())
        }
        _ => Err(AppError::BadRequest(
            "security report must be an object or an array".to_string(),
        )),
    }
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/audit", post(report_audit))
}

/// Receives a frontend security event report (DOM integrity, resource integrity, etc.).
///
/// Contract:
/// - The payload is UNTRUSTED client telemetry: it is size-bounded, shape-whitelisted, rate
///   limited, logged as a structured `tracing` warning for observability, and deliberately NOT
///   written to the `audit_logs` source of truth (which only records server-owned, authenticated
///   mutations).
/// - This is the **only** path exempt from the `application/jose` requirement, because
///   `navigator.sendBeacon` cannot set custom headers and must deliver during page unload. The
///   exemption is bounded here: session required (catalog `Authenticated`), fixed field set,
///   record-count cap, body-size cap and a global rate window.
/// - Best-effort: returns 200 once the body is acceptable so the frontend's fire-and-forget
///   reporting loop never treats a normal report as a failure.
/// - Complexity: O(n) in serialized body size, bounded by `MAX_REPORT_BYTES`.
async fn report_audit(
    State(_state): State<AppState>,
    Json(payload): Json<Value>,
) -> Result<Json<ApiResponse<()>>, AppError> {
    let serialized = serde_json::to_string(&payload).unwrap_or_default();
    if serialized.len() > MAX_REPORT_BYTES {
        return Err(AppError::BadRequest(
            "security report payload too large".to_string(),
        ));
    }
    validate_report(&payload)?;
    if !allow_report(time::OffsetDateTime::now_utc().unix_timestamp()) {
        // 429 携带「多久后可重试」，便于调用方退避而不是立刻重试。
        return Err(AppError::TooManyRequests(REPORT_WINDOW_SECONDS as u64));
    }
    // 遥测内容来自客户端，URL、自由文本和嵌套字段均可能包含敏感值，只记录有界计数。
    let record_count = payload.as_array().map_or(1, Vec::len);
    tracing::warn!(
        target: "frontend_security",
        record_count,
        "received frontend security event report"
    );
    Ok(Json(ApiResponse::ok(())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record() -> Value {
        json!({
            "type": "dom_tamper",
            "timestamp": 1_700_000_000_000_i64,
            "detail": { "selector": "#app" },
            "url": "https://example.test/dashboard",
            "userAgent": "test-agent"
        })
    }

    #[test]
    fn accepts_a_single_well_formed_record() {
        assert!(validate_report(&record()).is_ok());
    }

    #[test]
    fn accepts_a_bounded_batch() {
        assert!(validate_report(&json!([record(), record()])).is_ok());
    }

    #[test]
    fn rejects_unknown_top_level_fields() {
        // JWE 豁免后该端点必须自己把住形状，不能变成任意 JSON 的透传通道。
        let mut payload = record();
        payload["unexpected"] = json!("x");
        assert!(validate_report(&payload).is_err());
    }

    #[test]
    fn rejects_unknown_fields_inside_a_batch_record() {
        let mut bad = record();
        bad["extra"] = json!(1);
        assert!(validate_report(&json!([record(), bad])).is_err());
    }

    #[test]
    fn rejects_empty_and_oversized_batches() {
        assert!(validate_report(&json!([])).is_err());
        let oversized = json!(vec![record(); MAX_REPORT_RECORDS + 1]);
        assert!(validate_report(&oversized).is_err());
        let allowed = json!(vec![record(); MAX_REPORT_RECORDS]);
        assert!(validate_report(&allowed).is_ok());
    }

    #[test]
    fn rejects_non_object_payloads() {
        assert!(validate_report(&json!("string")).is_err());
        assert!(validate_report(&json!(42)).is_err());
        assert!(validate_report(&json!([1, 2, 3])).is_err());
    }

    #[test]
    fn allows_up_to_the_limit_then_denies_within_the_window() {
        let mut window = ReportWindow::default();
        for _ in 0..5 {
            assert!(window_allows(&mut window, 1_000, 5, 60));
        }
        assert!(!window_allows(&mut window, 1_030, 5, 60));
    }

    #[test]
    fn resets_after_the_window_elapses() {
        let mut window = ReportWindow::default();
        for _ in 0..5 {
            assert!(window_allows(&mut window, 1_000, 5, 60));
        }
        assert!(window_allows(&mut window, 1_060, 5, 60));
        assert_eq!(window.count, 1, "窗口重置后计数应从 1 开始");
    }
}
