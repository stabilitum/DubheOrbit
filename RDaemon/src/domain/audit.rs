use serde::Serialize;

use crate::repository::audit::AuditLogRecord;

/// Single audit-log entry view, mirroring the frontend `AuditLog`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogView {
    pub id: String,
    pub level: String,
    pub source: String,
    pub source_name: String,
    pub event_type: String,
    pub summary: String,
    pub username: String,
    pub ip: String,
    pub fingerprint: Option<String>,
    pub detail: String,
    pub timestamp: i64,
    pub related_resource: Option<String>,
}

impl From<AuditLogRecord> for AuditLogView {
    fn from(record: AuditLogRecord) -> Self {
        Self {
            id: record.id,
            level: record.level,
            source: record.source,
            source_name: record.source_name,
            event_type: record.event_type,
            summary: record.summary,
            username: record.username.unwrap_or_else(|| "未记录".to_string()),
            ip: record.ip.unwrap_or_default(),
            fingerprint: record.fingerprint,
            detail: record.detail.unwrap_or_default(),
            timestamp: record.timestamp,
            related_resource: record.related_resource,
        }
    }
}

/// Raw, unvalidated audit-log query parameters as received from the admin API. Bundles the paging
/// and filter inputs so the service takes one cohesive request instead of many loose arguments;
/// `AuditService::list_logs` clamps paging, normalizes filters, and validates the time range.
#[derive(Debug, Default, Clone)]
pub struct AuditLogQueryParams<'a> {
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub level: Option<&'a str>,
    pub source: Option<&'a str>,
    pub event_type: Option<&'a str>,
    pub keyword: Option<&'a str>,
    pub start_time: Option<i64>,
    pub end_time: Option<i64>,
}

/// Paged audit-log response, mirroring the frontend `GetAuditLogsResponseData` payload.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogPageView {
    pub list: Vec<AuditLogView>,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
}
