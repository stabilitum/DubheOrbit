use serde::Serialize;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::domain::iam::AuthorizedPrincipal;
use crate::error::AppError;
use crate::repository::audit::{AuditEvent, AuditRepository};
use crate::security::api_catalog::ApiEndpoint;
use crate::state::AppState;
use crate::time::now_epoch_millis;

/// Normalizes an optional audit-log query filter: trims, rejects overlong/control/markup input,
/// and collapses blank to None so it does not constrain the query.
fn normalize_audit_filter(
    value: Option<&str>,
    max_bytes: usize,
) -> Result<Option<String>, AppError> {
    match value {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(
            crate::security::input::normalize_required_single_line(raw, "audit filter", max_bytes)?,
        )),
        _ => Ok(None),
    }
}

const AUDIT_SOURCE: &str = "rdaemon";
const AUDIT_SOURCE_NAME: &str = "ADMS_RDaemon";
const BOOTSTRAP_BYPASS_EVENT: &str = "security.authz.bootstrap_admin_bypass";
const IAM_AUDIT_LEVEL: &str = "INFO";

#[derive(Clone)]
pub struct AuditService {
    repository: AuditRepository,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApiDecisionDetail<'a> {
    api_code: &'a str,
    method: &'a str,
    path_template: &'a str,
    module_code: &'a str,
    requires_op_token: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum ApiDecision {
    BootstrapBypass,
    DomainDenied,
    GrantDenied,
}

impl AuditService {
    pub fn new(state: AppState) -> Self {
        let repository = AuditRepository::new(state.data_access.database().clone());
        Self { repository }
    }

    /// 在已验证的请求上下文中持久化特权放行或授权拒绝；写入失败不能执行后续操作。
    /// 仅记录目录中的路由模板，实际 URL 可能含下载票据或目标资源标识。
    pub(crate) async fn record_api_decision(
        &self,
        principal: &AuthorizedPrincipal,
        endpoint: &ApiEndpoint,
        decision: ApiDecision,
    ) -> Result<(), AppError> {
        let detail = serde_json::to_string(&ApiDecisionDetail {
            api_code: endpoint.code,
            method: endpoint.method,
            path_template: endpoint.path,
            module_code: endpoint.module_code,
            requires_op_token: endpoint.requires_op_token,
        })
        .map_err(AppError::internal_from)?;
        let id = Uuid::new_v4().to_string();
        let (event_type, summary) = match decision {
            ApiDecision::BootstrapBypass => {
                (BOOTSTRAP_BYPASS_EVENT, "平台超管使用特权通过接口授权")
            }
            ApiDecision::DomainDenied => ("security.authz.domain_denied", "当前身份域无权使用接口"),
            ApiDecision::GrantDenied => ("security.authz.grant_denied", "角色未获接口授权"),
        };

        tracing::warn!(event_type, api_code = %endpoint.code, user_id = %principal.user_id, "接口授权决定");
        self.repository
            .create_event(AuditEvent {
                id: &id,
                level: "WARN",
                source: AUDIT_SOURCE,
                source_name: AUDIT_SOURCE_NAME,
                event_type,
                summary,
                username: Some(&principal.username),
                ip: None,
                detail: Some(&detail),
                timestamp: now_epoch_millis(),
                fingerprint: None,
                related_resource: Some(&principal.user_id),
            })
            .await
    }

    /// Returns one validated, clamped page of audit logs for the admin query API.
    ///
    /// Clamps `page` to >= 1 and `page_size` to `[1, MAX_AUDIT_PAGE_SIZE]`, normalizes filter
    /// strings, and rejects an inverted time range. Read-only; no side effects.
    pub async fn list_logs(
        &self,
        params: &crate::domain::audit::AuditLogQueryParams<'_>,
    ) -> Result<crate::domain::audit::AuditLogPageView, AppError> {
        const MAX_AUDIT_PAGE_SIZE: i64 = 200;
        const MAX_FILTER_BYTES: usize = 128;

        let page = params.page.unwrap_or(1).max(1);
        let page_size = params.page_size.unwrap_or(20).clamp(1, MAX_AUDIT_PAGE_SIZE);
        if let (Some(start), Some(end)) = (params.start_time, params.end_time)
            && start > end
        {
            return Err(AppError::BadRequest(
                "start time must not be after end time".to_string(),
            ));
        }

        let filter = crate::repository::audit::AuditLogFilter {
            level: normalize_audit_filter(params.level, MAX_FILTER_BYTES)?,
            source: normalize_audit_filter(params.source, MAX_FILTER_BYTES)?,
            event_type: normalize_audit_filter(params.event_type, MAX_FILTER_BYTES)?,
            keyword: normalize_audit_filter(params.keyword, MAX_FILTER_BYTES)?,
            start_time: params.start_time,
            end_time: params.end_time,
        };
        let offset = (page - 1).saturating_mul(page_size);
        let (records, total) = self
            .repository
            .list_events(&filter, page_size, offset)
            .await?;
        Ok(crate::domain::audit::AuditLogPageView {
            list: records.into_iter().map(Into::into).collect(),
            total,
            page,
            page_size,
        })
    }

    /// Records a sanitized IAM mutation in the same database transaction.
    ///
    /// Contract:
    /// - `detail` must not contain credentials, raw tokens, private keys, or session values.
    /// - Audit insertion failure aborts the caller's transaction.
    /// - `event_type`, `summary`, and `related_resource` must be server-owned values.
    /// - Complexity: O(n) JSON serialization plus one indexed audit insert.
    pub async fn record_iam_mutation_in_transaction<Detail: Serialize>(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        principal: &AuthorizedPrincipal,
        event_type: &'static str,
        summary: &'static str,
        related_resource: &str,
        detail: &Detail,
    ) -> Result<(), AppError> {
        let detail = serde_json::to_string(detail).map_err(AppError::internal_from)?;
        let id = Uuid::new_v4().to_string();
        self.repository
            .create_event_in_transaction(
                transaction,
                AuditEvent {
                    id: &id,
                    level: IAM_AUDIT_LEVEL,
                    source: AUDIT_SOURCE,
                    source_name: AUDIT_SOURCE_NAME,
                    event_type,
                    summary,
                    username: Some(&principal.username),
                    ip: None,
                    detail: Some(&detail),
                    timestamp: now_epoch_millis(),
                    fingerprint: None,
                    related_resource: Some(related_resource),
                },
            )
            .await
    }

    /// Records a self-service actor event (e.g. registration) inside an existing transaction.
    ///
    /// Contract:
    /// - The actor is identified by username only; no principal/session is required because the
    ///   account may have just been created in the same transaction.
    /// - `detail` must already be sanitized and must never contain passwords, invitation code
    ///   plaintext, or session tokens.
    /// - Complexity: O(1) serialization plus one audit insert; audit failure aborts the caller.
    pub async fn record_self_service_event_in_transaction<Detail: Serialize>(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        event_type: &'static str,
        summary: &'static str,
        username: &str,
        related_resource: &str,
        detail: &Detail,
    ) -> Result<(), AppError> {
        let detail = serde_json::to_string(detail).map_err(AppError::internal_from)?;
        let id = Uuid::new_v4().to_string();
        self.repository
            .create_event_in_transaction(
                transaction,
                AuditEvent {
                    id: &id,
                    level: IAM_AUDIT_LEVEL,
                    source: AUDIT_SOURCE,
                    source_name: AUDIT_SOURCE_NAME,
                    event_type,
                    summary,
                    username: Some(username),
                    ip: None,
                    detail: Some(&detail),
                    timestamp: now_epoch_millis(),
                    fingerprint: None,
                    related_resource: Some(related_resource),
                },
            )
            .await
    }
}
