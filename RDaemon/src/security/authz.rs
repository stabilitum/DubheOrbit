use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::response::Response;

use crate::error::AppError;
use crate::security::api_catalog::{ApiAccess, find_endpoint, normalize_request_path};
use crate::service::audit::{ApiDecision, AuditService};
use crate::service::iam::IamService;
use crate::state::AppState;

/// Enforces RDaemon API authentication and API-grant authorization.
///
/// Contract:
/// - Public endpoints pass without database access.
/// - Authenticated endpoints require a valid main session.
/// - Permission endpoints require either a role effective API grant or bootstrap-admin bypass.
/// - Unregistered matched API routes are denied by default.
/// - Bootstrap-admin bypass is persisted to `audit_logs`; audit write failure denies the request.
/// - Complexity: O(1) catalog lookup for current catalog size, plus indexed database lookups.
pub async fn authorize_request(
    State(state): State<AppState>,
    mut request: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    let method = request.method().as_str().to_string();
    let path = normalize_request_path(request.uri().path(), state.config.api_prefix());
    let Some(endpoint) = find_endpoint(&method, &path) else {
        tracing::warn!(method = %method, "rejecting unregistered API route");
        return Err(AppError::Forbidden(
            "API route is not registered".to_string(),
        ));
    };

    if endpoint.access == ApiAccess::Public {
        return Ok(next.run(request).await);
    }

    // 此单一端点只接受应用凭据，应用查询结果不产生主会话或通用 Principal。
    if endpoint.code == "GET:/api/v1/open/app/self" {
        let identity = crate::modules::personal_apps::machine::authenticate(
            &state,
            request.headers(),
            request.uri().query().is_some(),
        )
        .await?;
        request.extensions_mut().insert(identity);
        return Ok(next.run(request).await);
    }

    let iam_service = IamService::new(state.clone());
    let principal = iam_service.authenticate(request.headers()).await?;
    if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        crate::service::auth::require_session_csrf(
            &state.config.backend.session,
            request.headers(),
        )?;
    }

    // 视图摘要只能拒绝过期页面的请求，不能代替 Cookie 或选择目标租户。
    let mut views = request.headers().get_all("x-adms-session-view").iter();
    if let Some(view) = views.next()
        && (view.as_bytes() != principal.session_id.as_bytes() || views.next().is_some())
    {
        return Err(AppError::Unauthorized);
    }

    if principal.screen_lock_id.is_some()
        && !matches!(
            endpoint.code,
            "GET:/api/v1/users/me"
                | "GET:/api/v1/auth/session-status"
                | "POST:/api/v1/auth/screen-lock"
                | "POST:/api/v1/auth/screen-unlock"
                | "POST:/api/v1/auth/logout"
        )
    {
        return Err(AppError::ScreenLocked);
    }

    if principal.pwd_expired
        && !matches!(
            endpoint.code,
            "GET:/api/v1/users/me"
                | "GET:/api/v1/user-center/info"
                | "GET:/api/v1/user-center/avatar"
                | "POST:/api/v1/user-center/change-password"
                | "POST:/api/v1/auth/authorize"
                | "POST:/api/v1/auth/activity"
                | "POST:/api/v1/auth/logout"
                | "GET:/api/v1/auth/session-status"
                | "POST:/api/v1/auth/session-refresh"
        )
    {
        return Err(AppError::Forbidden("密码已到期，请先修改密码".into()));
    }
    let context = crate::security::audit_context::AuditContext {
        actor_id: principal.user_id.clone(),
        tenant_id: principal.tenant_id,
        request_id: request
            .headers()
            .get(crate::http::defense::REQUEST_ID_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
        // 与身份域闸的平台管理员判定保持一致：只有 bootstrap 管理员跨租户读取 IAM。
        platform_scope: principal.bootstrap_admin,
    };
    let sid = principal.shadow_id;
    let session_digest = principal.session_id.clone();
    let revision = crate::security::audit_context::SessionRevision {
        version: principal.authz_version,
        epoch: principal.session_epoch,
        expires_at: principal.session_expires_at,
    };
    let action_state = state.clone();
    let dispatch = async move {
        let decision = if (sid.is_some() && !shadow_allows(endpoint.method, endpoint.path))
            || !domain_allows(
                endpoint.code,
                principal.tenant_id.is_some(),
                principal.bootstrap_admin,
            ) {
            Some(ApiDecision::DomainDenied)
        } else if endpoint.access == ApiAccess::Permission
            && !iam_service.has_api_grant(&principal, endpoint.code).await?
        {
            Some(if principal.bootstrap_admin {
                ApiDecision::BootstrapBypass
            } else {
                ApiDecision::GrantDenied
            })
        } else {
            None
        };
        if let Some(decision) = decision {
            AuditService::new(state)
                .record_api_decision(&principal, endpoint, decision)
                .await?;
            match decision {
                ApiDecision::DomainDenied => {
                    return Err(AppError::Forbidden("当前身份域无权使用该接口".into()));
                }
                ApiDecision::GrantDenied => {
                    return Err(AppError::Forbidden("API grant is required".into()));
                }
                ApiDecision::BootstrapBypass => {}
            }
        }
        request.extensions_mut().insert(principal);
        Ok(next.run(request).await)
    };
    crate::security::audit_context::scope(context, async move {
        let Some(sid) = sid else {
            let scoped = crate::security::audit_context::SESSION.scope(revision, dispatch);
            return crate::security::audit_context::SESSION_DIGEST
                .scope(session_digest, scoped)
                .await;
        };
        crate::security::audit_context::SHADOW
            .scope(sid, async move {
                let path_ids: Vec<&str> = endpoint
                    .path
                    .split('/')
                    .zip(path.split('/'))
                    .filter_map(|(template, actual)| {
                        (template.starts_with('{')
                            && actual.len() <= 64
                            && actual
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)))
                        .then_some(actual)
                    })
                    .collect();
                let detail = serde_json::json!({"api":endpoint.code,"objects":path_ids});
                let record = |action: &'static str, detail: serde_json::Value| {
                    let state = action_state.clone();
                    async move {
                        let mut tx = state.data_access.database().begin().await?;
                        sqlx::query("SELECT api.shadow_event($1,$2,$3,$4)")
                            .bind(sid)
                            .bind(action)
                            .bind(endpoint.name)
                            .bind(detail)
                            .execute(&mut *tx)
                            .await?;
                        tx.commit().await?;
                        Ok::<_, AppError>(())
                    }
                };
                record("shadow.request", detail.clone()).await?;
                let response = dispatch.await.unwrap_or_else(IntoResponse::into_response);
                // 退出单独在撤销事务写入终态，操作结束后影子身份已经失效。
                if (endpoint.path != "/api/v1/platform/shadow"
                    && endpoint.path != "/api/v1/auth/logout")
                    || !response.status().is_success()
                {
                    let mut result = detail;
                    result["status"] = response.status().as_u16().into();
                    record("shadow.result", result).await?;
                }
                Ok(response)
            })
            .await
    })
    .await
}

// 影子会话不能读取操作者被隔离的审计数据，也不能为目标用户重建长期凭据或授权。
fn shadow_allows(method: &str, path: &str) -> bool {
    if path.contains("/delegations/") || path.contains("/recordings") {
        return false;
    }
    if method == "GET"
        && (path.starts_with("/api/v1/my-assets/")
            || path.starts_with("/api/v1/usage/")
            || path.starts_with("/api/v1/alerts/")
            || path.starts_with("/api/v1/notices"))
    {
        return true;
    }
    matches!(
        path,
        "/api/v1/platform/shadow"
            | "/api/v1/platform/shadow/events"
            | "/api/v1/users/me"
            | "/api/v1/auth/activity"
            | "/api/v1/auth/session-status"
            | "/api/v1/auth/session-refresh"
            | "/api/v1/auth/authorize"
            | "/api/v1/auth/logout"
            | "/api/v1/dashboard/overview"
            | "/api/v1/user-center/avatar"
            | "/api/v1/my-assets/devices/{id}"
            | "/api/v1/my-assets/devices/{id}/monitoring"
            | "/api/v1/notices/{id}/read"
    ) || (method == "GET" && path == "/api/v1/user-center/info")
        || path.starts_with("/api/v1/remote/sessions")
        || path.starts_with("/api/v1/remote/database-")
}

// 只有完成租户隔离的业务接口才加入。角色授权和平台管理员特权不能跨过这道边界。
pub(crate) fn domain_allows(code: &str, tenant: bool, platform_admin: bool) -> bool {
    if tenant == platform_admin {
        return false;
    }
    match code {
        "GET:/api/v1/dashboard/overview"
        | "POST:/api/v1/platform/tenants/{id}/shadow"
        | "POST:/api/v1/platform/shadow/events"
        | "DELETE:/api/v1/platform/shadow"
        | "POST:/api/v1/platform/tenants/{id}/visit"
        | "GET:/api/v1/platform/tenant-visit"
        | "DELETE:/api/v1/platform/tenant-visit/{id}"
        | "POST:/api/v1/tenant/customers/{id}/devices"
        | "GET:/api/v1/dashboard/delegations/{consent}/overview"
        | "GET:/api/v1/notices/delegations/{consent}"
        | "GET:/api/v1/notices/delegations/{consent}/{id}"
        | "POST:/api/v1/notices/delegations/{consent}/{id}/read"
        | "GET:/api/v1/user-center/business-consents/received"
        | "POST:/api/v1/user-center/business-consents/{id}/accept"
        | "POST:/api/v1/user-center/business-consents/{id}/leave"
        | "GET:/api/v1/users/me"
        | "POST:/api/v1/security/audit"
        | "GET:/api/v1/user-center/avatar"
        | "POST:/api/v1/user-center/upload-avatar"
        | "GET:/api/v1/user-center/info"
        | "POST:/api/v1/user-center/info"
        | "POST:/api/v1/user-center/change-password"
        | "POST:/api/v1/auth/logout"
        | "POST:/api/v1/auth/screen-lock"
        | "POST:/api/v1/auth/screen-lock-password"
        | "POST:/api/v1/auth/screen-unlock"
        | "GET:/api/v1/auth/session-status"
        | "POST:/api/v1/auth/session-refresh"
        | "POST:/api/v1/auth/activity"
        | "POST:/api/v1/auth/authorize" => true,
        "GET:/api/v1/user-center/device-diagnoses"
        | "POST:/api/v1/user-center/device-diagnoses"
        | "GET:/api/v1/user-center/device-diagnoses/{id}/status"
        | "POST:/api/v1/user-center/device-diagnoses/{id}/close"
        | "GET:/api/v1/user-center/device-diagnoses/{id}/report"
        | "POST:/api/v1/user-center/device-diagnoses/{id}/report"
        | "POST:/api/v1/user-center/device-diagnoses/{id}/report/approve"
        | "POST:/api/v1/user-center/device-diagnoses/{id}/report/execute"
        | "GET:/api/v1/user-center/emergency-reviews"
        | "POST:/api/v1/user-center/emergency-reviews/{id}/finding"
        | "GET:/api/v1/open/app"
        | "GET:/api/v1/open/app/{id}"
        | "POST:/api/v1/open/app"
        | "PATCH:/api/v1/open/app/{id}/secret"
        | "POST:/api/v1/open/app/{id}/disable"
        | "GET:/api/v1/user-center/business-consents"
        | "POST:/api/v1/user-center/business-consents"
        | "POST:/api/v1/user-center/business-consents/{id}/withdraw"
        | "GET:/api/v1/system/audit-logs"
        | "GET:/api/v1/tenant/customers"
        | "GET:/api/v1/tenant/customers/{id}/followups"
        | "POST:/api/v1/tenant/customers/{id}/followups"
        | "POST:/api/v1/tenant/customers/{id}/code-requests"
        | "GET:/api/v1/tenant/customers/{id}/package"
        | "POST:/api/v1/tenant/customers/{id}/package"
        | "POST:/api/v1/tenant/customers/{id}/transfer"
        | "GET:/api/v1/tenant/code-requests"
        | "POST:/api/v1/tenant/code-requests"
        | "POST:/api/v1/tenant/code-requests/{id}/withdraw"
        | "GET:/api/v1/alerts/records"
        | "GET:/api/v1/alerts/{id}"
        | "GET:/api/v1/idcl/bindings"
        | "GET:/api/v1/idcl/runs"
        | "GET:/api/v1/idcl/scripts"
        | "GET:/api/v1/idcl/scripts/{id}"
        | "GET:/api/v1/idcl/scripts/{id}/audits"
        | "POST:/api/v1/idcl/scripts"
        | "POST:/api/v1/idcl/scripts/test"
        | "DELETE:/api/v1/idcl/scripts/{id}"
        | "POST:/api/v1/snmp/action-rules"
        | "DELETE:/api/v1/snmp/action-rules/{id}"
        | "POST:/api/v1/snmp/triggers"
        | "DELETE:/api/v1/snmp/triggers/{id}"
        | "GET:/api/v1/snmp/triggers"
        | "GET:/api/v1/snmp/triggers/options"
        | "GET:/api/v1/snmp/triggers/{id}"
        | "GET:/api/v1/snmp/action-rules"
        | "POST:/api/v1/snmp/action-rules/dispatches/{id}/replay"
        | "GET:/api/v1/snmp/action-rules/dispatches"
        | "GET:/api/v1/snmp/action-rules/{id}"
        | "GET:/api/v1/alerts/stream"
        | "GET:/api/v1/alerts/live/bootstrap"
        | "GET:/api/v1/my-assets/devices/{id}/monitoring"
        | "PUT:/api/v1/my-assets/devices/{id}/monitoring"
        | "PUT:/api/v1/my-assets/devices/{id}"
        | "POST:/api/v1/my-assets/devices/batch"
        | "GET:/api/v1/my-assets/devices/claimable"
        | "POST:/api/v1/my-assets/devices/{id}/claim"
        | "POST:/api/v1/my-assets/devices/{id}/transfer"
        | "GET:/api/v1/my-assets/cross-transfers"
        | "POST:/api/v1/my-assets/cross-transfers/{id}/review"
        | "GET:/api/v1/my-assets/capabilities"
        | "POST:/api/v1/my-assets/capabilities"
        | "POST:/api/v1/my-assets/capabilities/{id}/approve"
        | "POST:/api/v1/my-assets/capabilities/{id}/close"
        | "GET:/api/v1/my-assets/department-transfers"
        | "POST:/api/v1/my-assets/department-transfers"
        | "POST:/api/v1/my-assets/department-transfers/{id}/review"
        | "POST:/api/v1/my-assets/department-transfers/{id}/execute"
        | "PUT:/api/v1/my-assets/grants"
        | "GET:/api/v1/my-assets/self-grant-policy"
        | "PUT:/api/v1/my-assets/self-grant-policy"
        | "POST:/api/v1/my-assets/devices/{id}/creator-grant/revoke"
        | "PUT:/api/v1/my-assets/denials"
        | "POST:/api/v1/my-assets/devices"
        | "POST:/api/v1/my-assets/devices/import"
        | "POST:/api/v1/my-assets/devices/ssh-host-key"
        | "POST:/api/v1/my-assets/devices/test-connection"
        | "POST:/api/v1/my-assets/devices/test-database"
        | "GET:/api/v1/my-assets/device-credential-options"
        | "GET:/api/v1/my-assets/device-probe-options"
        | "GET:/api/v1/my-assets/device-nodes"
        | "GET:/api/v1/my-assets/device-owners"
        | "GET:/api/v1/my-assets/device-departments"
        | "GET:/api/v1/my-assets/credentials"
        | "POST:/api/v1/my-assets/credentials"
        | "PUT:/api/v1/my-assets/credentials/{id}"
        | "DELETE:/api/v1/my-assets/credentials/{id}"
        | "POST:/api/v1/my-assets/platforms"
        | "GET:/api/v1/my-assets/platforms"
        | "GET:/api/v1/my-assets/devices"
        | "GET:/api/v1/remote/database-availability"
        | "POST:/api/v1/remote/database-tabs"
        | "GET:/api/v1/remote/database-tabs/{tab}"
        | "POST:/api/v1/remote/database-tabs/{tab}"
        | "DELETE:/api/v1/remote/database-tabs/{tab}"
        | "POST:/api/v1/remote/sessions"
        | "GET:/api/v1/remote/supervised-sessions"
        | "POST:/api/v1/remote/supervised-sessions/{id}/terminate"
        | "GET:/api/v1/remote/sessions/{sessionId}"
        | "DELETE:/api/v1/remote/sessions/{sessionId}"
        | "POST:/api/v1/remote/sessions/{sessionId}/files"
        | "POST:/api/v1/remote/recordings/{recordingId}/hold"
        | "DELETE:/api/v1/remote/recordings/{recordingId}"
        | "GET:/api/v1/remote/recordings"
        | "POST:/api/v1/remote/recordings/{recordingId}/playback"
        | "POST:/api/v1/remote/recordings/{recordingId}/audit"
        | "POST:/api/v1/remote/recordings/{recordingId}/audit/{objectId}/body"
        | "GET:/api/v1/remote/recordings/{recordingId}/media"
        | "GET:/api/v1/remote/recordings/{recordingId}/media/{objectId}"
        | "POST:/api/v1/remote/recordings/{recordingId}/export"
        | "GET:/api/v1/remote/recordings/{recordingId}/export/{objectId}"
        | "GET:/api/v1/remote/directory"
        | "GET:/api/v1/my-assets/groups"
        | "GET:/api/v1/usage/user-groups/{id}/members"
        | "GET:/api/v1/usage/users"
        | "GET:/api/v1/usage/users/{id}"
        | "DELETE:/api/v1/usage/user-groups/{id}"
        | "PATCH:/api/v1/usage/user-groups/{id}/properties"
        | "POST:/api/v1/usage/user-groups/{id}/move"
        | "GET:/api/v1/usage/user-groups/{id}/move"
        | "POST:/api/v1/usage/user-groups/{id}/children"
        | "GET:/api/v1/usage/user-groups/tree"
        | "GET:/api/v1/usage/user-groups/{id}"
        | "GET:/api/v1/notices/recipients"
        | "GET:/api/v1/usage/user-creation"
        | "POST:/api/v1/usage/user-creation"
        | "GET:/api/v1/usage/invitations"
        | "POST:/api/v1/usage/invitations"
        | "PATCH:/api/v1/usage/invitations/{id}/status"
        | "GET:/api/v1/usage/role-creation"
        | "POST:/api/v1/usage/role-creation"
        | "DELETE:/api/v1/usage/roles/{id}"
        | "PATCH:/api/v1/usage/users/{id}/properties"
        | "PATCH:/api/v1/usage/users/{id}/status"
        | "POST:/api/v1/usage/users/{id}/reset-password"
        | "DELETE:/api/v1/usage/users/{id}"
        | "PATCH:/api/v1/usage/roles/{id}/properties"
        | "PATCH:/api/v1/usage/roles/{id}/features"
        | "GET:/api/v1/usage/roles"
        | "GET:/api/v1/usage/roles/{id}"
        | "GET:/api/v1/notices"
        | "GET:/api/v1/notices/{id}"
        | "POST:/api/v1/my-assets/platforms/batch"
        | "POST:/api/v1/my-assets/platforms/default"
        | "POST:/api/v1/my-assets/groups"
        | "POST:/api/v1/notices"
        | "POST:/api/v1/notices/{id}/read" => tenant,
        "GET:/api/v1/platform/tenants"
        | "GET:/api/v1/snmp/config"
        | "POST:/api/v1/snmp/config"
        | "POST:/api/v1/snmp/runner-test"
        | "POST:/api/v1/snmp/push"
        | "GET:/api/v1/snmp/oid-libraries"
        | "POST:/api/v1/snmp/oid-libraries/parse"
        | "POST:/api/v1/snmp/oid-libraries/import"
        | "GET:/api/v1/storage/configuration"
        | "POST:/api/v1/storage/targets"
        | "POST:/api/v1/storage/policies"
        | "POST:/api/v1/storage/replicas/format"
        | "GET:/api/v1/my-assets/nodes"
        | "GET:/api/v1/my-assets/nodes/{id}"
        | "POST:/api/v1/my-assets/nodes"
        | "PUT:/api/v1/my-assets/nodes/{id}"
        | "DELETE:/api/v1/my-assets/nodes/{id}"
        | "GET:/api/v1/platform/packages"
        | "GET:/api/v1/platform/packages/{id}"
        | "GET:/api/v1/platform/packages/features"
        | "POST:/api/v1/platform/packages"
        | "PUT:/api/v1/platform/packages/{id}"
        | "DELETE:/api/v1/platform/packages/{id}"
        | "GET:/api/v1/system/settings/database-connections"
        | "GET:/api/v1/system/settings/database-connections/drivers"
        | "GET:/api/v1/system/settings/customization"
        | "POST:/api/v1/system/settings/customization"
        | "POST:/api/v1/system/settings/customization/logo"
        | "GET:/api/v1/system/settings/panel-access-whitelist"
        | "GET:/api/v1/system/settings/connection-target-policy"
        | "GET:/api/v1/system/settings/device-probe-policy"
        | "GET:/api/v1/platform/tenants/{id}/iam/{kind}"
        | "POST:/api/v1/platform/tenants/{id}/iam/{kind}/{entry}"
        | "GET:/api/v1/platform/tenants/{id}/departments"
        | "GET:/api/v1/platform/tenants/{id}/departments/{department}/members"
        | "POST:/api/v1/platform/tenants/{id}/departments/{department}/children"
        | "POST:/api/v1/platform/tenants/{id}/departments/{department}/properties"
        | "POST:/api/v1/platform/tenants/{id}/departments/{department}/move"
        | "POST:/api/v1/platform/cross-transfers/{id}/cancel"
        | "GET:/api/v1/platform/cross-transfers"
        | "POST:/api/v1/platform/cross-transfers"
        | "POST:/api/v1/platform/cross-transfers/{id}/execute"
        | "GET:/api/v1/platform/tenants/{id}/assignment"
        | "POST:/api/v1/platform/operators"
        | "POST:/api/v1/platform/tenants/{id}/assignment"
        | "POST:/api/v1/platform/tenants/{id}/department-roots"
        | "POST:/api/v1/platform/tenants/{id}/status"
        | "GET:/api/v1/platform/code-requests"
        | "POST:/api/v1/platform/code-requests/{id}/review"
        | "POST:/api/v1/platform/tenants/{id}/name"
        | "POST:/api/v1/platform/tenants/{id}/code"
        | "POST:/api/v1/platform/tenants/{id}/package"
        | "POST:/api/v1/platform/tenants"
        | "POST:/api/v1/system/settings/database-connections"
        | "POST:/api/v1/system/settings/database-connections/drivers"
        | "POST:/api/v1/system/settings/panel-access-whitelist"
        | "POST:/api/v1/system/settings/connection-target-policy"
        | "POST:/api/v1/system/settings/device-probe-policy" => platform_admin,
        _ => false,
    }
}

#[cfg(test)]
mod realm_tests {
    use super::domain_allows;

    #[test]
    fn scripts_are_only_available_in_the_tenant_domain() {
        for code in [
            "GET:/api/v1/idcl/bindings",
            "GET:/api/v1/idcl/runs",
            "GET:/api/v1/idcl/scripts",
            "GET:/api/v1/idcl/scripts/{id}",
            "GET:/api/v1/idcl/scripts/{id}/audits",
            "POST:/api/v1/idcl/scripts",
            "POST:/api/v1/idcl/scripts/test",
            "DELETE:/api/v1/idcl/scripts/{id}",
        ] {
            for (tenant, admin) in [(true, false), (false, true), (true, true), (false, false)] {
                assert_eq!(domain_allows(code, tenant, admin), tenant && !admin);
            }
        }
        assert!(!domain_allows("PUT:/api/v1/idcl/scripts/{id}", true, false));
    }

    #[test]
    fn alert_reads_and_subscription_require_tenant_realm() {
        for (tenant, admin) in [(false, false), (false, true), (true, false), (true, true)] {
            for code in [
                "GET:/api/v1/alerts/records",
                "GET:/api/v1/alerts/{id}",
                "GET:/api/v1/alerts/live/bootstrap",
                "GET:/api/v1/alerts/stream",
                "POST:/api/v1/snmp/action-rules",
                "DELETE:/api/v1/snmp/action-rules/{id}",
                "POST:/api/v1/snmp/triggers",
                "DELETE:/api/v1/snmp/triggers/{id}",
                "GET:/api/v1/snmp/triggers",
                "GET:/api/v1/snmp/triggers/options",
                "GET:/api/v1/snmp/triggers/{id}",
                "GET:/api/v1/snmp/action-rules",
                "POST:/api/v1/snmp/action-rules/dispatches/{id}/replay",
                "GET:/api/v1/snmp/action-rules/dispatches",
                "GET:/api/v1/snmp/action-rules/{id}",
            ] {
                assert_eq!(domain_allows(code, tenant, admin), tenant && !admin);
            }
        }
    }

    #[test]
    fn recording_directory_requires_tenant_identity() {
        assert!(!domain_allows(
            "GET:/api/v1/remote/recordings/{recordingId}/audit",
            true,
            false
        ));
        for code in [
            "POST:/api/v1/remote/recordings/{recordingId}/hold",
            "DELETE:/api/v1/remote/recordings/{recordingId}",
            "GET:/api/v1/remote/recordings",
            "POST:/api/v1/remote/recordings/{recordingId}/audit",
            "POST:/api/v1/remote/recordings/{recordingId}/audit/{objectId}/body",
            "POST:/api/v1/remote/recordings/{recordingId}/playback",
            "GET:/api/v1/remote/recordings/{recordingId}/media",
            "GET:/api/v1/remote/recordings/{recordingId}/media/{objectId}",
            "POST:/api/v1/remote/recordings/{recordingId}/export",
            "GET:/api/v1/remote/recordings/{recordingId}/export/{objectId}",
        ] {
            assert!(domain_allows(code, true, false));
            assert!(!domain_allows(code, false, true));
            assert!(!domain_allows(code, false, false));
            assert!(!domain_allows(code, true, true));
        }
    }

    #[test]
    fn device_registration_is_tenant_only() {
        for code in [
            "GET:/api/v1/my-assets/device-credential-options",
            "GET:/api/v1/my-assets/device-probe-options",
            "PUT:/api/v1/my-assets/devices/{id}",
            "GET:/api/v1/my-assets/devices/{id}/monitoring",
            "PUT:/api/v1/my-assets/devices/{id}/monitoring",
            "POST:/api/v1/my-assets/devices/batch",
            "GET:/api/v1/my-assets/devices/claimable",
            "GET:/api/v1/my-assets/cross-transfers",
            "POST:/api/v1/my-assets/cross-transfers/{id}/review",
            "GET:/api/v1/my-assets/capabilities",
            "POST:/api/v1/my-assets/capabilities",
            "POST:/api/v1/my-assets/capabilities/{id}/approve",
            "POST:/api/v1/my-assets/capabilities/{id}/close",
            "GET:/api/v1/my-assets/department-transfers",
            "POST:/api/v1/my-assets/department-transfers",
            "POST:/api/v1/my-assets/department-transfers/{id}/review",
            "POST:/api/v1/my-assets/department-transfers/{id}/execute",
            "POST:/api/v1/my-assets/devices/{id}/claim",
            "POST:/api/v1/my-assets/devices",
            "GET:/api/v1/my-assets/device-nodes",
            "POST:/api/v1/my-assets/devices/ssh-host-key",
            "POST:/api/v1/my-assets/devices/test-connection",
            "POST:/api/v1/my-assets/devices/test-database",
        ] {
            assert!(domain_allows(code, true, false));
            for (tenant, platform) in [(false, false), (true, true), (false, true)] {
                assert!(!domain_allows(code, tenant, platform));
            }
        }
    }

    #[test]
    fn node_operations_require_platform_administrator() {
        for code in [
            "GET:/api/v1/my-assets/nodes",
            "POST:/api/v1/my-assets/nodes",
            "GET:/api/v1/my-assets/nodes/{id}",
            "PUT:/api/v1/my-assets/nodes/{id}",
            "DELETE:/api/v1/my-assets/nodes/{id}",
        ] {
            assert!(domain_allows(code, false, true));
            for (tenant, platform) in [(true, false), (true, true), (false, false)] {
                assert!(!domain_allows(code, tenant, platform));
            }
        }
        for (tenant, platform) in [(true, false), (false, true)] {
            assert!(!domain_allows(
                "POST:/api/v1/my-assets/nodes/{id}/action",
                tenant,
                platform
            ));
        }
    }

    #[test]
    fn packages_require_platform_realm() {
        for code in [
            "GET:/api/v1/system/settings/customization",
            "POST:/api/v1/system/settings/customization",
            "POST:/api/v1/system/settings/customization/logo",
            "GET:/api/v1/platform/tenants/{id}/iam/{kind}",
            "POST:/api/v1/platform/tenants/{id}/iam/{kind}/{entry}",
            "GET:/api/v1/platform/tenants/{id}/departments",
            "GET:/api/v1/platform/tenants/{id}/departments/{department}/members",
            "POST:/api/v1/platform/tenants/{id}/departments/{department}/children",
            "POST:/api/v1/platform/tenants/{id}/departments/{department}/properties",
            "POST:/api/v1/platform/tenants/{id}/departments/{department}/move",
            "POST:/api/v1/platform/cross-transfers/{id}/cancel",
            "GET:/api/v1/platform/cross-transfers",
            "POST:/api/v1/platform/cross-transfers",
            "POST:/api/v1/platform/cross-transfers/{id}/execute",
            "GET:/api/v1/platform/tenants/{id}/assignment",
            "POST:/api/v1/platform/operators",
            "POST:/api/v1/platform/tenants/{id}/assignment",
            "POST:/api/v1/platform/tenants/{id}/department-roots",
            "POST:/api/v1/platform/tenants/{id}/status",
            "POST:/api/v1/platform/tenants/{id}/name",
            "POST:/api/v1/platform/tenants/{id}/code",
            "POST:/api/v1/platform/tenants/{id}/package",
            "POST:/api/v1/platform/packages",
            "PUT:/api/v1/platform/packages/{id}",
            "DELETE:/api/v1/platform/packages/{id}",
            "GET:/api/v1/platform/packages/{id}",
            "GET:/api/v1/platform/packages/features",
        ] {
            assert!(domain_allows(code, false, true));
            assert!(!domain_allows(code, true, false));
            assert!(!domain_allows(code, true, true));
        }
        assert!(
            crate::security::op_token_scope::supports_silent_authorization_scope(
                crate::security::op_token_scope::PLATFORM_PACKAGE_CREATE
            )
        );
    }

    #[test]
    fn platform_changes_are_tenant_only() {
        for code in [
            "POST:/api/v1/my-assets/platforms",
            "POST:/api/v1/my-assets/platforms/batch",
            "POST:/api/v1/my-assets/platforms/default",
        ] {
            assert!(domain_allows(code, true, false));
            for (tenant, platform) in [(false, false), (false, true), (true, true)] {
                assert!(!domain_allows(code, tenant, platform));
            }
        }
    }

    #[test]
    fn iam_directory_and_role_property_routes_are_tenant_only() {
        for code in [
            "GET:/api/v1/usage/user-creation",
            "POST:/api/v1/usage/user-creation",
            "GET:/api/v1/usage/invitations",
            "POST:/api/v1/usage/invitations",
            "PATCH:/api/v1/usage/invitations/{id}/status",
            "GET:/api/v1/usage/role-creation",
            "POST:/api/v1/usage/role-creation",
            "DELETE:/api/v1/usage/roles/{id}",
            "PATCH:/api/v1/usage/users/{id}/properties",
            "PATCH:/api/v1/usage/users/{id}/status",
            "POST:/api/v1/usage/users/{id}/reset-password",
            "DELETE:/api/v1/usage/users/{id}",
            "PATCH:/api/v1/usage/roles/{id}/properties",
            "PATCH:/api/v1/usage/roles/{id}/features",
            "GET:/api/v1/usage/roles",
            "GET:/api/v1/usage/roles/{id}",
            "GET:/api/v1/usage/users",
            "GET:/api/v1/usage/users/{id}",
        ] {
            assert!(domain_allows(code, true, false));
            assert!(!domain_allows(code, false, true));
        }
        for code in [
            "POST:/api/v1/usage/users",
            "GET:/api/v1/usage/users/catalog",
            "GET:/api/v1/usage/roles/catalog",
            "POST:/api/v1/usage/roles",
        ] {
            assert!(!domain_allows(code, true, false));
            assert!(!domain_allows(code, false, true));
        }
    }

    #[test]
    fn remote_sessions_require_a_tenant_identity() {
        for code in [
            "GET:/api/v1/remote/database-availability",
            "POST:/api/v1/remote/database-tabs",
            "GET:/api/v1/remote/database-tabs/{tab}",
            "POST:/api/v1/remote/database-tabs/{tab}",
            "DELETE:/api/v1/remote/database-tabs/{tab}",
            "POST:/api/v1/remote/sessions",
            "GET:/api/v1/remote/sessions/{sessionId}",
            "DELETE:/api/v1/remote/sessions/{sessionId}",
            "POST:/api/v1/remote/sessions/{sessionId}/files",
        ] {
            for (tenant, platform) in [(true, false), (false, true), (true, true), (false, false)] {
                assert_eq!(domain_allows(code, tenant, platform), tenant && !platform);
            }
        }
    }

    #[test]
    fn infrastructure_configuration_requires_an_unscoped_platform_admin() {
        for code in [
            "GET:/api/v1/storage/configuration",
            "GET:/api/v1/snmp/config",
            "POST:/api/v1/snmp/config",
            "POST:/api/v1/snmp/runner-test",
            "POST:/api/v1/snmp/push",
            "GET:/api/v1/snmp/oid-libraries",
            "POST:/api/v1/snmp/oid-libraries/parse",
            "POST:/api/v1/snmp/oid-libraries/import",
            "POST:/api/v1/storage/targets",
            "POST:/api/v1/storage/policies",
            "POST:/api/v1/storage/replicas/format",
        ] {
            for (tenant, platform) in [(true, false), (false, true), (true, true), (false, false)] {
                assert_eq!(domain_allows(code, tenant, platform), platform && !tenant);
            }
        }
    }

    #[test]
    fn security_telemetry_requires_a_single_authenticated_domain() {
        let code = "POST:/api/v1/security/audit";
        for (tenant, platform) in [(true, false), (false, true), (true, true), (false, false)] {
            assert_eq!(domain_allows(code, tenant, platform), tenant != platform);
        }
    }

    #[test]
    fn platform_privilege_does_not_open_tenant_data() {
        assert!(!domain_allows("GET:/api/v1/my-assets/devices", false, true));
        assert!(!domain_allows("GET:/api/v1/platform/tenants", true, false));
        assert!(!domain_allows("GET:/api/v1/users/me", true, true));
        assert!(!domain_allows("GET:/api/v1/unclassified", true, false));
        assert!(!domain_allows(
            "GET:/api/v1/usage/user-groups/{id}/members",
            false,
            true
        ));
        assert!(domain_allows(
            "GET:/api/v1/usage/user-groups/tree",
            true,
            false
        ));
        assert!(!domain_allows(
            "POST:/api/v1/usage/user-groups",
            true,
            false
        ));
        assert!(domain_allows("GET:/api/v1/users/me", true, false));
        assert!(!domain_allows("DELETE:/api/v1/notices/{id}", true, false));
        assert!(!domain_allows(
            "POST:/api/v1/my-assets/device-owners",
            true,
            false
        ));
        assert!(!domain_allows(
            "DELETE:/api/v1/platform/tenants",
            false,
            true
        ));
    }
}
