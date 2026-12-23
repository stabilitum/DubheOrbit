use std::future::Future;

/// 只从已认证主体建立上下文；Tokio 任务隔离防止并发请求串用身份。
#[derive(Clone)]
pub(crate) struct AuditContext {
    pub actor_id: String,
    pub tenant_id: Option<uuid::Uuid>,
    pub request_id: Option<String>,
    /// 平台管理员请求允许跨租户读取 IAM 表；租户用户始终为 false。
    pub platform_scope: bool,
}

tokio::task_local! {
    static CONTEXT: AuditContext;
    pub(crate) static SESSION: SessionRevision;
    pub(crate) static SESSION_DIGEST: String;
    pub(crate) static SHADOW: uuid::Uuid;
}

#[derive(Clone, Copy)]
pub(crate) struct SessionRevision {
    pub version: i64,
    pub epoch: i64,
    pub expires_at: i64,
}

pub(crate) fn session_revision() -> Option<SessionRevision> {
    SESSION.try_with(|revision| *revision).ok()
}

pub(crate) async fn scope<T>(context: AuditContext, future: impl Future<Output = T>) -> T {
    CONTEXT.scope(context, future).await
}

pub(crate) fn current() -> Option<AuditContext> {
    CONTEXT.try_with(Clone::clone).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_requests_keep_independent_actors_and_clear_on_exit() {
        async fn actor(id: &str) -> String {
            let context = AuditContext {
                actor_id: id.to_string(),
                tenant_id: None,
                request_id: None,
                platform_scope: false,
            };
            scope(context, async {
                tokio::task::yield_now().await;
                current().expect("请求上下文").actor_id
            })
            .await
        }
        let (left, right) = tokio::join!(actor("user-a"), actor("user-b"));
        assert_eq!(left, "user-a");
        assert_eq!(right, "user-b");
        assert!(current().is_none());
    }
}
