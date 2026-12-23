//! IDCL 控制面事件编排器。
//!
//! 系统事件仍在 RDaemon 内部总线上产生，但脚本订阅查询、解释执行、沙箱 SQL、审计和保留期
//! 清理由独立 IDCL-Executor 完成。本模块只做 IPC 转发，并把执行面故障隔离为单次事件失败。

use crate::domain::idcl::IdclEvent;
use crate::error::AppError;
use crate::plugin::idcl_executor::IdclExecutorClient;
use crate::repository::iam::IamRepository;
use crate::state::AppState;

#[derive(Clone)]
pub struct IdclEventDispatcher {
    client: IdclExecutorClient,
    iam: IamRepository,
}

impl IdclEventDispatcher {
    pub fn new(state: &AppState) -> Result<Self, AppError> {
        Ok(Self {
            iam: IamRepository::new(state.data_access.database().clone()),
            client: IdclExecutorClient::from_config(&state.config.idcl_executor)?,
        })
    }

    pub async fn run_event(&self, event: &IdclEvent) -> Result<u64, AppError> {
        if !self.iam.permits_script_events(event.tenant_id).await? {
            return Ok(0);
        }
        self.client.run_event(event).await
    }

    pub async fn tick_timers(&self, cursor: &mut Option<uuid::Uuid>) -> Result<(), AppError> {
        use futures_util::{StreamExt, stream};
        let tenants = self.iam.timer_tenants(*cursor).await?;
        *cursor = if tenants.len() == 16 {
            tenants.last().copied()
        } else {
            None
        };
        stream::iter(tenants)
            .for_each_concurrent(4, |tenant| async move {
                if let Err(error) = self.run_due_in_tenant(tenant).await {
                    tracing::warn!(error_kind="idcl_timer",%tenant,"到期任务检查失败：{error}");
                }
            })
            .await;
        Ok(())
    }

    async fn run_due_in_tenant(&self, tenant: uuid::Uuid) -> Result<(), AppError> {
        for timer in self.client.due_timers(tenant).await? {
            let result = async {
                let (allowed, at) = self.iam.timer_permission(tenant, &timer.actor).await?;
                self.client.claim_timer(tenant, &timer, allowed, at).await
            }
            .await;
            if let Err(error) = result {
                tracing::warn!(
                    error_kind = "idcl_timer_claim",
                    binding = timer.id,
                    "定时认领未确认：{error}"
                );
            }
        }
        Ok(())
    }

    pub async fn purge_expired(&self, now: i64) -> Result<u64, AppError> {
        self.client.purge_expired(now).await
    }
}
