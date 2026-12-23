use std::collections::VecDeque;
use std::sync::Arc;
use uuid::Uuid;

use tokio::sync::broadcast;

use crate::domain::alerts::{AlertChange, AlertEventView, AlertRecord};
use crate::error::AppError;
use crate::plugin::snmp_executor::SnmpExecutorClient;
use crate::repository::alerts::AlertRepository;
use crate::service::snmp_action_dispatch::ActionDispatcher;
use crate::state::AppState;
use crate::time::now_epoch_millis;

const IDCL_EVENT_ALERT_RAISED: &str = "snmp.alert.raised";
const IDCL_EVENT_ALERT_CLEARED: &str = "snmp.alert.cleared";

#[derive(Debug, Default, Clone, Copy)]
pub struct AlerterStats {
    pub raised: u64,
    pub repeated: u64,
    pub resolved: u64,
    pub unchanged: u64,
    pub errors: u64,
}

#[derive(Clone)]
pub struct AlerterService {
    executor: SnmpExecutorClient,
    projections: AlertRepository,
    broadcast: Arc<broadcast::Sender<AlertChange>>,
    dispatcher: ActionDispatcher,
    state: AppState,
}

impl AlerterService {
    pub fn new(state: AppState) -> Self {
        let executor = SnmpExecutorClient::new(
            state
                .config
                .plugins
                .snmp_watcher
                .api
                .executor_socket_path
                .clone(),
        );
        let projections = AlertRepository::new(state.data_access.database().clone());
        let dispatcher = ActionDispatcher::new(&state);
        Self {
            executor,
            projections,
            broadcast: state.alert_broadcast.clone(),
            dispatcher,
            state,
        }
    }

    /// 让 SNMP Executor 在 `adms_snmp` 内完成规则评估和告警状态机事务，再将变化事件写成
    /// 主库脱敏 UI 投影并发布给动作、IDCL 和 SSE。主库投影失败时跳过该条发布，不广播原始记录，也不会让
    /// 其他告警事件失去处理机会。
    pub async fn evaluate_once(&self) -> Result<AlerterStats, AppError> {
        let db = self.state.data_access.database();
        let tenants: Vec<Uuid> = sqlx::query_scalar(
            "SELECT t.id FROM data.tenants t WHERE t.enabled AND EXISTS (
                SELECT FROM data.tenant_package_features f WHERE f.package_id=t.package_id
                AND f.feature_key IN ('feature.alert-panel.trigger-rules.view','feature.alert-panel.trigger-rules.manage')) ORDER BY t.id",
        ).fetch_all(db.pool()).await?;
        let mut pending: VecDeque<_> = tenants.into_iter().map(|id| (id, String::new())).collect();
        let mut stats = AlerterStats::default();
        // 每租户每轮处理一页；跨进程评估时不占用主库事务或连接。
        while let Some((tenant_id, after)) = pending.pop_front() {
            match self.evaluate_page(tenant_id, &after, &mut stats).await {
                Ok(Some(next)) => pending.push_back((tenant_id, next)),
                Ok(None) => (),
                Err(error) => {
                    stats.errors += 1;
                    tracing::warn!(%tenant_id, %error, "本租户的触发规则评估失败，下轮重试");
                }
            }
        }
        Ok(stats)
    }

    async fn evaluate_page(
        &self,
        tenant_id: Uuid,
        after: &str,
        stats: &mut AlerterStats,
    ) -> Result<Option<String>, AppError> {
        const PAGE_SIZE: i64 = 64;
        let mut tx = self.state.data_access.database().pool().begin().await?;
        sqlx::query("SELECT set_config('adms.tenant_id',$1,true)")
            .bind(tenant_id.to_string())
            .execute(&mut *tx)
            .await?;
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT d.id FROM data.devices d JOIN data.tenants t ON t.id=d.tenant_id
             WHERE d.tenant_id=$1 AND t.enabled AND d.id>$2 AND EXISTS (
                SELECT FROM data.tenant_package_features f WHERE f.package_id=t.package_id
                AND f.feature_key IN ('feature.alert-panel.trigger-rules.view','feature.alert-panel.trigger-rules.manage'))
             ORDER BY d.id LIMIT $3",
        ).bind(tenant_id).bind(after).bind(PAGE_SIZE).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        if ids.is_empty() {
            return Ok(None);
        }
        let events = self
            .executor
            .evaluate_alerts(tenant_id, &ids, now_epoch_millis())
            .await?;
        for authority_alert in events {
            if !authority_alert
                .device_id
                .as_ref()
                .is_some_and(|id| ids.contains(id))
            {
                stats.errors += 1;
                tracing::warn!(%tenant_id, "忽略不属于本批登记设备的执行器结果");
                continue;
            }
            let is_resolved = authority_alert.status == "resolved";
            if is_resolved {
                stats.resolved += 1;
            } else if authority_alert.repeat_count > 1 {
                stats.repeated += 1;
            } else {
                stats.raised += 1;
            }

            let projected = match self
                .projections
                .upsert_snmp_projection(tenant_id, &authority_alert)
                .await
            {
                Ok(projected) => projected,
                Err(error) => {
                    stats.errors += 1;
                    tracing::warn!(
                        error_kind = "snmp_alert_projection",
                        alert_id = %authority_alert.id,
                        "SNMP 告警 UI 投影写入失败，权威状态保持不变：{error}"
                    );
                    continue;
                }
            };

            if !is_resolved {
                self.dispatch_actions(projected.tenant_id, &authority_alert)
                    .await;
            }

            let event_type = if is_resolved {
                IDCL_EVENT_ALERT_CLEARED
            } else {
                IDCL_EVENT_ALERT_RAISED
            };
            self.publish_idcl(projected.tenant_id, event_type, &projected.alert);
            let _ = self.broadcast.send(AlertChange {
                tenant_id: projected.tenant_id,
                id: projected.alert.id,
            });
        }
        Ok(if ids.len() == PAGE_SIZE as usize {
            ids.last().cloned()
        } else {
            None
        })
    }

    async fn dispatch_actions(&self, tenant_id: uuid::Uuid, alert: &AlertRecord) {
        if let Err(error) = self.dispatcher.dispatch_for_alert(tenant_id, alert).await {
            tracing::warn!(
                error_kind = "snmp_action_dispatch",
                alert_id = %alert.id,
                "告警动作派发失败（权威告警已持久化，不影响监控）：{error}"
            );
        }
    }

    fn publish_idcl(&self, tenant_id: uuid::Uuid, event_type: &str, alert: &AlertRecord) {
        match serde_json::to_value(AlertEventView::from(alert.clone())) {
            Ok(payload) => self
                .state
                .publish_idcl_event(crate::domain::idcl::IdclEvent::new(
                    tenant_id, event_type, payload,
                )),
            Err(error) => tracing::warn!(
                error_kind = "idcl_event_publish",
                alert_id = %alert.id,
                "IDCL 事件负载序列化失败，跳过发布：{error}"
            ),
        }
    }
}
