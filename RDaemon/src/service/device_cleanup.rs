//! 主库删除与任务入队共用事务。只有 SNMP 清理和快照重载都成功才确认租约。
use std::time::Duration;

use crate::error::AppError;
use crate::plugin::snmp_executor::SnmpExecutorClient;
use crate::service::snmp::SnmpService;
use crate::state::AppState;
use crate::time::now_epoch_millis;
use uuid::Uuid;

pub fn spawn(state: AppState) {
    if !state.config.plugins.snmp_watcher.enabled {
        return;
    }
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = drain(&state).await {
                tracing::warn!(error_kind = "device_cleanup", "资产清理将重试：{error}");
            }
        }
    });
}

async fn drain(state: &AppState) -> Result<(), AppError> {
    let pool = state.data_access.database().pool();
    let lease = Uuid::new_v4();
    let ids: Vec<(String, Uuid)> =
        sqlx::query_as("SELECT * FROM api.claim_device_cleanup_with_origin($1)")
            .bind(lease)
            .fetch_all(pool)
            .await?;
    if ids.is_empty() {
        return Ok(());
    }
    let socket = &state.config.plugins.snmp_watcher.api.executor_socket_path;
    let client = SnmpExecutorClient::new(socket.clone());
    let mut cleaned = Vec::new();
    for (id, tenant_id) in ids {
        match client
            .delete_device_authority(tenant_id, &id, now_epoch_millis())
            .await
        {
            Ok(_) => cleaned.push(id),
            Err(_) => tracing::warn!(device_id = %id, "SNMP 资产清理将重试"),
        }
    }
    if !cleaned.is_empty() {
        if client.get_runner_config().await?.is_some()
            && SnmpService::new(state.clone()).push_config().await?.status != "reloaded"
        {
            return Err(AppError::Conflict("SNMP 工作进程尚未确认重载".into()));
        }
        sqlx::query("SELECT api.finish_device_cleanup($1, $2)")
            .bind(lease)
            .bind(cleaned)
            .execute(pool)
            .await?;
    }
    Ok(())
}
