//! 有界生命周期清理；数据库先提交墓碑和删除任务，物理删除由既有复制 Worker 重试。

use std::sync::Arc;
use std::time::Duration;

use super::{App, now_ms};

#[derive(sqlx::FromRow)]
struct CleanedOperation {
    operation_id: uuid::Uuid,
    capability_hash: String,
    reason: String,
}

pub(super) async fn run(app: Arc<App>) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let now = now_ms();
        match sqlx::query_as::<_, CleanedOperation>(
            "SELECT * FROM api.cleanup_storage_operations($1, 64)",
        )
        .bind(now)
        .fetch_all(&app.pool)
        .await
        {
            Ok(rows) => {
                let mut deks = app.deks.lock().await;
                let mut reads = app.read_deks.lock().await;
                for row in rows {
                    deks.remove(&row.capability_hash);
                    reads.retain(|_, grant| grant.operation_id != row.operation_id);
                    tracing::info!(
                        event = "storage.cleanup",
                        operation_id = %row.operation_id,
                        reason = %row.reason,
                        result = "delete_queued",
                        "存储清理已提交墓碑"
                    );
                }
                reads.retain(|_, grant| grant.expires_at_ms > now);
            }
            Err(_) => tracing::warn!(error_kind = "storage_cleanup", "存储清理批次失败，将重试"),
        }
    }
}
