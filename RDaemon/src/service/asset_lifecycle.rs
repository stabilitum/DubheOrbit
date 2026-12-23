use std::time::Duration;

use uuid::Uuid;

use crate::error::AppError;
use crate::state::AppState;

/// 每分钟轮转一批租户。单个租户的维护事务失败后，其余租户仍可推进。
pub(crate) fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut cursor = None;
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if let Err(error) = advance(&state, &mut cursor).await {
                tracing::warn!(%error, "待认领资产巡检将在下一轮重试");
            }
        }
    });
}

async fn advance(state: &AppState, cursor: &mut Option<Uuid>) -> Result<(), AppError> {
    let database = state.data_access.database();
    let tenants: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM data.tenants WHERE enabled AND NOT is_system
         ORDER BY (id <= $1),id LIMIT 64",
    )
    .bind(*cursor)
    .fetch_all(database.pool())
    .await?;
    for tenant in tenants {
        *cursor = Some(tenant);
        let result: Result<(), AppError> = async {
            let mut tx = database.begin_scoped(Some(tenant), false).await?;
            sqlx::query("SELECT api.escalate_due_orphan_devices()")
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%tenant, %error, "租户待认领资产巡检将在下一轮重试");
        }
    }
    Ok(())
}
