//! 主库成功提交后才确认身份库租约。确认丢失时由 Inbox 主键去重。
use std::time::Duration;

use uuid::Uuid;

use crate::error::AppError;
use crate::plugin::identity_executor::IdentityEvent;
use crate::service::auth::AuthService;
use crate::state::AppState;

async fn record(state: &AppState, events: &[IdentityEvent]) -> Result<(), AppError> {
    let mut tx = state.data_access.database().begin().await?;
    for event in events {
        if event.schema_version != 1 || !event.event_type.starts_with("auth.") {
            return Err(AppError::Internal);
        }
        sqlx::query(
            "SELECT api.record_inbox_event('identity', $1, $2, $3, $4, NULL, NULL,
                (extract(epoch FROM clock_timestamp())*1000)::bigint)",
        )
        .bind(event.event_id)
        .bind(event.operation_id)
        .bind(&event.event_type)
        .bind(event.schema_version)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn consume(state: &AppState) -> Result<usize, AppError> {
    let auth = AuthService::new(state.clone()).identity_executor();
    let lease = Uuid::new_v4();
    let events = auth.claim_identity_events(lease).await?;
    if events.is_empty() {
        return Ok(0);
    }
    let ids: Vec<_> = events.iter().map(|event| event.event_id).collect();
    let result = tokio::time::timeout(Duration::from_secs(15), record(state, &events)).await;
    let committed = matches!(result, Ok(Ok(())));
    auth.ack_identity_events(lease, &ids, committed).await?;
    result.map_err(|_| AppError::ServiceUnavailable)??;
    Ok(events.len())
}

pub(crate) fn spawn(state: AppState) {
    tokio::spawn(async move {
        loop {
            let delay = match consume(&state).await {
                Ok(64) => Duration::from_millis(50),
                Ok(_) => Duration::from_secs(1),
                Err(_) => {
                    tracing::warn!("身份事件同步失败，将按租约重试");
                    Duration::from_secs(5)
                }
            };
            tokio::time::sleep(delay).await;
        }
    });
}
