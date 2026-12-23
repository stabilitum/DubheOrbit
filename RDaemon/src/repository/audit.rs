use sqlx::{Executor, Postgres, Transaction};

use crate::error::AppError;
use crate::infrastructure::database::DatabaseStore;

#[derive(Clone)]
pub struct AuditRepository {
    database: DatabaseStore,
}

pub struct AuditEvent<'a> {
    pub id: &'a str,
    pub level: &'a str,
    pub source: &'a str,
    pub source_name: &'a str,
    pub event_type: &'a str,
    pub summary: &'a str,
    pub username: Option<&'a str>,
    pub ip: Option<&'a str>,
    pub detail: Option<&'a str>,
    pub timestamp: i64,
    pub fingerprint: Option<&'a str>,
    pub related_resource: Option<&'a str>,
}

impl AuditRepository {
    pub fn new(database: DatabaseStore) -> Self {
        Self { database }
    }

    /// Inserts one immutable audit event.
    ///
    /// Contract:
    /// - Caller owns event classification and sanitization.
    /// - This method performs one parameterized SQL insert and never logs secrets.
    /// - Complexity: O(1) application work; database cost follows the `audit_logs` indexes.
    pub async fn create_event(&self, event: AuditEvent<'_>) -> Result<(), AppError> {
        let mut transaction = self.database.begin().await?;
        insert_event(&mut *transaction, event).await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Inserts one immutable audit event in the caller's transaction.
    ///
    /// Contract:
    /// - The audit record commits or rolls back with the protected business mutation.
    /// - Caller owns event classification and sanitization.
    /// - Complexity: O(1) application work; database cost follows the audit indexes.
    pub async fn create_event_in_transaction(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        event: AuditEvent<'_>,
    ) -> Result<(), AppError> {
        insert_event(&mut **transaction, event).await
    }
}

/// Persisted audit-log row projection for the query API.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct AuditLogRecord {
    pub id: String,
    pub level: String,
    pub source: String,
    pub source_name: String,
    pub event_type: String,
    pub summary: String,
    pub username: Option<String>,
    pub ip: Option<String>,
    pub detail: Option<String>,
    pub timestamp: i64,
    pub fingerprint: Option<String>,
    pub related_resource: Option<String>,
}

/// Normalized, validated audit-log query filters. All fields are optional; None means no filter.
#[derive(Debug, Clone, Default)]
pub struct AuditLogFilter {
    pub level: Option<String>,
    pub source: Option<String>,
    pub event_type: Option<String>,
    pub keyword: Option<String>,
    pub start_time: Option<i64>,
    pub end_time: Option<i64>,
}

impl AuditRepository {
    /// 在同一快照读取当前租户的总数和时间倒序的一页审计，关键词按字面匹配。
    pub async fn list_events(
        &self,
        filter: &AuditLogFilter,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<AuditLogRecord>, i64), AppError> {
        let mut transaction = self.database.begin().await?;
        let (total, items): (i64, String) = sqlx::query_as(include_str!("audit-page.sql"))
            .bind(filter.level.as_deref())
            .bind(filter.source.as_deref())
            .bind(filter.event_type.as_deref())
            .bind(filter.keyword.as_deref())
            .bind(filter.start_time)
            .bind(filter.end_time)
            .bind(limit)
            .bind(offset)
            .fetch_one(&mut *transaction)
            .await?;
        transaction.commit().await?;
        let rows = serde_json::from_str(&items).map_err(AppError::internal_from)?;
        Ok((rows, total))
    }
}

async fn insert_event<'executor, ExecutorType>(
    executor: ExecutorType,
    event: AuditEvent<'_>,
) -> Result<(), AppError>
where
    ExecutorType: Executor<'executor, Database = Postgres>,
{
    sqlx::query("SELECT api.insert_audit_log($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)")
        .bind(event.id)
        .bind(event.level)
        .bind(event.source)
        .bind(event.source_name)
        .bind(event.event_type)
        .bind(event.summary)
        .bind(event.username)
        .bind(event.ip)
        .bind(event.detail)
        .bind(event.timestamp)
        .bind(event.fingerprint)
        .bind(event.related_resource)
        .execute(executor)
        .await?;
    Ok(())
}
