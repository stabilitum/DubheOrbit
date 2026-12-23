use crate::domain::alerts::AlertRecord;
use crate::error::AppError;
use crate::infrastructure::database::DatabaseStore;

/// Column list shared by every alert SELECT so the row shape always matches `AlertRecord`.
const ALERT_COLUMNS: &str = "id, event_time, level, source_type, source_name, event_type, content, \
     username, ip, related_resource, device_id, device_name, profile_id, oid_name, oid, \
     formatted_value, repeat_count, first_seen_at, last_seen_at, status, detail_text, \
     raw_payload_json, raw_oid_json";

#[derive(sqlx::FromRow)]
pub struct OwnedAlertProjection {
    pub tenant_id: uuid::Uuid,
    #[sqlx(flatten)]
    pub alert: AlertRecord,
}

#[derive(Clone)]
pub struct AlertRepository {
    database: DatabaseStore,
}

/// Normalized, validated alert query filters. All fields optional; None means no filter.
#[derive(Debug, Clone, Default)]
pub struct AlertFilter {
    pub level: Option<String>,
    pub event_type: Option<String>,
    pub keyword: Option<String>,
    pub start_time: Option<i64>,
    pub end_time: Option<i64>,
}

impl AlertRepository {
    pub fn new(database: DatabaseStore) -> Self {
        Self { database }
    }

    /// 使用已认证订阅者的事务上下文，仅判断该用户能否读取发生变化的投影。
    pub async fn is_visible(&self, id: &str) -> Result<bool, AppError> {
        let mut tx = self.database.begin().await?;
        let visible = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM data.visible_device_alerts WHERE id = $1)",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(visible)
    }

    /// 从同一个查询快照读取已授权设备的告警和总数；关键词按字面量匹配。
    pub async fn list_events(
        &self,
        filter: &AlertFilter,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<AlertRecord>, i64), AppError> {
        let mut tx = self.database.begin().await?;
        let (total, items): (i64, String) = sqlx::query_as(include_str!("alert-page.sql"))
            .bind(filter.level.as_deref())
            .bind(filter.event_type.as_deref())
            .bind(filter.keyword.as_deref())
            .bind(filter.start_time)
            .bind(filter.end_time)
            .bind(limit)
            .bind(offset)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok((
            serde_json::from_str(&items).map_err(AppError::internal_from)?,
            total,
        ))
    }

    pub async fn recent(&self, limit: i64) -> Result<Vec<AlertRecord>, AppError> {
        let mut tx = self.database.begin().await?;
        let sql = format!(
            "SELECT {ALERT_COLUMNS} FROM data.visible_device_alerts ORDER BY event_time DESC, id DESC LIMIT $1"
        );
        let rows = sqlx::query_as(&sql).bind(limit).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        Ok(rows)
    }

    pub async fn find_by_id(&self, id: &str) -> Result<Option<AlertRecord>, AppError> {
        let mut tx = self.database.begin().await?;
        let sql = format!("SELECT {ALERT_COLUMNS} FROM data.visible_device_alerts WHERE id=$1");
        let row = sqlx::query_as(&sql)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// 将 `adms_snmp` 返回的权威告警写成主库脱敏 UI 投影。该写入按告警 ID 幂等覆盖，且
    /// SQL 函数只允许覆盖既有 SNMP 投影；主库不据此参与触发、重复、恢复或动作决策。
    pub async fn upsert_snmp_projection(
        &self,
        job_tenant: uuid::Uuid,
        alert: &AlertRecord,
    ) -> Result<OwnedAlertProjection, AppError> {
        let sql = format!(
            "SELECT tenant_id, {ALERT_COLUMNS} FROM api.upsert_snmp_alert_projection(\
             $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)"
        );
        Ok(sqlx::query_as::<_, OwnedAlertProjection>(&sql)
            .bind(&alert.id)
            .bind(alert.event_time)
            .bind(&alert.level)
            .bind(&alert.source_name)
            .bind(&alert.event_type)
            .bind(&alert.content)
            .bind(alert.related_resource.as_deref())
            .bind(alert.device_id.as_deref())
            .bind(alert.device_name.as_deref())
            .bind(alert.oid_name.as_deref())
            .bind(alert.oid.as_deref())
            .bind(alert.formatted_value.as_deref())
            .bind(alert.repeat_count)
            .bind(alert.first_seen_at)
            .bind(alert.last_seen_at)
            .bind(&alert.status)
            .bind(job_tenant)
            .fetch_one(self.database.pool())
            .await?)
    }
}
