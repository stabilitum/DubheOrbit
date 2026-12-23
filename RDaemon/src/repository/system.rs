use std::collections::HashMap;

use sqlx::{Postgres, Transaction};

use crate::error::AppError;
use crate::infrastructure::database::DatabaseStore;

use super::lock::lock_resource;

/// A single `system_settings` row alongside its provenance columns, used to build settings views
/// (value plus who/when last wrote it).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SettingRecord {
    pub setting_value: String,
    pub updated_by_username: Option<String>,
    pub updated_at: i64,
}

/// Values bound when upserting one `system_settings` key.
pub struct SettingWriteValues<'a> {
    pub setting_key: &'a str,
    pub setting_value: &'a str,
    pub updated_by_user_id: &'a str,
    pub updated_by_username: &'a str,
    pub now_epoch_millis: i64,
}

#[derive(Clone)]
pub struct SystemRepository {
    database: DatabaseStore,
}

impl SystemRepository {
    pub fn new(database: DatabaseStore) -> Self {
        Self { database }
    }

    pub async fn begin(&self) -> Result<Transaction<'_, Postgres>, AppError> {
        self.database.begin().await
    }

    /// 在调用方事务中串行化站点 Logo 元数据替换。
    ///
    /// 该锁覆盖旧对象引用读取、新对象写入与元数据提交，避免并发上传遗留无法引用的密文对象。
    /// PostgreSQL 会在事务提交或回滚时自动释放锁。
    pub async fn lock_site_logo_in_transaction(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
    ) -> Result<(), AppError> {
        lock_resource(transaction, "system:site-logo", "metadata").await
    }

    /// Loads a fixed set of `system_settings` rows keyed by `setting_key`.
    ///
    /// Contract:
    /// - Missing keys are simply absent from the map; the caller supplies defaults.
    /// - Read-only, no side effects; parameterized `IN (...)` with a bounded key list.
    /// - Complexity: O(k) with a primary-key/`IN` lookup over the requested keys `k`; independent of
    ///   total table size, so it stays fast regardless of how many unrelated settings accumulate.
    pub async fn load_settings(
        &self,
        keys: &[&str],
    ) -> Result<HashMap<String, SettingRecord>, AppError> {
        if keys.is_empty() {
            return Ok(HashMap::new());
        }
        let placeholders = (1..=keys.len())
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT setting_key, setting_value, updated_by_username, updated_at \
             FROM system_settings WHERE setting_key IN ({placeholders})"
        );
        let mut query = sqlx::query_as::<_, (String, String, Option<String>, i64)>(&sql);
        for key in keys {
            query = query.bind(*key);
        }
        let rows = query.fetch_all(self.database.pool()).await?;
        Ok(rows
            .into_iter()
            .map(|(key, value, updated_by_username, updated_at)| {
                (
                    key,
                    SettingRecord {
                        setting_value: value,
                        updated_by_username,
                        updated_at,
                    },
                )
            })
            .collect())
    }

    /// 在调用方事务中读取固定的系统设置键。
    ///
    /// 调用方负责在需要一致性时先取得对应业务锁；缺失键仍以结果中不存在表示。
    pub async fn load_settings_in_transaction(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        keys: &[&str],
    ) -> Result<HashMap<String, SettingRecord>, AppError> {
        if keys.is_empty() {
            return Ok(HashMap::new());
        }
        let placeholders = (1..=keys.len())
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT setting_key, setting_value, updated_by_username, updated_at \
             FROM system_settings WHERE setting_key IN ({placeholders})"
        );
        let mut query = sqlx::query_as::<_, (String, String, Option<String>, i64)>(&sql);
        for key in keys {
            query = query.bind(*key);
        }
        let rows = query.fetch_all(&mut **transaction).await?;
        Ok(rows
            .into_iter()
            .map(|(key, value, updated_by_username, updated_at)| {
                (
                    key,
                    SettingRecord {
                        setting_value: value,
                        updated_by_username,
                        updated_at,
                    },
                )
            })
            .collect())
    }

    /// Inserts or updates one setting key inside the caller's transaction.
    ///
    /// Contract:
    /// - The write commits or rolls back with any audit record the caller adds in the same tx.
    /// - Caller owns key naming and value serialization/sanitization.
    /// - Complexity: O(1) primary-key upsert.
    pub async fn upsert_setting_in_transaction(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &SettingWriteValues<'_>,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.upsert_system_setting($1, $2, $3, $4, $5)")
            .bind(values.setting_key)
            .bind(values.setting_value)
            .bind(values.updated_by_user_id)
            .bind(values.updated_by_username)
            .bind(values.now_epoch_millis)
            .execute(&mut **transaction)
            .await?;
        Ok(())
    }
}
