use sqlx::{Postgres, Transaction};

use crate::domain::assets::{CredentialRowRecord, DeviceListQuery, DeviceRowRecord, NodeRowRecord};
use crate::error::AppError;
use crate::infrastructure::database::DatabaseStore;
use crate::infrastructure::redis::RedisStore;

use super::lock::lock_resource;

#[derive(serde::Deserialize)]
struct PageDevice {
    tenant_id: uuid::Uuid,
    object_uuid: uuid::Uuid,
    layout_revision: i64,
    #[serde(flatten)]
    row: DeviceRowRecord,
}

// 分页先裁剪可见对象。只为当前页缺失的版本批量读取布局，保留 PostgreSQL 原文供编辑校验。
async fn load_layouts(
    database: &DatabaseStore,
    redis: &RedisStore,
    devices: &mut [PageDevice],
) -> Result<(), AppError> {
    use std::num::NonZeroU64;
    use std::time::Duration;

    use tokio::time::timeout;

    if devices.is_empty() {
        return Ok(());
    }
    let limit = Duration::from_millis(80);
    let mut keys = Vec::with_capacity(devices.len());
    for device in devices.iter() {
        keys.push(redis.key(&[
            &device.tenant_id.to_string(),
            "asset",
            "layout",
            &device.object_uuid.to_string(),
            &device.layout_revision.to_string(),
        ])?);
    }
    if redis.is_enabled()
        && let Ok(Ok(values)) = timeout(limit, redis.read_batch(&keys)).await
    {
        for (device, value) in devices.iter_mut().zip(values) {
            device.row.layout_json = value.filter(|raw| {
                serde_json::from_str::<crate::domain::assets::DeviceLayout>(raw).is_ok()
            });
        }
    }
    let missing: Vec<_> = devices
        .iter()
        .filter(|device| device.row.layout_json.is_none())
        .map(|device| device.object_uuid)
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut tx = database.begin().await?;
    let layouts: Vec<(uuid::Uuid, i64, String)> = sqlx::query_as(
        "SELECT d.object_uuid,coalesce(v.revision,0),api.device_layout(d.id)::text
         FROM data.devices d LEFT JOIN data.device_layout_versions v
           ON (v.tenant_id,v.device_id)=(d.tenant_id,d.id)
         WHERE d.tenant_id=data.session_tenant() AND d.object_uuid=ANY($1)
         ORDER BY array_position($1,d.object_uuid)",
    )
    .bind(&missing)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut layouts = layouts.into_iter();
    let mut entries = Vec::with_capacity(missing.len());
    for (device, key) in devices.iter_mut().zip(&keys) {
        if device.row.layout_json.is_some() {
            continue;
        }
        let (id, revision, raw) = layouts.next().ok_or(AppError::ServiceUnavailable)?;
        if id != device.object_uuid || revision != device.layout_revision {
            return Err(AppError::ServiceUnavailable);
        }
        let value = device.row.layout_json.insert(raw);
        entries.push((key, value.as_str()));
    }
    if redis.is_enabled() {
        let ttl = NonZeroU64::new(1800).expect("布局缓存有效期为正数");
        let _ = timeout(limit, redis.populate_batch(&entries, ttl)).await;
    }
    Ok(())
}

/// Column values for a credential insert/update. Secret columns hold pre-encrypted ciphertext (or
/// `None` to leave a column NULL); this struct never carries plaintext.
pub struct CredentialWriteValues<'a> {
    pub id: &'a str,
    pub category: &'a str,
    pub protocol: &'a str,
    pub auth_type: &'a str,
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub username: &'a str,
    pub encrypted_password: Option<&'a str>,
    pub encrypted_private_key: Option<&'a str>,
    pub now_epoch_millis: i64,
}

pub struct NodeWriteValues<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub type_field: &'a str,
    pub status: &'a str,
    pub host: &'a str,
    pub port: i32,
    pub location: Option<&'a str>,
    pub description: Option<&'a str>,
    pub use_relay: bool,
    pub relay_node_id: Option<&'a str>,
}

pub struct DeviceWriteValues<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub type_field: &'a str,
    pub status: &'a str,
    pub ip: Option<&'a str>,
    pub ssh_port: Option<i32>,
    pub ssh_username: Option<&'a str>,
    pub credential_id: Option<&'a str>,
    pub auth_type: &'a str,
    pub protocol: &'a str,
    pub rdp_validate_certificate: bool,
    pub ssh_host_key_fingerprint: Option<&'a str>,
    /// 同一 host key 的 known_hosts 行；guacd 传输消费它（摘要无法反推公钥）。
    pub ssh_host_key_line: Option<&'a str>,
    pub description: Option<&'a str>,
    pub address: Option<&'a str>,
    pub node_id: Option<&'a str>,
    pub node_name: Option<&'a str>,
    pub node_location: Option<&'a str>,
    pub now_epoch_millis: i64,
}

/// 调度器只读取已登记地址、协议和探测配置，不装载账户、认证材料或设备布局。
#[derive(sqlx::FromRow)]
pub struct ProbeTarget {
    pub tenant_id: uuid::Uuid,
    pub id: String,
    pub revision: i64,
    pub host: String,
    pub ssh_port: Option<i32>,
    pub protocol: Option<String>,
    pub probe_config: String,
}

#[derive(Clone)]
pub struct AssetsRepository {
    database: DatabaseStore,
}

impl AssetsRepository {
    pub async fn set_probe_config(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        device_id: &str,
        config: &crate::device_probe::ProbeConfig,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.set_device_probe_config($1, $2)")
            .bind(device_id)
            .bind(serde_json::to_string(config).map_err(AppError::internal_from)?)
            .execute(&mut **transaction)
            .await?;
        Ok(())
    }

    async fn probe_transaction(
        &self,
        tenant: uuid::Uuid,
    ) -> Result<Transaction<'_, Postgres>, AppError> {
        let mut tx = self.database.begin().await?;
        sqlx::query("SELECT set_config('adms.tenant_id',$1,true)")
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    /// 轮转租户游标，以免排在最前的大租户耗尽每一轮的 64 个名额。
    pub async fn probe_targets(
        &self,
        cursor: &mut Option<uuid::Uuid>,
    ) -> Result<Vec<(uuid::Uuid, String)>, AppError> {
        let tenants: Vec<uuid::Uuid> = sqlx::query_scalar(
            "SELECT t.id FROM data.tenants t WHERE t.enabled AND EXISTS (
                SELECT FROM data.tenant_package_features f WHERE f.package_id=t.package_id
                AND f.feature_key='feature.my-assets.device-management.view')
             ORDER BY (t.id <= $1),t.id LIMIT 64",
        )
        .bind(*cursor)
        .fetch_all(self.database.pool())
        .await?;
        let mut targets = Vec::new();
        let cutoff = crate::time::now_epoch_millis() - 60_000;
        for tenant in tenants {
            *cursor = Some(tenant);
            let mut tx = self.probe_transaction(tenant).await?;
            let rows = sqlx::query_as::<_, (uuid::Uuid, String)>(
                "SELECT tenant_id,id FROM data.due_device_observation_targets
                 WHERE tenant_id=$1 AND (status_checked_at IS NULL OR status_checked_at < $2)
                 ORDER BY status_checked_at NULLS FIRST,id LIMIT $3",
            )
            .bind(tenant)
            .bind(cutoff)
            .bind(64 - targets.len() as i64)
            .fetch_all(&mut *tx)
            .await?;
            tx.commit().await?;
            targets.extend(rows);
            if targets.len() == 64 {
                break;
            }
        }
        Ok(targets)
    }

    /// 等待并发名额期间可能改址、撤权或已有更新的结果，出队时再加载有效配置。
    pub async fn current_probe_target(
        &self,
        tenant: uuid::Uuid,
        id: &str,
    ) -> Result<Option<ProbeTarget>, AppError> {
        let mut tx = self.probe_transaction(tenant).await?;
        let device = sqlx::query_as(
            "SELECT tenant_id,id,revision,host,ssh_port,protocol,probe_config
             FROM data.due_device_observation_targets WHERE tenant_id=$1 AND id=$2
             AND (status_checked_at IS NULL OR status_checked_at < $3)",
        )
        .bind(tenant)
        .bind(id)
        .bind(crate::time::now_epoch_millis() - 60_000)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(device)
    }

    pub async fn publish_probe(
        &self,
        device: &ProbeTarget,
        observed_at: i64,
        result: &crate::device_probe::ProbeResult,
        source: &str,
    ) -> Result<Option<String>, AppError> {
        let mut tx = self.probe_transaction(device.tenant_id).await?;
        let event = sqlx::query_scalar("SELECT api.record_device_observation($1,$2,$3,$4,$5,$6)")
            .bind(&device.id)
            .bind(device.revision)
            .bind(&result.status)
            .bind(source)
            .bind(&result.reason)
            .bind(observed_at)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(event)
    }
    pub fn new(database: DatabaseStore) -> Self {
        Self { database }
    }

    pub async fn begin(&self) -> Result<Transaction<'_, Postgres>, AppError> {
        self.database.begin().await
    }

    // ---- Credentials -------------------------------------------------------------------------

    /// Lists credentials without any secret column, optionally filtered by keyword/category/
    /// protocol. Secret material never leaves the database on read paths.
    pub async fn list_credentials(
        &self,
        keyword: Option<&str>,
        category: Option<&str>,
        protocol: Option<&str>,
    ) -> Result<Vec<CredentialRowRecord>, AppError> {
        let mut transaction = self.database.begin().await?;
        let rows = sqlx::query_as::<_, CredentialRowRecord>(
            r#"
SELECT id, category, protocol, auth_type, name, description, username,
       created_at, updated_at
FROM data.credential_metadata
WHERE tenant_id = data.session_tenant()
  AND ($1::text IS NULL OR strpos(lower(name), lower($1)) > 0 OR strpos(lower(username), lower($1)) > 0
       OR strpos(lower(description), lower($1)) > 0)
  AND ($2::text IS NULL OR category = $2)
  AND ($3::text IS NULL OR protocol = $3)
ORDER BY updated_at DESC, name
"#,
        )
        .bind(keyword)
        .bind(category)
        .bind(protocol)
        .fetch_all(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(rows)
    }

    /// 在同一快照内统计标签总数并读取当前页，仅返回公开元数据。
    pub async fn credential_page(
        &self,
        templates: bool,
        keyword: Option<&str>,
        category: Option<&str>,
        protocol: Option<&str>,
        offset: i64,
        size: i64,
    ) -> Result<(i64, Vec<CredentialRowRecord>), AppError> {
        let mut transaction = self.database.begin().await?;
        let (total, json): (i64, String) = sqlx::query_as(include_str!("credential-page.sql"))
            .bind(templates)
            .bind(keyword)
            .bind(category)
            .bind(protocol)
            .bind(offset)
            .bind(size)
            .fetch_one(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok((
            total,
            serde_json::from_str(&json).map_err(AppError::internal_from)?,
        ))
    }

    pub async fn find_credential_in_tx(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        credential_id: &str,
    ) -> Result<Option<CredentialRowRecord>, AppError> {
        Ok(sqlx::query_as::<_, CredentialRowRecord>(
            "SELECT id, category, protocol, auth_type, name, description, username, created_at, updated_at FROM data.credential_metadata WHERE id = $1",
        )
        .bind(credential_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// Fetches one credential's username and encrypted secret columns for connection assembly.
    /// Returns `(username, auth_type, encrypted_password, encrypted_private_key)`. Used only on the
    /// remote-connect path; secrets are decrypted in-memory and never surfaced to any API response.
    pub async fn find_credential_secrets(
        &self,
        device_id: Option<&str>,
        credential_id: &str,
        protocol: &str,
    ) -> Result<Option<(String, String, Option<String>, Option<String>)>, AppError> {
        let mut transaction = self.database.begin().await?;
        let secrets = sqlx::query_as::<_, (String, String, Option<String>, Option<String>)>(
            r#"
SELECT username, auth_type, encrypted_password, encrypted_private_key
FROM api.connection_credential($3, $2, $1, CASE WHEN $3::text IS NULL THEN 'test-connection' ELSE 'connect' END)
"#,
        )
        .bind(credential_id)
        .bind(protocol)
        .bind(device_id)
        .fetch_optional(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(secrets)
    }

    /// Locks a credential id for update/delete guards.
    pub async fn find_credential_id_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        credential_id: &str,
    ) -> Result<Option<String>, AppError> {
        lock_resource(transaction, "assets:credential", credential_id).await?;
        Ok(sqlx::query_scalar::<_, String>(
            "SELECT id FROM data.credential_metadata WHERE can_manage AND id = $1",
        )
        .bind(credential_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    pub async fn create_credential(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &CredentialWriteValues<'_>,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_device_credential($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)")
            .bind(values.id)
            .bind(values.category)
            .bind(values.protocol)
            .bind(values.auth_type)
            .bind(values.name)
            .bind(values.description)
            .bind(values.username)
            .bind(values.encrypted_password)
            .bind(values.encrypted_private_key)
            .bind(values.now_epoch_millis)
            .execute(&mut **transaction)
            .await
            .map_err(|error| {
                match error
                    .as_database_error()
                    .and_then(|db| db.code())
                    .as_deref()
                {
                    Some("42501") => AppError::Forbidden("没有创建该凭据的权限".into()),
                    _ => AppError::from(error),
                }
            })?;
        Ok(())
    }

    /// Updates a credential's metadata. Secret columns are only overwritten when a `Some(...)`
    /// ciphertext is supplied via `password`/`private_key`; `None` leaves the stored value intact.
    pub async fn update_credential(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &CredentialWriteValues<'_>,
        overwrite_password: bool,
        overwrite_private_key: bool,
    ) -> Result<(), AppError> {
        let updated = sqlx::query_scalar::<_, bool>(
            "SELECT api.update_device_credential($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(values.id)
        .bind(values.category)
        .bind(values.protocol)
        .bind(values.auth_type)
        .bind(values.name)
        .bind(values.description)
        .bind(values.username)
        .bind(overwrite_password)
        .bind(values.encrypted_password)
        .bind(overwrite_private_key)
        .bind(values.encrypted_private_key)
        .bind(values.now_epoch_millis)
        .fetch_one(&mut **transaction)
        .await?;
        if !updated {
            return Err(AppError::NotFound("credential does not exist".to_string()));
        }
        Ok(())
    }

    pub async fn delete_credential(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        credential_id: &str,
    ) -> Result<(), AppError> {
        let deleted = sqlx::query_scalar::<_, bool>("SELECT api.delete_device_credential($1)")
            .bind(credential_id)
            .fetch_one(&mut **transaction)
            .await?;
        if !deleted {
            return Err(AppError::NotFound("credential does not exist".to_string()));
        }
        Ok(())
    }

    /// Returns true when any device references the given credential (blocks delete).
    pub async fn credential_in_use_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        credential_id: &str,
    ) -> Result<bool, AppError> {
        lock_resource(transaction, "assets:credential", credential_id).await?;
        Ok(sqlx::query_scalar::<_, String>(
            "SELECT id FROM devices WHERE credential_id = $1 UNION ALL SELECT device_id FROM data.device_accounts WHERE credential_id = $1 UNION ALL SELECT platform FROM data.platform_accounts WHERE credential_id = $1 LIMIT 1",
        )
        .bind(credential_id)
        .fetch_optional(&mut **transaction)
        .await?
        .is_some())
    }

    // ---- Nodes -------------------------------------------------------------------------------

    pub async fn list_nodes(&self) -> Result<Vec<NodeRowRecord>, AppError> {
        Ok(sqlx::query_as::<_, NodeRowRecord>(
            r#"
SELECT id, name, type, status, host, port, location, cpu_usage, mem_usage, uptime,
       last_heartbeat_at, description, use_relay, relay_node_id
FROM nodes
ORDER BY name
"#,
        )
        .fetch_all(self.database.pool())
        .await?)
    }

    pub async fn find_node(&self, node_id: &str) -> Result<Option<NodeRowRecord>, AppError> {
        Ok(sqlx::query_as::<_, NodeRowRecord>(
            r#"
SELECT id, name, type, status, host, port, location, cpu_usage, mem_usage, uptime,
       last_heartbeat_at, description, use_relay, relay_node_id
FROM nodes
WHERE id = $1
"#,
        )
        .bind(node_id)
        .fetch_optional(self.database.pool())
        .await?)
    }

    pub async fn find_node_in_tx(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        node_id: &str,
    ) -> Result<Option<NodeRowRecord>, AppError> {
        Ok(sqlx::query_as::<_, NodeRowRecord>(
            "SELECT id, name, type, status, host, port, location, cpu_usage, mem_usage, uptime, last_heartbeat_at, description, use_relay, relay_node_id FROM nodes WHERE id = $1",
        )
        .bind(node_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// Locks a node row for update/delete guards; returns its id when present.
    pub async fn find_node_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        node_id: &str,
    ) -> Result<Option<String>, AppError> {
        lock_resource(transaction, "assets:node", node_id).await?;
        Ok(
            sqlx::query_scalar::<_, String>("SELECT id FROM nodes WHERE id = $1")
                .bind(node_id)
                .fetch_optional(&mut **transaction)
                .await?,
        )
    }

    pub async fn create_node(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &NodeWriteValues<'_>,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_node($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)")
            .bind(values.id)
            .bind(values.name)
            .bind(values.type_field)
            .bind(values.status)
            .bind(values.host)
            .bind(values.port)
            .bind(values.location)
            .bind(values.description)
            .bind(values.use_relay)
            .bind(values.relay_node_id)
            .execute(&mut **transaction)
            .await
            .map_err(map_node_write_error)?;
        Ok(())
    }

    pub async fn update_node(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &NodeWriteValues<'_>,
    ) -> Result<(), AppError> {
        let updated = sqlx::query_scalar::<_, bool>(
            "SELECT api.update_node($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(values.id)
        .bind(values.name)
        .bind(values.type_field)
        .bind(values.host)
        .bind(values.port)
        .bind(values.location)
        .bind(values.description)
        .bind(values.use_relay)
        .bind(values.relay_node_id)
        .fetch_one(&mut **transaction)
        .await
        .map_err(map_node_write_error)?;
        if !updated {
            return Err(AppError::NotFound("node does not exist".to_string()));
        }
        Ok(())
    }

    pub async fn delete_node(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        node_id: &str,
    ) -> Result<(), AppError> {
        let deleted = sqlx::query_scalar::<_, bool>("SELECT api.delete_node($1)")
            .bind(node_id)
            .fetch_one(&mut **transaction)
            .await
            .map_err(|error| {
                if matches!(&error, sqlx::Error::Database(e) if e.is_foreign_key_violation()) {
                    AppError::Conflict("节点仍在使用".into())
                } else {
                    error.into()
                }
            })?;
        if !deleted {
            return Err(AppError::NotFound("node does not exist".to_string()));
        }
        Ok(())
    }

    /// Returns true when any device references the given node (blocks delete).
    pub async fn node_in_use_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        node_id: &str,
    ) -> Result<bool, AppError> {
        lock_resource(transaction, "assets:node", node_id).await?;
        Ok(
            sqlx::query_scalar::<_, String>("SELECT id FROM devices WHERE node_id = $1 LIMIT 1")
                .bind(node_id)
                .fetch_optional(&mut **transaction)
                .await?
                .is_some(),
        )
    }

    // ---- Devices -----------------------------------------------------------------------------

    /// 在一个 PostgreSQL 快照中统计匹配数并读取当前页，避免翻到末页时总数失真。
    pub async fn list_devices(
        &self,
        redis: &RedisStore,
        filters: &DeviceListQuery,
        policy: &crate::device_probe::ProbePolicy,
        offset: i64,
        size: i64,
    ) -> Result<(i64, Vec<DeviceRowRecord>, bool), AppError> {
        let mut transaction = self.database.begin().await?;
        let (total, json): (i64, String) = sqlx::query_as(include_str!("device-page.sql"))
            .bind(filters.keyword.as_deref().unwrap_or(""))
            .bind(filters.location.as_deref().unwrap_or(""))
            .bind(filters.device_type.as_deref().unwrap_or(""))
            .bind(filters.status.as_deref().unwrap_or(""))
            .bind(serde_json::to_string(policy).map_err(AppError::internal_from)?)
            .bind(crate::time::now_epoch_millis() - 180_000)
            .bind(offset)
            .bind(size)
            .fetch_one(&mut *transaction)
            .await?;
        let can_batch_delete = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM data.device_batch_authority WHERE may_delete)",
        )
        .fetch_one(&mut *transaction)
        .await?;
        transaction.commit().await?;
        let mut page: Vec<PageDevice> =
            serde_json::from_str(&json).map_err(AppError::internal_from)?;
        load_layouts(&self.database, redis, &mut page).await?;
        let items = page.into_iter().map(|device| device.row).collect();
        Ok((total, items, can_batch_delete))
    }

    pub async fn find_device_in_tx(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        device_id: &str,
    ) -> Result<Option<DeviceRowRecord>, AppError> {
        Ok(sqlx::query_as::<_, DeviceRowRecord>(
            "SELECT api.device_layout(id)::text AS layout_json, id, name, type, status, probe_config, status_source, status_reason, status_checked_at, ip, ssh_port, ssh_username, credential_id, auth_type, protocol, rdp_validate_certificate, ssh_host_key_fingerprint, ssh_host_key_line, capabilities_json, last_seen_at, description, address, group_id, group_name, department_id, ownership_version, owner_id, node_id, node_name, node_location FROM devices WHERE id = $1",
        )
        .bind(device_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// Locks a device row for update/delete guards; returns its id when present.
    pub async fn find_device_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        device_id: &str,
    ) -> Result<Option<String>, AppError> {
        Ok(sqlx::query_scalar::<_, String>(
            "SELECT $1::text WHERE api.lock_assigned_device_edit($1)",
        )
        .bind(device_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    pub async fn create_device(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &DeviceWriteValues<'_>,
        assign_to_self: bool,
        department: Option<&str>,
        owner: Option<&str>,
        co_owners: &[String],
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.register_device($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23)")
        .bind(values.id)
        .bind(values.name)
        .bind(values.type_field)
        .bind(values.status)
        .bind(values.ip)
        .bind(values.ssh_port)
        .bind(values.ssh_username)
        .bind(values.credential_id)
        .bind(values.auth_type)
        .bind(values.protocol)
        .bind(values.rdp_validate_certificate)
        .bind(values.ssh_host_key_fingerprint)
        .bind(values.ssh_host_key_line)
        .bind(values.description)
        .bind(values.address)
        .bind(values.node_id)
        .bind(values.node_name)
        .bind(values.node_location)
        .bind(values.now_epoch_millis)
        .bind(assign_to_self)
        .bind(department)
        .bind(owner)
        .bind(co_owners)
        .execute(&mut **transaction)
        .await
        .map_err(map_device_write_error)?;
        Ok(())
    }

    pub async fn update_device(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &DeviceWriteValues<'_>,
    ) -> Result<(), AppError> {
        let updated = sqlx::query_scalar::<_, bool>(
            "SELECT api.update_assigned_device($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
        )
        .bind(values.id)
        .bind(values.name)
        .bind(values.type_field)
        .bind(values.ip)
        .bind(values.ssh_port)
        .bind(values.ssh_username)
        .bind(values.credential_id)
        .bind(values.auth_type)
        .bind(values.protocol)
        .bind(values.rdp_validate_certificate)
        .bind(values.ssh_host_key_fingerprint)
        .bind(values.ssh_host_key_line)
        .bind(values.description)
        .bind(values.address)
        .bind(values.node_id)
        .bind(values.node_name)
        .bind(values.node_location)
        .bind(values.now_epoch_millis)
        .fetch_one(&mut **transaction)
        .await
        .map_err(map_device_write_error)?;
        if !updated {
            return Err(AppError::NotFound("device does not exist".to_string()));
        }
        Ok(())
    }
}

fn map_node_write_error(error: sqlx::Error) -> AppError {
    if matches!(&error, sqlx::Error::Database(database_error) if database_error.is_unique_violation())
    {
        return AppError::Conflict("node name or host/port already exists".to_string());
    }
    error.into()
}

fn map_device_write_error(error: sqlx::Error) -> AppError {
    if matches!(
        error
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref(),
        Some("23514" | "22023" | "23503")
    ) {
        return AppError::BadRequest("设备参数或归属成员无效，请刷新后重选".into());
    }
    if error
        .as_database_error()
        .and_then(|db| db.code())
        .as_deref()
        == Some("42501")
    {
        return AppError::Forbidden("没有设备登记或首次分配权限".into());
    }
    if matches!(&error, sqlx::Error::Database(database_error) if database_error.is_unique_violation())
    {
        return AppError::Conflict("device name already exists".to_string());
    }
    error.into()
}
