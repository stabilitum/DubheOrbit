//! IDCL 仓库层：`idcl_scripts` / `idcl_event_bindings` / `idcl_audit_log` 的 CRUD。
//! 沙箱数据统一写入部署期预建的共享表，由 PostgreSQL RLS 按 `sandbox_table_name` 隔离；
//! 运行时只执行参数化 DML，不持有 DDL 或 schema CREATE 权限。

use serde_json::json;
use sqlx::FromRow;

use crate::domain::idcl::{IdclAuditRecord, IdclEventBindingRecord, IdclScriptRecord};
use crate::error::AppError;
use crate::infrastructure::database::DatabaseStore;

/// 脚本 SELECT 的共享列清单，保证行形状与 `IdclScriptRecord` 恒一致（不含大字段 compiled_ast）。
const SCRIPT_COLUMNS: &str = "id, name, source_text, sandbox_table_name, capabilities, enabled, \
     instruction_budget_per_run, timeout_seconds, max_memory_mb, created_at, updated_at, created_by";

/// 事件绑定 SELECT 的共享列清单。不含 `id` 代理主键——调度器按 `script_id` 分组、视图只暴露
/// 事件/处理器/开关，代理键无消费方，故不投影。
const BINDING_COLUMNS: &str = "script_id, event_type, handler_function, enabled";

/// 审计日志 SELECT 的共享列清单。
const AUDIT_COLUMNS: &str =
    "id, script_id, run_id, event_type, action, target, detail, status, executed_at";

/// 插入/更新一条脚本所需的值。借用以避免写路径克隆。
pub struct IdclScriptWriteValues<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub source_text: &'a str,
    pub sandbox_table_name: &'a str,
    pub capabilities: &'a [String],
    pub enabled: bool,
    pub instruction_budget_per_run: i32,
    pub timeout_seconds: i32,
    pub max_memory_mb: i32,
    pub now_epoch_millis: i64,
    pub created_by: &'a str,
}

/// 校验沙箱命名空间是否为执行面生成的 `script_` + 32 位十六进制。
pub fn is_safe_sandbox_table(name: &str) -> bool {
    if let Some(hex) = name.strip_prefix("script_") {
        hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        false
    }
}

/// 独立执行库连接。租户只取自已验签的请求或持久化的维护队列。
#[derive(Clone)]
pub struct IdclTenantStore {
    database: DatabaseStore,
    tenant_id: uuid::Uuid,
}

impl IdclTenantStore {
    pub fn new(database: DatabaseStore, tenant_id: uuid::Uuid) -> Self {
        Self {
            database,
            tenant_id,
        }
    }

    async fn begin(&self) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, AppError> {
        let mut tx = self.database.pool().begin().await?;
        sqlx::query("SELECT set_config('adms.tenant_id', $1, true)")
            .bind(self.tenant_id.to_string())
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    async fn run<T>(
        &self,
        op: impl AsyncFnOnce(&mut sqlx::PgConnection) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let mut tx = self.begin().await?;
        let value = op(&mut tx).await?;
        tx.commit().await?;
        Ok(value)
    }
}

/// 脚本与事件绑定的仓库。脚本删除时由共享沙箱表外键级联删除对应数据。
#[derive(Clone)]
pub struct IdclScriptRepository {
    database: IdclTenantStore,
}

impl IdclScriptRepository {
    pub fn new(database: IdclTenantStore) -> Self {
        Self { database }
    }

    pub async fn set_status(&self, id: &str, enabled: bool, now: i64) -> Result<bool, AppError> {
        self.database
            .run(async |connection| {
                Ok(
                    sqlx::query_scalar("SELECT api.set_idcl_scripts_status($1,$2,$3)")
                        .bind(id)
                        .bind(enabled)
                        .bind(now)
                        .fetch_one(connection)
                        .await?,
                )
            })
            .await
    }

    /// 只返回绑定摘要，源码和沙箱内容不进入任务列表响应。
    pub async fn binding_page(
        &self,
        q: &crate::domain::idcl::BindingPageQuery,
    ) -> Result<serde_json::Value, AppError> {
        q.validate()?;
        self.database
            .run(async |conn| {
                let page: String = sqlx::query_scalar(include_str!("idcl-binding-page.sql"))
                    .bind(q.keyword.as_deref())
                    .bind(q.event.as_deref())
                    .bind(q.enabled)
                    .bind(q.size)
                    .bind((q.page - 1) * q.size)
                    .fetch_one(conn)
                    .await?;
                serde_json::from_str(&page).map_err(AppError::internal_from)
            })
            .await
    }

    /// 返回所有脚本，按创建时间倒序。只读。
    pub async fn list_scripts(&self) -> Result<Vec<IdclScriptRecord>, AppError> {
        self.database
            .run(async |connection| {
                let sql = format!(
                    "SELECT {SCRIPT_COLUMNS} FROM idcl_scripts ORDER BY created_at DESC, id DESC"
                );
                Ok(sqlx::query_as::<_, IdclScriptRecord>(&sql)
                    .fetch_all(connection)
                    .await?)
            })
            .await
    }

    /// 按 id 返回单个脚本，或 None。只读。
    pub async fn find_script_by_id(&self, id: &str) -> Result<Option<IdclScriptRecord>, AppError> {
        self.database
            .run(async |connection| {
                let sql = format!("SELECT {SCRIPT_COLUMNS} FROM idcl_scripts WHERE id = $1");
                Ok(sqlx::query_as::<_, IdclScriptRecord>(&sql)
                    .bind(id)
                    .fetch_optional(connection)
                    .await?)
            })
            .await
    }

    /// 开启一个事务。脚本保存/删除跨元数据与绑定多步，须原子提交。
    pub async fn begin(&self) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, AppError> {
        self.database.begin().await
    }

    /// 在事务内 upsert 一条脚本元数据（按主键）。更新时保留 created_at/created_by（ON CONFLICT
    /// 只重写可变列）。返回持久化后的行。
    pub async fn upsert_script(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        values: &IdclScriptWriteValues<'_>,
    ) -> Result<IdclScriptRecord, AppError> {
        let sql = format!(
            "SELECT {SCRIPT_COLUMNS} FROM api.upsert_idcl_script($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
        );
        Ok(sqlx::query_as::<_, IdclScriptRecord>(&sql)
            .bind(values.id)
            .bind(values.name)
            .bind(values.source_text)
            .bind(values.sandbox_table_name)
            .bind(values.capabilities)
            .bind(values.enabled)
            .bind(values.instruction_budget_per_run)
            .bind(values.timeout_seconds)
            .bind(values.max_memory_mb)
            .bind(values.now_epoch_millis)
            .bind(values.created_by)
            .fetch_one(&mut **tx)
            .await?)
    }

    pub async fn due_timers(&self) -> Result<Vec<crate::domain::idcl::TimerCandidate>, AppError> {
        self.database.run(async |conn| Ok(sqlx::query_as(
            "SELECT b.id,b.timer_actor AS actor,b.next_run_at AS due FROM data.idcl_event_bindings b
             JOIN data.idcl_scripts s ON (s.tenant_id,s.id)=(b.tenant_id,b.script_id)
             WHERE b.enabled AND s.enabled AND b.next_run_at <= (extract(epoch FROM statement_timestamp())*1000)::bigint
             ORDER BY b.next_run_at,b.id LIMIT 4").fetch_all(conn).await?)).await
    }

    /// 先确认持久化认领，再交出同一事务锁定的脚本快照；撤权只留运行记录。
    pub async fn claim_timer(
        &self,
        timer: &crate::domain::idcl::TimerCandidate,
        allowed: bool,
        run: &str,
        decision: i64,
    ) -> Result<Option<(IdclScriptRecord, String, String)>, AppError> {
        self.database
            .run(async |conn| {
                let row: Option<(String, String, String)> =
                    sqlx::query_as("SELECT * FROM api.claim_idcl_timer($1,$2,$3,$4,$5,$6)")
                        .bind(timer.id)
                        .bind(&timer.actor)
                        .bind(timer.due)
                        .bind(allowed)
                        .bind(run)
                        .bind(decision)
                        .fetch_optional(&mut *conn)
                        .await?;
                let Some((id, handler, event)) = row else {
                    return Ok(None);
                };
                let sql = format!("SELECT {SCRIPT_COLUMNS} FROM data.idcl_scripts WHERE id=$1");
                let script = sqlx::query_as(&sql).bind(id).fetch_one(conn).await?;
                Ok(Some((script, handler, event)))
            })
            .await
    }

    /// 事务内替换脚本的全部事件绑定：先删旧、再插新。绑定量小（每脚本个位数），全量替换比 diff 简单可靠。
    pub async fn replace_event_bindings(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        script_id: &str,
        bindings: &[(String, String, bool)],
        actor: &str,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT set_config('adms.timer_actor',$1,true)")
            .bind(actor)
            .execute(&mut **tx)
            .await?;
        let bindings = bindings
            .iter()
            .map(|(event_type, handler_function, enabled)| {
                json!({
                    "event_type": event_type,
                    "handler_function": handler_function,
                    "enabled": enabled,
                })
            })
            .collect::<Vec<_>>();
        sqlx::query("SELECT api.replace_idcl_bindings($1, $2::jsonb)")
            .bind(script_id)
            .bind(serde_json::to_string(&bindings).map_err(AppError::internal_from)?)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    /// 事务内按 id 删除脚本与其事件绑定。共享沙箱数据由外键 `ON DELETE CASCADE` 清理。
    pub async fn delete_script(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: &str,
    ) -> Result<bool, AppError> {
        Ok(
            sqlx::query_scalar::<_, bool>("SELECT api.delete_idcl_script($1)")
                .bind(id)
                .fetch_one(&mut **tx)
                .await?,
        )
    }

    /// 返回某脚本的全部事件绑定。随脚本详情返回。只读。
    pub async fn list_bindings_for_script(
        &self,
        script_id: &str,
    ) -> Result<Vec<IdclEventBindingRecord>, AppError> {
        self.database
            .run(async |connection| {
                let sql = format!(
                    "SELECT {BINDING_COLUMNS} FROM idcl_event_bindings WHERE script_id = $1 \
                 ORDER BY event_type ASC, handler_function ASC"
                );
                Ok(sqlx::query_as::<_, IdclEventBindingRecord>(&sql)
                    .bind(script_id)
                    .fetch_all(connection)
                    .await?)
            })
            .await
    }

    /// 返回订阅某事件类型的全部启用绑定（跨脚本）。事件调度器分发时使用。只读。
    pub async fn list_enabled_bindings_for_event(
        &self,
        event_type: &str,
    ) -> Result<Vec<IdclEventBindingRecord>, AppError> {
        self.database
            .run(async |connection| {
                let sql = format!(
                    "SELECT {BINDING_COLUMNS} FROM idcl_event_bindings \
                 WHERE event_type = $1 AND enabled = TRUE ORDER BY id ASC"
                );
                Ok(sqlx::query_as::<_, IdclEventBindingRecord>(&sql)
                    .bind(event_type)
                    .fetch_all(connection)
                    .await?)
            })
            .await
    }
}

/// 审计日志仓库（`idcl_audit_log`）。与脚本仓库分离，便于调度器只持有写侧、API 只持有读侧。
#[derive(Clone)]
pub struct IdclAuditRepository {
    database: IdclTenantStore,
}

/// 插入一条审计行所需的值。借用避免热路径克隆。
pub struct IdclAuditWriteValues<'a> {
    pub script_id: &'a str,
    pub run_id: &'a str,
    pub event_type: &'a str,
    pub action: &'a str,
    pub target: Option<&'a str>,
    pub detail: Option<&'a str>,
    pub status: &'a str,
    pub executed_at: i64,
}

impl IdclAuditRepository {
    pub fn new(database: IdclTenantStore) -> Self {
        Self { database }
    }

    /// 插入一条审计行。每次受管副作用一行。无 upsert。
    pub async fn insert_audit(&self, values: &IdclAuditWriteValues<'_>) -> Result<(), AppError> {
        self.database
            .run(async |connection| {
                sqlx::query("SELECT api.insert_idcl_audit($1, $2, $3, $4, $5, $6, $7, $8)")
                    .bind(values.script_id)
                    .bind(values.run_id)
                    .bind(values.event_type)
                    .bind(values.action)
                    .bind(values.target)
                    .bind(values.detail)
                    .bind(values.status)
                    .bind(values.executed_at)
                    .execute(connection)
                    .await?;
                Ok(())
            })
            .await
    }

    /// 返回某脚本最近的审计行（倒序，上限 `limit`）。只读。
    pub async fn list_recent_for_script(
        &self,
        script_id: &str,
        limit: i64,
    ) -> Result<Vec<IdclAuditRecord>, AppError> {
        self.database
            .run(async |connection| {
                let sql = format!(
                    "SELECT {AUDIT_COLUMNS} FROM idcl_audit_log WHERE script_id = $1 \
                 ORDER BY executed_at DESC, id DESC LIMIT $2"
                );
                Ok(sqlx::query_as::<_, IdclAuditRecord>(&sql)
                    .bind(script_id)
                    .bind(limit)
                    .fetch_all(connection)
                    .await?)
            })
            .await
    }

    /// 删除 `executed_at < cutoff` 的审计行（保留窗口外）。返回删除条数。GC 任务调用。
    /// 副作用：`idcl_audit_log` 表 DELETE。
    pub async fn delete_older_than(&self, cutoff: i64) -> Result<u64, AppError> {
        self.database
            .run(async |connection| {
                let deleted =
                    sqlx::query_scalar::<_, i64>("SELECT api.delete_idcl_audit_older_than($1)")
                        .bind(cutoff)
                        .fetch_one(connection)
                        .await?;
                Ok(deleted as u64)
            })
            .await
    }
}

/// 一次脚本执行的统计写值（`idcl_run_stats`）。借用避免热路径克隆。`peak_memory_kb` Phase A
/// 恒为 0（无分配器插桩，见 service::idcl_event_dispatcher 顶层说明）。
pub struct IdclRunStatsWriteValues<'a> {
    pub run_id: &'a str,
    pub script_id: &'a str,
    pub event_type: &'a str,
    pub started_at: i64,
    pub finished_at: i64,
    pub instructions_executed: i32,
    pub status: &'a str,
    pub error_message: Option<&'a str>,
}

/// 执行统计仓库（`idcl_run_stats`）。调度器每次运行落一行，GC 任务按保留窗口清理。
#[derive(Clone)]
pub struct IdclRunStatsRepository {
    database: IdclTenantStore,
}

/// IDCL 自有通知 outbox 的一次领取结果。网络凭据不进入本数据库；这里只保存投递意图、
/// 幂等键和有限状态。
#[derive(Debug, Clone, FromRow)]
pub struct IdclNotificationOutboxRecord {
    pub id: String,
    pub script_id: String,
    pub run_id: String,
    pub event_type: String,
    pub channel: String,
    pub profile: String,
    pub target: String,
    pub subject: Option<String>,
    pub body: String,
    pub attempt_count: i32,
}

#[derive(Clone)]
pub struct IdclNotificationOutboxRepository {
    database: IdclTenantStore,
}

impl IdclNotificationOutboxRepository {
    pub fn new(database: IdclTenantStore) -> Self {
        Self { database }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn enqueue(
        &self,
        id: &str,
        script_id: &str,
        run_id: &str,
        event_type: &str,
        channel: &str,
        target: &str,
        subject: Option<&str>,
        body: &str,
        now: i64,
    ) -> Result<(), AppError> {
        self.database
            .run(async |connection| {
                sqlx::query_scalar::<_, bool>(
                    "SELECT api.enqueue_idcl_notification($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                )
                .bind(id)
                .bind(script_id)
                .bind(run_id)
                .bind(event_type)
                .bind(channel)
                .bind(target)
                .bind(subject)
                .bind(body)
                .bind(now)
                .fetch_one(connection)
                .await?;
                Ok(())
            })
            .await
    }

    pub async fn claim_due(
        &self,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> Result<Vec<IdclNotificationOutboxRecord>, AppError> {
        self.database
            .run(async |connection| {
                let rows = sqlx::query_as::<_, IdclNotificationOutboxRecord>(
                    "SELECT * FROM api.claim_idcl_notifications($1, $2, $3)",
                )
                .bind(now)
                .bind(lease_until)
                .bind(limit as i32)
                .fetch_all(connection)
                .await?;
                Ok(rows)
            })
            .await
    }

    pub async fn mark_sent(
        &self,
        id: &str,
        attempt_count: i32,
        delivery_id: &str,
        now: i64,
    ) -> Result<bool, AppError> {
        self.database
            .run(async |connection| {
                let result = sqlx::query_scalar::<_, bool>(
                    "SELECT api.mark_idcl_notification_sent($1, $2, $3, $4)",
                )
                .bind(id)
                .bind(attempt_count)
                .bind(delivery_id)
                .bind(now)
                .fetch_one(connection)
                .await?;
                Ok(result)
            })
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn mark_failed(
        &self,
        id: &str,
        attempt_count: i32,
        error: &str,
        retryable: bool,
        retry_at: i64,
        now: i64,
    ) -> Result<bool, AppError> {
        self.database
            .run(async |connection| {
                let result = sqlx::query_scalar::<_, bool>(
                    "SELECT api.mark_idcl_notification_failed($1, $2, $3, $4, $5, $6)",
                )
                .bind(id)
                .bind(attempt_count)
                .bind(error)
                .bind(retryable)
                .bind(retry_at)
                .bind(now)
                .fetch_one(connection)
                .await?;
                Ok(result)
            })
            .await
    }

    pub async fn delete_terminal_older_than(&self, cutoff: i64) -> Result<u64, AppError> {
        self.database
            .run(async |connection| {
                let deleted = sqlx::query_scalar::<_, i64>(
                    "SELECT api.delete_idcl_notifications_older_than($1)",
                )
                .bind(cutoff)
                .fetch_one(connection)
                .await?;
                Ok(deleted as u64)
            })
            .await
    }
}

impl IdclRunStatsRepository {
    pub fn new(database: IdclTenantStore) -> Self {
        Self { database }
    }

    /// 用执行器事务的租户身份读取运行结果；已删除脚本的历史仍以脚本 ID 显示。
    pub async fn page(
        &self,
        q: &crate::domain::idcl::RunPageQuery,
    ) -> Result<serde_json::Value, AppError> {
        q.validate()?;
        self.database
            .run(async |conn| {
                let value: String = sqlx::query_scalar(include_str!("idcl-run-page.sql"))
                    .bind(q.script_id.as_deref())
                    .bind(q.keyword.as_deref())
                    .bind(q.status.as_deref())
                    .bind(q.start)
                    .bind(q.end)
                    .bind(q.size)
                    .bind((q.page - 1) * q.size)
                    .fetch_one(conn)
                    .await?;
                serde_json::from_str(&value).map_err(AppError::internal_from)
            })
            .await
    }

    pub async fn finish_timer(&self, values: &IdclRunStatsWriteValues<'_>) -> Result<(), AppError> {
        self.database
            .run(async |conn| {
                sqlx::query("SELECT api.finish_idcl_timer($1,$2,$3,$4)")
                    .bind(values.run_id)
                    .bind(values.status)
                    .bind(values.instructions_executed)
                    .bind(values.error_message)
                    .execute(conn)
                    .await?;
                Ok(())
            })
            .await
    }

    /// 插入一条执行统计行。每次事件运行一行。副作用：`idcl_run_stats` 表 INSERT。
    pub async fn insert_stats(&self, values: &IdclRunStatsWriteValues<'_>) -> Result<(), AppError> {
        self.database
            .run(async |connection| {
                sqlx::query("SELECT api.insert_idcl_run_stats($1, $2, $3, $4, $5, $6, $7, $8)")
                    .bind(values.run_id)
                    .bind(values.script_id)
                    .bind(values.event_type)
                    .bind(values.started_at)
                    .bind(values.finished_at)
                    .bind(values.instructions_executed)
                    .bind(values.status)
                    .bind(values.error_message)
                    .execute(connection)
                    .await?;
                Ok(())
            })
            .await
    }

    /// 删除 `started_at < cutoff` 的执行统计行。返回删除条数。GC 任务调用。
    /// 副作用：`idcl_run_stats` 表 DELETE。
    pub async fn delete_older_than(&self, cutoff: i64) -> Result<u64, AppError> {
        self.database
            .run(async |connection| {
                let deleted =
                    sqlx::query_scalar::<_, i64>("SELECT api.delete_idcl_run_stats_older_than($1)")
                        .bind(cutoff)
                        .fetch_one(connection)
                        .await?;
                Ok(deleted as u64)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::is_safe_sandbox_table;

    #[test]
    fn accepts_canonical_sandbox_table_name() {
        assert!(is_safe_sandbox_table(
            "script_0123456789abcdef0123456789abcdef"
        ));
    }

    #[test]
    fn rejects_injection_and_malformed_names() {
        assert!(!is_safe_sandbox_table("script_"));
        assert!(!is_safe_sandbox_table("idcl_scripts"));
        assert!(!is_safe_sandbox_table(
            "script_0123456789abcdef0123456789abcde"
        )); // 31 位
        assert!(!is_safe_sandbox_table(
            "script_0123456789abcdef0123456789abcdeZZ"
        )); // 非 hex
        assert!(!is_safe_sandbox_table(
            "script_x; DROP TABLE idcl_scripts;--"
        )); // 注入
    }
}
