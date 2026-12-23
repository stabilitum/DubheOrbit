//! IDCL 引擎宿主实现与执行编排。把解释器的同步 `SideEffectHost` 契约桥接到异步 sqlx：
//!
//! - [`CollectingHost`]：纯内存宿主，缓冲全部副作用、不触碰真实资源。用于编辑器"测试"干跑，
//!   也是真实执行的日志/通知缓冲载体。
//! - [`SandboxHost`]：真实宿主。db.* 经 [`super::idcl_sandbox_sql::sanitize`] 净化后，在
//!   固定共享表的 RLS 事务内**即时执行**（读己之写）；log/notify 缓冲，
//!   运行成功后由 service 层统一落审计与外发件箱。
//!
//! 同步↔异步桥接：解释器在 `spawn_blocking` 线程内同步跑，SandboxHost 用 `Handle::block_on`
//! 在该阻塞线程上驱动 sqlx future——阻塞线程非 runtime worker，不会死锁。

use std::collections::BTreeMap;

use sqlx::{Column, PgPool, Row, ValueRef};

use crate::idcl::interpreter::SideEffectHost;
use crate::idcl::{IdclError, IdclResult, Value};

const MAX_NOTIFY_TARGET_BYTES: usize = 512;
const MAX_NOTIFY_BODY_BYTES: usize = 256 * 1024;

/// 一次通知请求的缓冲项（email/webhook/sms）。
#[derive(Debug, Clone)]
pub struct BufferedNotify {
    pub kind: String,
    pub target: String,
    pub detail: String,
}

/// 一次 log 输出的缓冲项。
#[derive(Debug, Clone)]
pub struct BufferedLog {
    pub level: String,
    pub message: String,
}

/// 纯内存宿主：缓冲 log/notify/db 请求，不执行任何真实副作用。db 读返回空集，db 写返回 0。
/// 用于干跑测试与真实执行的缓冲基座。
#[derive(Debug, Default)]
pub struct CollectingHost {
    pub logs: Vec<BufferedLog>,
    pub notifies: Vec<BufferedNotify>,
    pub db_writes: Vec<String>,
}

impl SideEffectHost for CollectingHost {
    fn log(&mut self, level: &str, message: &str) {
        self.logs.push(BufferedLog {
            level: level.to_string(),
            message: message.to_string(),
        });
    }

    fn notify(&mut self, kind: &str, target: &str, detail: &str) -> IdclResult<()> {
        if target.trim().is_empty()
            || target.len() > MAX_NOTIFY_TARGET_BYTES
            || detail.trim().is_empty()
            || detail.len() > MAX_NOTIFY_BODY_BYTES
        {
            return Err(IdclError::runtime("通知目标或正文超出允许范围"));
        }
        self.notifies.push(BufferedNotify {
            kind: kind.to_string(),
            target: target.to_string(),
            detail: detail.to_string(),
        });
        Ok(())
    }

    fn db_execute(&mut self, sql: &str) -> IdclResult<i64> {
        self.db_writes.push(sql.to_string());
        Ok(0)
    }

    fn db_query(&mut self, _sql: &str) -> IdclResult<Vec<Value>> {
        Ok(Vec::new())
    }
}

/// 真实沙箱宿主。db.* 即时执行于沙箱事务；log/notify 缓冲，供 service 层执行后落审计/外发件箱。
/// 持有 tokio runtime handle 以在阻塞线程内 `block_on` 驱动 sqlx。
pub struct SandboxHost {
    pool: PgPool,
    handle: tokio::runtime::Handle,
    /// 已通过 `is_safe_sandbox_table` 校验的不可变沙箱命名空间。
    sandbox_id: String,
    tenant_id: uuid::Uuid,
    /// db 单次查询返回行数上限，防止脚本一次拉爆内存。
    max_rows: i64,
    /// 单条 PostgreSQL 语句的墙钟上限，避免取消后阻塞线程仍长期占用连接。
    statement_timeout_ms: u64,
    /// 运行期资源预算；用于限制宿主缓冲区、查询结果和数据库调用次数。
    memory_budget_bytes: usize,
    max_db_calls: u64,
    buffered_bytes: usize,
    /// 缓冲的 log/notify，运行结束由 service 层 flush。
    pub collected: CollectingHost,
    /// 已执行的 db 写次数与影响行数汇总（审计用）。
    pub db_execute_count: u64,
    pub db_query_count: u64,
}

impl SandboxHost {
    /// `sandbox_id` 必须已通过形态校验；`handle` 为当前 tokio runtime 句柄。
    pub fn new(
        pool: PgPool,
        handle: tokio::runtime::Handle,
        realm: (uuid::Uuid, String),
        max_rows: i64,
        statement_timeout_ms: u64,
        memory_budget_bytes: usize,
        max_db_calls: u64,
    ) -> Self {
        Self {
            pool,
            handle,
            tenant_id: realm.0,
            sandbox_id: realm.1,
            max_rows,
            statement_timeout_ms,
            memory_budget_bytes: memory_budget_bytes.max(1024 * 1024),
            max_db_calls: max_db_calls.max(1),
            buffered_bytes: 0,
            collected: CollectingHost::default(),
            db_execute_count: 0,
            db_query_count: 0,
        }
    }

    /// 在绑定当前脚本 RLS 上下文的事务内执行一条净化后的写语句，返回影响行数。事务即时提交
    /// （读己之写）；失败自动回滚。
    fn run_execute(&self, sql: &str) -> IdclResult<i64> {
        let pool = self.pool.clone();
        let sql = sql.to_string();
        let sandbox_id = self.sandbox_id.clone();
        let tenant_id = self.tenant_id;
        let statement_timeout_ms = self.statement_timeout_ms;
        self.handle.block_on(async move {
            let mut tx = pool
                .begin()
                .await
                .map_err(|e| IdclError::runtime(format!("db 事务开启失败：{e}")))?;
            sqlx::query("SET LOCAL search_path = pg_catalog")
                .execute(&mut *tx)
                .await
                .map_err(|e| IdclError::runtime(format!("db 设置 search_path 失败：{e}")))?;
            sqlx::query("SELECT set_config('adms.idcl_sandbox_id', $1, true), set_config('adms.tenant_id', $2, true)")
                .bind(&sandbox_id)
                .bind(tenant_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(|e| IdclError::runtime(format!("db 设置沙箱上下文失败：{e}")))?;
            sqlx::query("SELECT set_config('statement_timeout', $1, true)")
                .bind(format!("{statement_timeout_ms}ms"))
                .execute(&mut *tx)
                .await
                .map_err(|e| IdclError::runtime(format!("db 设置语句超时失败：{e}")))?;
            let result = sqlx::query(&sql)
                .execute(&mut *tx)
                .await
                .map_err(|e| IdclError::runtime(format!("db 写执行失败：{e}")))?;
            tx.commit()
                .await
                .map_err(|e| IdclError::runtime(format!("db 事务提交失败：{e}")))?;
            Ok(result.rows_affected() as i64)
        })
    }

    /// 在绑定当前脚本 RLS 上下文的只读事务内执行一条净化后的查询，返回行集合（每行一个 Record）。
    fn run_query(&self, sql: &str) -> IdclResult<Vec<Value>> {
        let pool = self.pool.clone();
        let sql = sql.to_string();
        let sandbox_id = self.sandbox_id.clone();
        let tenant_id = self.tenant_id;
        let max_rows = self.max_rows;
        let statement_timeout_ms = self.statement_timeout_ms;
        self.handle.block_on(async move {
            let mut tx = pool
                .begin()
                .await
                .map_err(|e| IdclError::runtime(format!("db 事务开启失败：{e}")))?;
            sqlx::query("SET LOCAL search_path = pg_catalog")
                .execute(&mut *tx)
                .await
                .map_err(|e| IdclError::runtime(format!("db 设置 search_path 失败：{e}")))?;
            sqlx::query("SELECT set_config('adms.idcl_sandbox_id', $1, true), set_config('adms.tenant_id', $2, true)")
                .bind(&sandbox_id)
                .bind(tenant_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(|e| IdclError::runtime(format!("db 设置沙箱上下文失败：{e}")))?;
            sqlx::query("SELECT set_config('statement_timeout', $1, true)")
                .bind(format!("{statement_timeout_ms}ms"))
                .execute(&mut *tx)
                .await
                .map_err(|e| IdclError::runtime(format!("db 设置语句超时失败：{e}")))?;
            let rows = sqlx::query(&sql)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| IdclError::runtime(format!("db 查询失败：{e}")))?;
            tx.rollback().await.ok();
            if rows.len() as i64 > max_rows {
                return Err(IdclError::resource_exceeded(format!(
                    "db 查询返回行数超过上限 {max_rows}"
                )));
            }
            Ok(rows.iter().map(row_to_value).collect())
        })
    }
}

impl SideEffectHost for SandboxHost {
    fn log(&mut self, level: &str, message: &str) {
        let bytes = level.len().saturating_add(message.len());
        if self.buffered_bytes.saturating_add(bytes) <= self.memory_budget_bytes {
            self.buffered_bytes = self.buffered_bytes.saturating_add(bytes);
            self.collected.log(level, message);
        }
    }

    fn notify(&mut self, kind: &str, target: &str, detail: &str) -> IdclResult<()> {
        let bytes = kind
            .len()
            .saturating_add(target.len())
            .saturating_add(detail.len());
        if self.buffered_bytes.saturating_add(bytes) > self.memory_budget_bytes {
            return Err(IdclError::resource_exceeded("脚本输出超过内存预算"));
        }
        self.buffered_bytes = self.buffered_bytes.saturating_add(bytes);
        self.collected.notify(kind, target, detail)
    }

    fn db_execute(&mut self, sql: &str) -> IdclResult<i64> {
        if self.db_execute_count.saturating_add(self.db_query_count) >= self.max_db_calls {
            return Err(IdclError::resource_exceeded("脚本数据库调用次数超过上限"));
        }
        let clean = super::idcl_sandbox_sql::sanitize(sql).map_err(IdclError::forbidden)?;
        self.db_execute_count += 1;
        self.run_execute(&clean)
    }

    fn db_query(&mut self, sql: &str) -> IdclResult<Vec<Value>> {
        if self.db_execute_count.saturating_add(self.db_query_count) >= self.max_db_calls {
            return Err(IdclError::resource_exceeded("脚本数据库调用次数超过上限"));
        }
        let clean = super::idcl_sandbox_sql::sanitize(sql).map_err(IdclError::forbidden)?;
        self.db_query_count += 1;
        let values = self.run_query(&clean)?;
        let result_bytes: usize = values.iter().map(|value| format!("{value:?}").len()).sum();
        if self.buffered_bytes.saturating_add(result_bytes) > self.memory_budget_bytes {
            return Err(IdclError::resource_exceeded("脚本查询结果超过内存预算"));
        }
        self.buffered_bytes = self.buffered_bytes.saturating_add(result_bytes);
        Ok(values)
    }
}

/// 把一行 pg 结果转为 `Value::Map`（列名→值）。按列运行时类型尽力解码为 int/double/bool/String/null，
/// 覆盖沙箱表 KV 形态（k:text, v:text, updated_at:bigint）与脚本常见投影。未知类型回退为 null。
fn row_to_value(row: &sqlx::postgres::PgRow) -> Value {
    let mut map = BTreeMap::new();
    for (idx, col) in row.columns().iter().enumerate() {
        let name = col.name().to_string();
        let value = decode_column(row, idx);
        map.insert(name, value);
    }
    Value::Map(map)
}

/// 逐列解码：先判 NULL，再按常见类型顺序尝试。sqlx 的 try_get 类型不匹配会 Err，据此回退。
fn decode_column(row: &sqlx::postgres::PgRow, idx: usize) -> Value {
    if let Ok(raw) = row.try_get_raw(idx)
        && raw.is_null()
    {
        return Value::Null;
    }
    if let Ok(v) = row.try_get::<i64, _>(idx) {
        return Value::Int(v);
    }
    if let Ok(v) = row.try_get::<i32, _>(idx) {
        return Value::Int(v as i64);
    }
    if let Ok(v) = row.try_get::<f64, _>(idx) {
        return Value::Double(v);
    }
    if let Ok(v) = row.try_get::<bool, _>(idx) {
        return Value::Bool(v);
    }
    if let Ok(v) = row.try_get::<String, _>(idx) {
        return Value::Str(v);
    }
    Value::Null
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collecting_host_rejects_invalid_notification_boundaries() {
        let mut host = CollectingHost::default();

        assert!(host.notify("email", "", "body").is_err());
        assert!(host.notify("email", "ops@example.test", "").is_err());
        assert!(
            host.notify(
                "email",
                "ops@example.test",
                &"x".repeat(MAX_NOTIFY_BODY_BYTES + 1)
            )
            .is_err()
        );
        assert!(host.notifies.is_empty());
    }
}
