use sqlx::{Postgres, Transaction};

use crate::error::AppError;

/// Acquires a transaction-scoped PostgreSQL advisory lock for one logical resource.
///
/// Contract:
/// - The application database role deliberately has **no UPDATE privilege** on business tables;
///   PostgreSQL requires table-level UPDATE for `SELECT ... FOR UPDATE` (SQLSTATE `42501`), so
///   write guards must serialize through advisory locks instead of row locks.
/// - `namespace` separates unrelated resources that happen to share a key (for example users and
///   nodes can both use numeric-looking ids); `key` is the resource identity in that namespace.
/// - The lock is held until the caller's transaction commits or rolls back and is automatically
///   released by PostgreSQL; callers must therefore pass the write transaction itself.
/// - The lock statement uses schema-qualified built-ins so a hostile `search_path` cannot redirect
///   the lock or hash functions.
/// - Complexity: O(1) database work plus a bounded key string; lock wait time is bounded by the
///   request timeout enforced by the HTTP layer.
pub(crate) async fn lock_resource(
    transaction: &mut Transaction<'_, Postgres>,
    namespace: &'static str,
    key: &str,
) -> Result<(), AppError> {
    let resource = format!("{namespace}:{key}");
    sqlx::query(
        "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::TEXT, 0::BIGINT))",
    )
    .bind(resource)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}
