use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode};
use sqlx::{Postgres, Transaction};

use crate::config::{DatabasePoolSection, PostgresSection};
use crate::error::AppError;

const MAX_PG_HOST_BYTES: usize = 253;
const MAX_PG_IDENTIFIER_BYTES: usize = 128;
const DATABASE_SEARCH_PATH: &str = "api,data,audit,pg_catalog";

#[derive(Debug, Clone, Copy)]
pub struct DatabasePoolStatus {
    pub size: u32,
    pub idle: usize,
}

/// Validated SQLx PostgreSQL access boundary.
///
/// Contract:
/// - Credentials are passed through `PgConnectOptions`, never interpolated into a DSN.
/// - Pool creation is lazy and performs no database migration or initialization.
/// - `acquire`, `begin`, and `ping` are the shared entry points for later repositories.
/// - Complexity: O(1) application work per method, excluding database/network work.
#[derive(Clone)]
pub struct DatabaseStore {
    pool: PgPool,
}

impl DatabaseStore {
    /// 从既有连接池构造单独的 `DatabaseStore`（供独立数据库的仓储复用同一份池配置）。
    pub(crate) fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn new(
        postgres: &PostgresSection,
        pool_config: &DatabasePoolSection,
    ) -> anyhow::Result<Self> {
        let connect_options = build_connect_options(postgres)?;
        let pool = PgPoolOptions::new()
            .max_connections(pool_config.effective_max_connections())
            .min_connections(pool_config.effective_min_connections())
            .acquire_timeout(Duration::from_secs(
                pool_config.effective_acquire_timeout_seconds(),
            ))
            .connect_lazy_with(connect_options);
        Ok(Self { pool })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn status(&self) -> DatabasePoolStatus {
        DatabasePoolStatus {
            size: self.pool.size(),
            idle: self.pool.num_idle(),
        }
    }

    pub async fn begin(&self) -> Result<Transaction<'_, Postgres>, AppError> {
        self.begin_request(false, false).await
    }

    pub(crate) async fn directory_snapshot(&self) -> Result<Transaction<'_, Postgres>, AppError> {
        self.begin_request(true, true).await
    }

    /// 密码准备结束后，在业务写事务中重新核对请求主体的授权版本和租户代次。
    pub(crate) async fn identity_write(&self) -> Result<Transaction<'_, Postgres>, AppError> {
        self.begin_request(false, true).await
    }

    async fn begin_request(
        &self,
        snapshot: bool,
        recheck: bool,
    ) -> Result<Transaction<'_, Postgres>, AppError> {
        // 后台事务也显式置空，不能沿用连接上已有的请求身份。
        let context = crate::security::audit_context::current();
        let tenant = context.as_ref().and_then(|ctx| ctx.tenant_id);
        let platform_scope = context.as_ref().is_some_and(|ctx| ctx.platform_scope);
        let mut transaction = self.begin_context(tenant, platform_scope, snapshot).await?;
        if let Ok(sid) = crate::security::audit_context::SHADOW.try_with(|sid| *sid) {
            sqlx::query("SELECT api.bind_shadow_transaction($1,$2,$3)")
                .bind(sid)
                .bind(tenant)
                .bind(context.as_ref().map(|ctx| &ctx.actor_id))
                .execute(&mut *transaction)
                .await?;
        }
        let Some(revision) = crate::security::audit_context::session_revision().filter(|_| recheck)
        else {
            sqlx::query("SELECT api.set_audit_context($1,$2,NULL,NULL)")
                .bind(context.as_ref().map(|ctx| ctx.actor_id.as_str()))
                .bind(context.as_ref().and_then(|ctx| ctx.request_id.as_deref()))
                .execute(&mut *transaction)
                .await?;
            return Ok(transaction);
        };
        if revision.expires_at <= crate::time::now_epoch_millis() {
            return Err(AppError::Unauthorized);
        }
        let result = sqlx::query(
            "SELECT api.set_audit_context($1,$2,NULL,NULL)
             WHERE EXISTS (
               SELECT FROM api.auth_session_scope($1,$4) s JOIN api.auth_find_user($1) u ON true
               WHERE s.tenant_id IS NOT DISTINCT FROM $5::uuid AND u.status AND u.authz_version=$3
             )",
        )
        .bind(context.as_ref().map(|ctx| ctx.actor_id.as_str()))
        .bind(context.as_ref().and_then(|ctx| ctx.request_id.as_deref()))
        .bind(revision.version)
        .bind(revision.epoch)
        .bind(tenant)
        .fetch_optional(&mut *transaction)
        .await?;
        if result.is_none() {
            return Err(AppError::Unauthorized);
        }
        Ok(transaction)
    }

    /// 以显式租户/平台作用域开启事务；用于没有请求任务上下文的认证与后台路径。
    pub(crate) async fn begin_scoped(
        &self,
        tenant: Option<uuid::Uuid>,
        platform_scope: bool,
    ) -> Result<Transaction<'_, Postgres>, AppError> {
        self.begin_context(tenant, platform_scope, false).await
    }

    async fn begin_context(
        &self,
        tenant: Option<uuid::Uuid>,
        platform_scope: bool,
        snapshot: bool,
    ) -> Result<Transaction<'_, Postgres>, AppError> {
        let mut transaction = self.pool.begin().await?;
        if snapshot {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *transaction)
                .await?;
        }
        sqlx::query(
            "SELECT set_config('adms.tenant_id',$1,true),set_config('adms.platform_scope',$2,true)",
        )
        .bind(tenant.map(|id| id.to_string()).unwrap_or_default())
        .bind(if platform_scope { "true" } else { "" })
        .execute(&mut *transaction)
        .await?;
        Ok(transaction)
    }

    /// 在当前可信身份的短事务中完成查询；失败时回滚，不跨存储 IPC 持有连接或行锁。
    pub(crate) async fn in_context<T>(
        &self,
        run: impl AsyncFnOnce(&mut sqlx::PgConnection) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let mut tx = self.begin().await?;
        let value = run(&mut tx).await?;
        tx.commit().await?;
        Ok(value)
    }

    pub async fn ping(&self) -> Result<(), AppError> {
        let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(&self.pool).await?;
        Ok(())
    }
}

fn build_connect_options(postgres: &PostgresSection) -> anyhow::Result<PgConnectOptions> {
    validate_component("database.postgres.host", &postgres.host, MAX_PG_HOST_BYTES)?;
    validate_component(
        "database.postgres.database",
        &postgres.database,
        MAX_PG_IDENTIFIER_BYTES,
    )?;
    validate_component(
        "database.postgres.username",
        &postgres.username,
        MAX_PG_IDENTIFIER_BYTES,
    )?;
    if postgres.port == 0 {
        anyhow::bail!("database.postgres.port must be positive");
    }
    if postgres.password.is_empty() || postgres.password == "__CORE_DB_PASSWORD__" {
        anyhow::bail!("database.postgres.password must not be empty");
    }

    // PostgreSQL libpq-style SSL modes. `prefer` is the driver default; `disable` suits a trusted
    // loopback/isolated network. `verify-ca`/`verify-full` require a CA certificate.
    let ssl_mode = match postgres.ssl.mode.as_str() {
        "disabled" => PgSslMode::Disable,
        "preferred" => PgSslMode::Prefer,
        "required" => PgSslMode::Require,
        "verify-ca" => PgSslMode::VerifyCa,
        "verify-identity" => PgSslMode::VerifyFull,
        _ => anyhow::bail!(
            "database.postgres.ssl.mode must be one of disabled, preferred, required, verify-ca, verify-identity"
        ),
    };

    let has_client_certificate = !postgres.ssl.client_certificate.is_empty();
    let has_client_key = !postgres.ssl.client_key.is_empty();
    if has_client_certificate != has_client_key {
        anyhow::bail!(
            "database.postgres.ssl.clientCertificate and clientKey must be configured together"
        );
    }
    if matches!(ssl_mode, PgSslMode::VerifyCa | PgSslMode::VerifyFull)
        && postgres.ssl.ca_certificate.is_empty()
    {
        anyhow::bail!(
            "database.postgres.ssl.caCertificate is required for certificate verification"
        );
    }
    if matches!(ssl_mode, PgSslMode::Disable)
        && (!postgres.ssl.ca_certificate.is_empty() || has_client_certificate)
    {
        anyhow::bail!("database.postgres.ssl certificate paths require an enabled SSL mode");
    }

    validate_optional_file(
        "database.postgres.ssl.caCertificate",
        &postgres.ssl.ca_certificate,
    )?;
    validate_optional_file(
        "database.postgres.ssl.clientCertificate",
        &postgres.ssl.client_certificate,
    )?;
    validate_optional_file("database.postgres.ssl.clientKey", &postgres.ssl.client_key)?;

    let mut options = PgConnectOptions::new()
        .host(postgres.host.trim())
        .port(postgres.port)
        .database(postgres.database.trim())
        .username(postgres.username.trim())
        .password(&postgres.password)
        .ssl_mode(ssl_mode)
        // 权限视图展开后的估算成本很高，短请求不应逐次编译整棵执行计划。
        .options([("search_path", DATABASE_SEARCH_PATH), ("jit", "off")]);

    if !postgres.ssl.ca_certificate.is_empty() {
        options = options.ssl_root_cert(&postgres.ssl.ca_certificate);
    }
    if has_client_certificate {
        options = options
            .ssl_client_cert(&postgres.ssl.client_certificate)
            .ssl_client_key(&postgres.ssl.client_key);
    }
    Ok(options)
}

/// 为独立执行面建立固定本机 PostgreSQL 连接池。
///
/// URL 只承载部署期生成的 app 凭据；database、username、host、port 和启动参数由调用方
/// 固定。拒绝 query/fragment，避免 DSN `options` 覆盖最小权限 `search_path`。
pub async fn connect_executor_pool(
    database_url: &str,
    expected_database: &str,
    expected_username: &str,
    max_connections: u32,
) -> anyhow::Result<PgPool> {
    let options =
        build_executor_connect_options(database_url, expected_database, expected_username)?;
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options)
        .await
        .map_err(|_| anyhow::anyhow!("执行面 PostgreSQL 连接失败"))
}

fn build_executor_connect_options(
    database_url: &str,
    expected_database: &str,
    expected_username: &str,
) -> anyhow::Result<PgConnectOptions> {
    let parsed =
        url::Url::parse(database_url).map_err(|_| anyhow::anyhow!("执行面数据库 URL 非法"))?;
    let expected_path = format!("/{expected_database}");
    if parsed.scheme() != "postgres"
        || parsed.host_str() != Some("127.0.0.1")
        || parsed.port_or_known_default() != Some(5432)
        || parsed.path() != expected_path.as_str()
        || parsed.username() != expected_username
        || parsed.password().is_none_or(str::is_empty)
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        anyhow::bail!("执行面数据库连接不在固定 allowlist");
    }
    let path = if expected_username == "adms_auth_app" {
        "pg_catalog,identity"
    } else {
        DATABASE_SEARCH_PATH
    };
    PgConnectOptions::from_str(database_url)
        .map(|options| options.options([("search_path", path)]))
        .map_err(|_| anyhow::anyhow!("执行面数据库连接参数非法"))
}

fn validate_component(name: &str, value: &str, max_bytes: usize) -> anyhow::Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes {
        anyhow::bail!("{name} must contain between 1 and {max_bytes} bytes");
    }
    if trimmed != value || trimmed.chars().any(char::is_control) {
        anyhow::bail!("{name} contains invalid whitespace or control characters");
    }
    Ok(())
}

fn validate_optional_file(name: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty() {
        return Ok(());
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        anyhow::bail!("{name} contains invalid whitespace or control characters");
    }
    if !Path::new(value).is_file() {
        anyhow::bail!("{name} does not point to a readable file");
    }
    Ok(())
}

#[cfg(test)]
mod tenant_pool_test;

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_postgres() -> PostgresSection {
        PostgresSection {
            password: "test:p@ss/word?#".to_string(),
            ..PostgresSection::default()
        }
    }

    #[test]
    fn builds_structured_connect_options_without_network_access() {
        build_connect_options(&valid_postgres()).expect("PostgreSQL options");
    }

    #[test]
    fn rejects_unknown_ssl_mode() {
        let mut postgres = valid_postgres();
        postgres.ssl.mode = "unknown".to_string();

        let error = build_connect_options(&postgres).expect_err("invalid SSL mode");
        assert!(error.to_string().contains("ssl.mode"));
    }

    #[test]
    fn rejects_incomplete_client_certificate_pair() {
        let mut postgres = valid_postgres();
        postgres.ssl.mode = "required".to_string();
        postgres.ssl.client_certificate = "client.crt".to_string();

        let error = build_connect_options(&postgres).expect_err("incomplete client certificate");
        assert!(error.to_string().contains("configured together"));
    }

    // ---- Installer contract ---------------------------------------------------------------
    //
    // `scripts/sql/init.postgres.sh` is admin-run only (the application never invokes it), so its
    // behaviour cannot be exercised from a unit test. What these tests do enforce is the
    // cross-file consistency that silently broke before: every schema the DDL declares must be
    // granted to the application role, migrations must be applied without per-file edits, and the
    // seeds must run in their documented dependency order. Expected values are derived from the
    // *other* files, never from the installer itself, so a drift in either side fails the test.

    const INIT_SCRIPT: &str = include_str!("../../../scripts/sql/init.postgres.sh");
    const POSTGRES_SCHEMA: &str = include_str!("../../../scripts/sql/schema.postgres.sql");
    const POSTGRES_API: &str = include_str!("../../../scripts/sql/api.postgres.sql");
    const POSTGRES_SEED: &str = include_str!("../../../scripts/sql/seed.postgres.sql");

    /// Schema names declared by `CREATE SCHEMA [IF NOT EXISTS] <name>;` in the canonical DDL.
    fn declared_non_public_schemas() -> Vec<String> {
        POSTGRES_SCHEMA
            .lines()
            .filter_map(|line| {
                let rest = line.trim().strip_prefix("CREATE SCHEMA")?;
                let rest = rest.trim();
                let rest = rest.strip_prefix("IF NOT EXISTS").unwrap_or(rest);
                let name = rest.trim().trim_end_matches(';').trim().trim_matches('"');
                (!name.is_empty() && name != "public").then(|| name.to_string())
            })
            .collect()
    }

    // ---- 部署 IPC 边界合同 ------------------------------------------------------------------
    //
    // RDaemon 通过执行面 socket 提交 JSON 快照；worker 通过同一执行面 socket 获取内存快照。
    // 单元模板是权限边界的权威声明，因此在这里锁定它们的路径和环境变量。

    const RDAEMON_UNIT: &str =
        include_str!("../../../.gitlab/systemd/adms-rdaemon.service.template");
    const WORKER_UNIT: &str =
        include_str!("../../../.gitlab/systemd/adms-snmp-watcher.service.template");
    const EXECUTOR_UNIT: &str =
        include_str!("../../../.gitlab/systemd/adms-snmp-executor.service.template");

    /// Collects the paths a unit template declares as writable.
    fn read_write_paths(unit: &str) -> Vec<String> {
        unit.lines()
            .filter_map(|line| line.trim().strip_prefix("ReadWritePaths="))
            .flat_map(|value| value.split_whitespace())
            .map(str::to_string)
            .collect()
    }

    /// Collects the paths a unit template declares as read-only.
    fn read_only_paths(unit: &str) -> Vec<String> {
        unit.lines()
            .filter_map(|line| line.trim().strip_prefix("ReadOnlyPaths="))
            .flat_map(|value| value.split_whitespace())
            .map(str::to_string)
            .collect()
    }

    /// Reads an `Environment=NAME=value` declaration out of a unit template.
    fn unit_environment(unit: &str, name: &str) -> String {
        unit.lines()
            .filter_map(|line| line.trim().strip_prefix("Environment="))
            .find_map(|value| value.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("unit does not set {name}"))
            .to_string()
    }

    #[test]
    fn rdaemon_can_access_controlled_executor_ipc() {
        let socket_path = unit_environment(WORKER_UNIT, "SNMP_WATCHER_EXECUTOR_SOCKET");
        assert_eq!(socket_path, "/run/devicemanage/snmp-watcher/executor.sock");
        let daemon_writable = read_write_paths(RDAEMON_UNIT);
        assert!(
            daemon_writable
                .iter()
                .any(|prefix| socket_path.starts_with(prefix))
        );
        for directory in [
            "/run/devicemanage/snmp-watcher",
            "/run/devicemanage/storage-executor",
            "/run/devicemanage/identity-executor",
            "/run/devicemanage/notification-executor",
            "/run/devicemanage/idcl-executor",
        ] {
            assert!(
                daemon_writable.iter().any(|prefix| prefix == directory),
                "RDaemon must be allowed to connect to controlled IPC directory {directory}"
            );
        }
        assert!(
            !daemon_writable
                .iter()
                .any(|prefix| prefix.contains("shared/plugin-config"))
        );
        let executor_writable = read_write_paths(EXECUTOR_UNIT);
        assert!(
            executor_writable
                .iter()
                .any(|prefix| socket_path.starts_with(prefix))
        );
        let worker_writable = read_write_paths(WORKER_UNIT);
        assert!(
            worker_writable
                .iter()
                .any(|prefix| socket_path.starts_with(prefix))
        );
        assert!(
            !read_only_paths(WORKER_UNIT)
                .iter()
                .any(|prefix| socket_path.starts_with(prefix))
        );
    }

    #[test]
    fn executor_connection_rejects_dsn_option_overrides() {
        let base = "postgres://adms_auth_app:test@127.0.0.1:5432/device_manage";
        build_executor_connect_options(base, "device_manage", "adms_auth_app")
            .expect("固定执行面数据库 URL");
        assert!(
            build_executor_connect_options(
                &format!("{base}?options=-c%20search_path%3Dpublic"),
                "device_manage",
                "adms_auth_app"
            )
            .is_err()
        );
        assert!(
            build_executor_connect_options(
                "postgres://adms_storage_app:test@127.0.0.1:5432/device_manage",
                "device_manage",
                "adms_auth_app"
            )
            .is_err()
        );
    }

    #[test]
    fn installer_grants_usage_without_schema_create_to_the_application_role() {
        let schemas = declared_non_public_schemas();
        for schema in schemas {
            // 新增私有 schema 时，安装器必须同步授予 USAGE，但 app 永远不得取得 CREATE。
            assert!(
                INIT_SCRIPT.contains(&schema),
                "init.postgres.sh 未提及 schema {schema}"
            );
            assert!(
                INIT_SCRIPT.contains("GRANT USAGE ON SCHEMA api, data, audit"),
                "init.postgres.sh 必须向运行角色授予私有 schema USAGE"
            );
            assert!(
                INIT_SCRIPT.contains("REVOKE CREATE ON SCHEMA api, data, audit"),
                "init.postgres.sh 必须显式撤销运行角色的 schema CREATE"
            );
        }
        assert!(!INIT_SCRIPT.contains("GRANT USAGE, CREATE ON SCHEMA"));
        assert!(INIT_SCRIPT.contains("DB_OWNER=\"device_manage_owner\""));
        assert!(!INIT_SCRIPT.contains("OWNER \"$DB_USER\""));
    }

    #[test]
    fn installer_applies_migrations_without_hardcoding_filenames() {
        // Every numbered PostgreSQL migration uses the explicit `.postgres.sql` suffix. The
        // installer must discover those files by pattern and never feed legacy MySQL SQL to psql.
        assert!(
            INIT_SCRIPT.contains("schema_migrations"),
            "init.postgres.sh must record applied migrations in a schema_migrations ledger"
        );
        for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../scripts/sql"))
            .expect("scripts/sql directory")
        {
            let name = entry.expect("dir entry").file_name();
            let name = name.to_string_lossy();
            if !name.ends_with(".postgres.sql") || !name.starts_with(|c: char| c.is_ascii_digit()) {
                continue;
            }
            assert!(
                !INIT_SCRIPT.contains(name.as_ref()),
                "init.postgres.sh hardcodes migration {name}; it must be discovered by pattern \
                 so new migrations need no installer edit"
            );
        }
    }

    #[test]
    fn installer_detects_a_pre_existing_schema_before_importing_it() {
        // schema.postgres.sql uses bare `CREATE TABLE` (no IF NOT EXISTS), so re-importing it into
        // a populated database aborts under ON_ERROR_STOP=1. The installer must therefore probe for
        // an already-initialized database rather than relying solely on its own ledger — otherwise
        // the very first run against an existing deployment fails instead of upgrading it.
        let probes_existing_tables = INIT_SCRIPT.contains("information_schema.tables")
            || INIT_SCRIPT.contains("to_regclass");
        assert!(
            probes_existing_tables,
            "init.postgres.sh must detect an already-initialized database before importing schema"
        );
        for legacy_table in ["public.users", "public.iam_users"] {
            assert!(
                INIT_SCRIPT.contains(legacy_table),
                "初始化器必须拒绝遗留 public 表 {legacy_table}"
            );
        }
    }

    #[test]
    fn installer_runs_seeds_in_their_documented_dependency_order() {
        // seed.postgres.sql documents its own prerequisite: it fills the super-admin grants by
        // selecting from the catalog tables, so the catalog seed must already be loaded.
        let dependency = "seed.iam-catalog.postgres.sql";
        assert!(
            POSTGRES_SEED.contains(&format!("Run scripts/sql/{dependency} before this script")),
            "seed.postgres.sql should document its dependency on {dependency}"
        );
        // Assert against the ordered SEED_FILES declaration that drives the loop, not against the
        // first textual mention anywhere in the file (comments would dominate that).
        let declaration = INIT_SCRIPT
            .lines()
            .find(|line| line.contains("SEED_FILES=("))
            .expect("init.postgres.sh must declare an ordered SEED_FILES list");
        let catalog_at = declaration
            .find(dependency)
            .expect("SEED_FILES must include the catalog seed");
        let seed_at = declaration
            .find("seed.postgres.sql")
            .expect("SEED_FILES must include the base seed");
        assert!(
            catalog_at < seed_at,
            "SEED_FILES lists seed.postgres.sql before {dependency}, leaving the bootstrap \
             administrator with zero grants"
        );
    }

    #[test]
    fn clean_rebuild_excludes_legacy_authentication_state() {
        for legacy_table in ["main_sessions", "auth_login_attempts", "connection_tokens"] {
            assert!(
                !POSTGRES_SCHEMA.contains(legacy_table),
                "主库不得重新声明认证状态表 {legacy_table}"
            );
        }
        for legacy_function in [
            "create_main_session",
            "touch_main_session",
            "delete_main_session",
            "upsert_login_attempt",
            "delete_login_attempt",
            "create_connection_token",
            "consume_connection_token",
            "delete_expired_connection_tokens",
        ] {
            assert!(
                !POSTGRES_API.contains(legacy_function),
                "主库不得重新声明认证状态函数 {legacy_function}"
            );
        }
    }
}
