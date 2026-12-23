#!/usr/bin/env bash
set -euo pipefail

# 仅由受控 root 生命周期调用；SNMP-Watcher/Executor 运行时绝不执行 DDL。
DB_NAME="${ADMS_SNMP_DB_NAME:-adms_snmp}"
DB_USER="${ADMS_SNMP_DB_USER:-adms_snmp_app}"
DB_OWNER="adms_snmp_owner"
DB_PASSWORD_FILE="${ADMS_SNMP_DB_PASSWORD_FILE:?缺少 ADMS_SNMP_DB_PASSWORD_FILE}"
SCHEMA_DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
COMMON_CONTRACT="$SCHEMA_DIR/../../../../scripts/sql/common/database-api-contracts.postgres.sql"
API_CONTRACT="$SCHEMA_DIR/api.postgres.sql"

[[ "$DB_NAME" == "adms_snmp" && "$DB_USER" == "adms_snmp_app" ]] || {
  echo "[adms-snmp-db] 数据库或运行角色不在固定 allowlist" >&2
  exit 1
}
[[ -f "$DB_PASSWORD_FILE" && ! -L "$DB_PASSWORD_FILE" ]] || {
  echo "[adms-snmp-db] 密码文件必须是普通文件且不得为符号链接" >&2
  exit 1
}
[[ "$(stat -c '%a' "$DB_PASSWORD_FILE")" == "600" ]] || {
  echo "[adms-snmp-db] 密码文件权限必须为 0600" >&2
  exit 1
}
DB_PASSWORD="$(<"$DB_PASSWORD_FILE")"
[[ -n "$DB_PASSWORD" && "$DB_PASSWORD" != *$'\n'* && "$DB_PASSWORD" != *$'\r'* ]] || {
  echo "[adms-snmp-db] 密码非法" >&2
  exit 1
}
[[ -f "$SCHEMA_DIR/schema.postgres.sql" ]] || {
  echo "[adms-snmp-db] schema.postgres.sql 不存在" >&2
  exit 1
}
[[ -f "$COMMON_CONTRACT" && ! -L "$COMMON_CONTRACT" ]] || {
  echo "[adms-snmp-db] 数据库公共合同缺失或类型非法" >&2
  exit 1
}
[[ -f "$API_CONTRACT" && ! -L "$API_CONTRACT" ]] || {
  echo "[adms-snmp-db] SNMP 数据库接口合同缺失或类型非法" >&2
  exit 1
}
[[ "${EUID:-$(id -u)}" -eq 0 ]] || {
  echo "[adms-snmp-db] 初始化必须经受控 root 生命周期入口执行" >&2
  exit 1
}

run_psql() { runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 --echo-errors "$@"; }
run_db_psql() {
  PGOPTIONS='-c search_path=data,audit,api,pg_catalog' run_psql -d "$DB_NAME" "$@"
}
run_owner_file() {
  run_db_psql --single-transaction -v db_owner="$DB_OWNER" -v sql_file="$1" <<'SQL'
SET ROLE :"db_owner";
\i :sql_file
SQL
}
role_exists() { [[ "$(run_psql -Atqc "SELECT 1 FROM pg_roles WHERE rolname = '$1'")" == "1" ]]; }
clear_role_memberships() {
  run_psql -v target_role="$1" <<'SQL'
SELECT format('REVOKE %I FROM %I', granted_role.rolname, member_role.rolname)
FROM pg_auth_members AS membership
JOIN pg_roles AS granted_role ON granted_role.oid = membership.roleid
JOIN pg_roles AS member_role ON member_role.oid = membership.member
WHERE granted_role.rolname = :'target_role' OR member_role.rolname = :'target_role'
\gexec
SQL
}
if role_exists "$DB_OWNER"; then
  run_psql -c "ALTER ROLE \"$DB_OWNER\" WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;"
else
  run_psql -c "CREATE ROLE \"$DB_OWNER\" WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;"
fi
if role_exists "$DB_USER"; then
  run_psql -c "ALTER ROLE \"$DB_USER\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;"
else
  run_psql -c "CREATE ROLE \"$DB_USER\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;"
fi
clear_role_memberships "$DB_OWNER"
clear_role_memberships "$DB_USER"
printf '%s\n%s\n' "$DB_PASSWORD" "$DB_PASSWORD" |
  run_psql -d postgres -c "\\password \"$DB_USER\"" >/dev/null
if [[ "$(run_psql -Atqc "SELECT 1 FROM pg_database WHERE datname = '$DB_NAME'")" == "1" ]]; then
  run_psql -c "ALTER DATABASE \"$DB_NAME\" OWNER TO \"$DB_OWNER\";"
else
  run_psql -c "CREATE DATABASE \"$DB_NAME\" OWNER \"$DB_OWNER\" ENCODING 'UTF8';"
fi

if [[ "$(run_psql -d "$DB_NAME" -Atqc "SELECT to_regclass('public.snmp_config_snapshot') IS NOT NULL")" == "t" ]]; then
  echo "[adms-snmp-db] 检测到旧 public schema，必须按全量部署合同干净重建" >&2
  exit 1
fi
if [[ "$(run_psql -d "$DB_NAME" -Atqc "SELECT to_regclass('data.snmp_config_snapshot') IS NOT NULL")" != "t" ]]; then
  run_owner_file "$SCHEMA_DIR/schema.postgres.sql"
fi

run_db_psql --single-transaction -v db_owner="$DB_OWNER" <<'SQL'
SET ROLE :"db_owner";
CREATE TABLE IF NOT EXISTS audit.schema_migrations (
  filename VARCHAR(255) NOT NULL PRIMARY KEY,
  applied_at BIGINT NOT NULL
);
INSERT INTO audit.schema_migrations (filename, applied_at)
VALUES ('schema.postgres.sql', (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT)
ON CONFLICT (filename) DO NOTHING;
SQL

migration_applied() {
  [[ "$(run_db_psql -At -v migration_name="$1" <<'SQL'
SELECT 1 FROM audit.schema_migrations WHERE filename = :'migration_name';
SQL
)" == "1" ]]
}
apply_migration() {
  run_db_psql --single-transaction -v db_owner="$DB_OWNER" \
    -v migration_name="$2" -v migration_file="$1" <<'SQL'
SET ROLE :"db_owner";
\i :migration_file
INSERT INTO audit.schema_migrations (filename, applied_at)
VALUES (:'migration_name', (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT)
SQL
}

# 公共合同依赖 schema 中的 data 表，必须先于所有日期化迁移执行。
run_db_psql --single-transaction -v db_owner="$DB_OWNER" \
  -v outbox_channel="adms_snmp_outbox" -c "SET ROLE \"$DB_OWNER\";" \
  -f "$COMMON_CONTRACT" -f "$API_CONTRACT"

# 关键执行面函数缺失时必须在初始化阶段 fail-closed，避免服务启动后才持续报错。
for required_function in \
  'api.promote_due_snmp_escalations(bigint,bigint)' \
  'api.claim_due_snmp_notifications(bigint,bigint,bigint)'; do
  [[ "$(run_db_psql -Atqc "SELECT to_regprocedure('$required_function') IS NOT NULL")" == "t" ]] || {
    echo "[adms-snmp-db] 缺少关键数据库函数：$required_function" >&2
    exit 1
  }
done

for migration in "$SCHEMA_DIR"/[0-9]*.postgres.sql; do
  [[ -f "$migration" ]] || continue
  name="$(basename "$migration")"
  [[ "$name" =~ ^[A-Za-z0-9._-]+$ ]] || {
    echo "[adms-snmp-db] 迁移文件名非法" >&2
    exit 1
  }
  migration_applied "$name" && continue
  apply_migration "$migration" "$name"
done
run_db_psql -v db_user="$DB_USER" -v db_owner="$DB_OWNER" -c "
  REVOKE ALL ON DATABASE adms_snmp FROM PUBLIC;
  GRANT CONNECT ON DATABASE adms_snmp TO \"$DB_USER\";
  REVOKE ALL ON SCHEMA public FROM PUBLIC, \"$DB_USER\";
  REVOKE ALL ON SCHEMA api, data, audit FROM PUBLIC;
  GRANT USAGE ON SCHEMA api, data, audit TO \"$DB_USER\";
  REVOKE CREATE ON SCHEMA api, data, audit FROM \"$DB_USER\";
  GRANT SELECT ON ALL TABLES IN SCHEMA api TO \"$DB_USER\";
  GRANT SELECT ON ALL TABLES IN SCHEMA data TO \"$DB_USER\";
  REVOKE SELECT ON data.snmp_sample FROM \"$DB_USER\";
  REVOKE ALL ON SCHEMA telemetry FROM \"$DB_USER\";
  REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA data, audit FROM \"$DB_USER\";
  REVOKE USAGE, UPDATE ON ALL SEQUENCES IN SCHEMA data, audit FROM \"$DB_USER\";
  REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api, data, audit FROM PUBLIC;
  GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO \"$DB_USER\";
  ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA api, data, audit
    REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
  ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA api
    GRANT SELECT ON TABLES TO \"$DB_USER\";
  ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA data
    GRANT SELECT ON TABLES TO \"$DB_USER\";
  ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA data
    REVOKE ALL ON SEQUENCES FROM \"$DB_USER\";
  ALTER ROLE \"$DB_USER\" IN DATABASE adms_snmp SET search_path = api, data, audit, pg_catalog;"

# PLAN-03 P4b 方案 A：审计 relay 在 `adms_snmp` 侧的专用角色。
#
# **只授 EXECUTE、不授任何表权限**：三条 outbox 函数都是 SECURITY DEFINER，
# relay 只需能调它们，不需要读写 `audit.outbox_event` 本体。
#
# 可选接入：`RELAY_USER` 与 `RELAY_PASSWORD_FILE` 同时存在才创建，否则跳过。
if [[ -n "${RELAY_USER:-}" && -n "${RELAY_PASSWORD_FILE:-}" && -f "$RELAY_PASSWORD_FILE" ]]; then
  [[ "$RELAY_USER" == "adms_snmp_relay" && ! -L "$RELAY_PASSWORD_FILE" && "$(stat -c '%a' "$RELAY_PASSWORD_FILE")" == "600" ]] || {
    echo "[adms-snmp-db] relay 角色或密码文件不符合最小权限合同" >&2
    exit 1
  }
  RELAY_PASSWORD="$(<"$RELAY_PASSWORD_FILE")"
  [[ -n "$RELAY_PASSWORD" && "$RELAY_PASSWORD" != *$'\n'* && "$RELAY_PASSWORD" != *$'\r'* ]] || exit 1
  if role_exists "$RELAY_USER"; then
    run_psql -c "ALTER ROLE \"$RELAY_USER\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;"
  else
    run_psql -c "CREATE ROLE \"$RELAY_USER\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;"
  fi
  clear_role_memberships "$RELAY_USER"
  run_psql -d "$DB_NAME" -c "GRANT CONNECT ON DATABASE \"$DB_NAME\" TO \"$RELAY_USER\";"
  printf '%s\n%s\n' "$RELAY_PASSWORD" "$RELAY_PASSWORD" |
    run_psql -d postgres -c "\\password \"$RELAY_USER\"" >/dev/null
  # relay 权限收敛必须由 postgres 管理员执行；DB_OWNER 不保证拥有所有 schema 的授权管理权。
  run_db_psql -v relay_user="$RELAY_USER" -c "
  REVOKE ALL ON SCHEMA api, data, audit FROM \"$RELAY_USER\";
  GRANT USAGE ON SCHEMA api, audit TO \"$RELAY_USER\";
  REVOKE ALL ON ALL TABLES IN SCHEMA api, data, audit FROM \"$RELAY_USER\";
  REVOKE ALL ON ALL SEQUENCES IN SCHEMA api, data, audit FROM \"$RELAY_USER\";
  REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api, data, audit FROM \"$RELAY_USER\";
  GRANT EXECUTE ON FUNCTION api.claim_outbox_events(text, bigint, bigint, int) TO \"$RELAY_USER\";
  GRANT EXECUTE ON FUNCTION api.mark_outbox_published(uuid, text, bigint) TO \"$RELAY_USER\";
  GRANT EXECUTE ON FUNCTION api.reschedule_outbox_event(uuid, text, bigint, text, boolean) TO \"$RELAY_USER\";"

  # ALTER ROLE ... IN DATABASE 必须在超级用户会话执行：SET ROLE 到非超级用户后该语句会因
  # 缺少 ADMIN/CREATEROLE 报“权限不够”（pipeline #224 实测，--echo-errors 已打印该语句）。
  run_psql -d "$DB_NAME" -c "ALTER ROLE \"$RELAY_USER\" IN DATABASE \"$DB_NAME\" SET search_path = api, audit, pg_catalog;"
  echo "[adms-snmp-db] 审计 relay 角色已就绪（仅 EXECUTE）：$RELAY_USER"
fi

echo "[adms-snmp-db] 初始化完成：database=$DB_NAME owner=$DB_OWNER role=$DB_USER"
