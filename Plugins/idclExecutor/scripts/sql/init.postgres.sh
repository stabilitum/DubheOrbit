#!/usr/bin/env bash
set -euo pipefail

# 仅由全量部署的 PostgreSQL 管理适配器调用；IDCL-Executor 运行时不执行 DDL。
DB_NAME="${ADMS_IDCL_DB_NAME:-adms_idcl}"
DB_USER="${ADMS_IDCL_DB_USER:-adms_idcl_app}"
DB_OWNER="adms_idcl_owner"
DB_PASSWORD_FILE="${ADMS_IDCL_DB_PASSWORD_FILE:?缺少 ADMS_IDCL_DB_PASSWORD_FILE}"
SCHEMA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMON_CONTRACT="$SCHEMA_DIR/../../../../scripts/sql/common/database-api-contracts.postgres.sql"
API_CONTRACT="$SCHEMA_DIR/api.postgres.sql"

[[ "$DB_NAME" == "adms_idcl" && "$DB_USER" == "adms_idcl_app" ]] || {
  echo "[adms-idcl-db] 数据库或运行角色不在固定 allowlist" >&2
  exit 1
}
[[ -f "$DB_PASSWORD_FILE" && ! -L "$DB_PASSWORD_FILE" ]] || { echo "[adms-idcl-db] 密码文件不存在" >&2; exit 1; }
[[ "$(stat -c '%a' "$DB_PASSWORD_FILE")" == "600" ]] || { echo "[adms-idcl-db] 密码文件权限必须为 0600" >&2; exit 1; }
DB_PASSWORD="$(<"$DB_PASSWORD_FILE")"
[[ -n "$DB_PASSWORD" && "$DB_PASSWORD" != *$'\n'* && "$DB_PASSWORD" != *$'\r'* ]] || { echo "[adms-idcl-db] 密码非法" >&2; exit 1; }

[[ "${EUID:-$(id -u)}" -eq 0 ]] || {
  echo "[adms-idcl-db] 初始化必须经受控 root 生命周期入口执行" >&2
  exit 1
}
[[ -f "$COMMON_CONTRACT" && ! -L "$COMMON_CONTRACT" ]] || { echo "[adms-idcl-db] 数据库公共合同缺失或类型非法" >&2; exit 1; }
[[ -f "$API_CONTRACT" && ! -L "$API_CONTRACT" ]] || { echo "[adms-idcl-db] IDCL 数据库接口合同缺失或类型非法" >&2; exit 1; }
run_psql() { runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 --echo-errors "$@"; }
run_db_psql() { PGOPTIONS='-c search_path=data,audit,api,pg_catalog' run_psql -d "$DB_NAME" "$@"; }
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
if [[ "$(run_psql -Atqc "SELECT 1 FROM pg_roles WHERE rolname = '$DB_OWNER'")" == "1" ]]; then
  run_psql -c "ALTER ROLE \"$DB_OWNER\" WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;"
else
  run_psql -c "CREATE ROLE \"$DB_OWNER\" WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;"
fi
if [[ "$(run_psql -Atqc "SELECT 1 FROM pg_roles WHERE rolname = '$DB_USER'")" != "1" ]]; then
  run_psql -c "CREATE ROLE \"$DB_USER\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;"
else
  run_psql -c "ALTER ROLE \"$DB_USER\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;"
fi
clear_role_memberships "$DB_OWNER"
clear_role_memberships "$DB_USER"
printf '%s\n%s\n' "$DB_PASSWORD" "$DB_PASSWORD" | run_psql -X -d postgres -c "\\password \"$DB_USER\"" >/dev/null
if [[ "$(run_psql -Atqc "SELECT 1 FROM pg_database WHERE datname = '$DB_NAME'")" != "1" ]]; then
  run_psql -c "CREATE DATABASE \"$DB_NAME\" OWNER \"$DB_OWNER\" ENCODING 'UTF8';"
else
  run_psql -c "ALTER DATABASE \"$DB_NAME\" OWNER TO \"$DB_OWNER\";"
fi
if [[ "$(run_psql -d "$DB_NAME" -Atqc "SELECT to_regclass('public.idcl_scripts') IS NOT NULL")" == "t" ]]; then
  echo "[adms-idcl-db] 检测到旧 public schema，必须按全量部署合同干净重建" >&2
  exit 1
fi
if [[ "$(run_psql -d "$DB_NAME" -Atqc "SELECT to_regclass('data.idcl_scripts') IS NOT NULL")" != "t" ]]; then
  run_db_psql --single-transaction \
    -c "SET ROLE \"$DB_OWNER\";" -f "$SCHEMA_DIR/schema.postgres.sql"
fi
# `psql -c` 不执行 :"var" 替换（pipeline #226 实测），标识符改由受控 shell 插值。
# 但 `-f` 文件路径仍按 psql 变量替换，故必须继续传 outbox_channel（合同里的触发器定义使用）。
run_db_psql --single-transaction -v outbox_channel="adms_idcl_outbox" \
  -c "SET ROLE \"$DB_OWNER\";" -f "$COMMON_CONTRACT" -f "$API_CONTRACT"
for required_function in \
  'api.delete_idcl_audit_older_than(bigint)' \
  'api.delete_idcl_run_stats_older_than(bigint)' \
  'api.delete_idcl_notifications_older_than(bigint)'; do
  [[ "$(run_db_psql -Atqc "SELECT to_regprocedure('$required_function') IS NOT NULL")" == "t" ]] || {
    echo "[adms-idcl-db] 缺少关键数据库函数：$required_function" >&2
    exit 1
  }
done
run_db_psql -c "REVOKE ALL ON DATABASE \"$DB_NAME\" FROM PUBLIC; GRANT CONNECT ON DATABASE \"$DB_NAME\" TO \"$DB_USER\";"
run_db_psql -c "REVOKE ALL ON SCHEMA public FROM PUBLIC, \"$DB_USER\"; REVOKE ALL ON SCHEMA api, data, audit FROM PUBLIC; GRANT USAGE ON SCHEMA api, data, audit TO \"$DB_USER\"; ALTER ROLE \"$DB_USER\" IN DATABASE \"$DB_NAME\" SET search_path = api, data, audit, pg_catalog;"
run_db_psql -c "GRANT SELECT ON ALL TABLES IN SCHEMA data TO \"$DB_USER\"; REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA data, audit FROM \"$DB_USER\"; REVOKE USAGE, UPDATE ON ALL SEQUENCES IN SCHEMA data, audit FROM \"$DB_USER\";"
run_db_psql -c "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE data.idcl_script_kv TO \"$DB_USER\";"
run_db_psql -c "GRANT SELECT ON ALL TABLES IN SCHEMA api TO \"$DB_USER\";"
run_db_psql -c "REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api, data, audit FROM PUBLIC; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO \"$DB_USER\";"
run_db_psql -c "ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA api, data, audit REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC; ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA api GRANT SELECT ON TABLES TO \"$DB_USER\"; ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA data GRANT SELECT ON TABLES TO \"$DB_USER\"; ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA data REVOKE ALL ON SEQUENCES FROM \"$DB_USER\"; REVOKE CREATE ON SCHEMA api, data, audit FROM \"$DB_USER\";"
run_db_psql -c "GRANT EXECUTE ON FUNCTION data.idcl_realm() TO \"$DB_USER\";"
echo "[adms-idcl-db] 初始化完成：database=$DB_NAME role=$DB_USER"
