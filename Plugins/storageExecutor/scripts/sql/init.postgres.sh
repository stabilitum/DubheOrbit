#!/usr/bin/env bash
set -euo pipefail

# 仅由受控 root 生命周期调用；StorageExecutor 运行时绝不执行 DDL。
DB_NAME="${ADMS_STORAGE_DB_NAME:-adms_storage}"
DB_USER="${ADMS_STORAGE_DB_USER:-adms_storage_app}"
DB_OWNER="adms_storage_owner"
DB_PASSWORD_FILE="${ADMS_STORAGE_DB_PASSWORD_FILE:?缺少 ADMS_STORAGE_DB_PASSWORD_FILE}"
SCHEMA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMON_CONTRACT="$SCHEMA_DIR/../../../../scripts/sql/common/database-api-contracts.postgres.sql"
API_CONTRACT="$SCHEMA_DIR/api.postgres.sql"

[[ "$DB_NAME" == "adms_storage" && "$DB_USER" == "adms_storage_app" ]] || {
  echo "[adms-storage-db] 数据库或运行角色不在固定 allowlist" >&2
  exit 1
}
[[ -f "$DB_PASSWORD_FILE" && ! -L "$DB_PASSWORD_FILE" ]] || {
  echo "[adms-storage-db] 密码文件必须是普通文件且不得为符号链接" >&2
  exit 1
}
[[ "$(stat -c '%a' "$DB_PASSWORD_FILE")" == "600" ]] || {
  echo "[adms-storage-db] 密码文件权限必须为 0600" >&2
  exit 1
}
DB_PASSWORD="$(<"$DB_PASSWORD_FILE")"
[[ -n "$DB_PASSWORD" && "$DB_PASSWORD" != *$'\n'* && "$DB_PASSWORD" != *$'\r'* ]] || {
  echo "[adms-storage-db] 密码非法" >&2
  exit 1
}
[[ "${EUID:-$(id -u)}" -eq 0 ]] || {
  echo "[adms-storage-db] 初始化必须经受控 root 生命周期入口执行" >&2
  exit 1
}
[[ -f "$COMMON_CONTRACT" && ! -L "$COMMON_CONTRACT" ]] || {
  echo "[adms-storage-db] 数据库公共合同缺失或类型非法" >&2
  exit 1
}
[[ -f "$API_CONTRACT" && ! -L "$API_CONTRACT" ]] || {
  echo "[adms-storage-db] Storage 数据库接口合同缺失或类型非法" >&2
  exit 1
}

run_psql() { runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 --echo-errors "$@"; }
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

if [[ "$(run_psql -d "$DB_NAME" -Atqc "SELECT to_regclass('public.storage_namespaces') IS NOT NULL")" == "t" ]]; then
  echo "[adms-storage-db] 检测到旧 public schema，必须按全量部署合同干净重建" >&2
  exit 1
fi
if [[ "$(run_psql -d "$DB_NAME" -Atqc "SELECT to_regclass('data.storage_namespaces') IS NOT NULL")" != "t" ]]; then
  PGOPTIONS='-c search_path=data,audit,api,pg_catalog' run_psql -d "$DB_NAME" \
    --single-transaction -v db_owner="$DB_OWNER" \
    -c "SET ROLE \"$DB_OWNER\";" -f "$SCHEMA_DIR/schema.postgres.sql"
fi
PGOPTIONS='-c search_path=data,audit,api,pg_catalog' run_psql -d "$DB_NAME" \
  --single-transaction -v db_owner="$DB_OWNER" -v outbox_channel="adms_storage_outbox" \
  -c "SET ROLE \"$DB_OWNER\";" -f "$SCHEMA_DIR/20261126_replica_protection.postgres.sql" -f "$COMMON_CONTRACT" -f "$API_CONTRACT"
PGOPTIONS='-c search_path=data,audit,api,pg_catalog' run_psql -d "$DB_NAME" \
  --single-transaction -c "SET ROLE \"$DB_OWNER\";" \
  -f "$SCHEMA_DIR/20261103_storage_avatar_retention.postgres.sql"
PGOPTIONS='-c search_path=data,audit,api,pg_catalog' run_psql -d "$DB_NAME" \
  --single-transaction -c "SET ROLE \"$DB_OWNER\";" \
  -f "$SCHEMA_DIR/20261116_recording_v2.postgres.sql"
PGOPTIONS='-c search_path=data,audit,api,pg_catalog' run_psql -d "$DB_NAME" \
  -v db_user="$DB_USER" -v db_owner="$DB_OWNER" -c "
  REVOKE ALL ON DATABASE adms_storage FROM PUBLIC;
  GRANT CONNECT ON DATABASE adms_storage TO \"$DB_USER\";
  REVOKE ALL ON SCHEMA public FROM PUBLIC, \"$DB_USER\";
  REVOKE ALL ON SCHEMA api, data, audit FROM PUBLIC;
  GRANT USAGE ON SCHEMA api, data, audit TO \"$DB_USER\";
  REVOKE CREATE ON SCHEMA api, data, audit FROM \"$DB_USER\";
  GRANT SELECT ON ALL TABLES IN SCHEMA api TO \"$DB_USER\";
  GRANT SELECT ON ALL TABLES IN SCHEMA data TO \"$DB_USER\";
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
  ALTER ROLE \"$DB_USER\" IN DATABASE adms_storage SET search_path = api, data, audit, pg_catalog;"

echo "[adms-storage-db] 初始化完成：database=$DB_NAME owner=$DB_OWNER role=$DB_USER"
