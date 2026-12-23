#!/usr/bin/env bash
set -euo pipefail

# 仅由受控 root 生命周期调用；IdentityExecutor 运行时绝不执行 DDL。
DB_NAME="${ADMS_AUTH_DB_NAME:-device_manage}"
DB_USER="${ADMS_AUTH_DB_USER:-adms_auth_app}"
DB_OWNER="adms_auth_owner"
DB_PASSWORD_FILE="${ADMS_AUTH_DB_PASSWORD_FILE:?缺少 ADMS_AUTH_DB_PASSWORD_FILE}"
SCHEMA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMON_CONTRACT="$SCHEMA_DIR/../../../../scripts/sql/common/database-api-contracts.postgres.sql"
API_CONTRACT="$SCHEMA_DIR/api.postgres.sql"

[[ "$DB_NAME" == "device_manage" && "$DB_USER" == "adms_auth_app" ]] || {
  echo "[adms-auth-db] 数据库或运行角色不在固定 allowlist" >&2
  exit 1
}
[[ -f "$DB_PASSWORD_FILE" && ! -L "$DB_PASSWORD_FILE" ]] || {
  echo "[adms-auth-db] 密码文件必须是普通文件且不得为符号链接" >&2
  exit 1
}
[[ "$(stat -c '%a' "$DB_PASSWORD_FILE")" == "600" ]] || {
  echo "[adms-auth-db] 密码文件权限必须为 0600" >&2
  exit 1
}
DB_PASSWORD="$(<"$DB_PASSWORD_FILE")"
[[ -n "$DB_PASSWORD" && "$DB_PASSWORD" != *$'\n'* && "$DB_PASSWORD" != *$'\r'* ]] || {
  echo "[adms-auth-db] 密码非法" >&2
  exit 1
}
[[ "${EUID:-$(id -u)}" -eq 0 ]] || {
  echo "[adms-auth-db] 初始化必须经受控 root 生命周期入口执行" >&2
  exit 1
}
[[ -f "$COMMON_CONTRACT" && ! -L "$COMMON_CONTRACT" ]] || {
  echo "[adms-auth-db] 数据库公共合同缺失或类型非法" >&2
  exit 1
}
[[ -f "$API_CONTRACT" && ! -L "$API_CONTRACT" ]] || {
  echo "[adms-auth-db] Auth 数据库接口合同缺失或类型非法" >&2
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
# 主库由控制面拥有，身份初始化器不得创建、删除或接管数据库。
[[ "$(run_psql -d "$DB_NAME" -Atqc "SELECT to_regclass('data.iam_users') IS NOT NULL")" == t ]] || exit 1
contract="$(bash "$SCHEMA_DIR/render-contract.sh" "$COMMON_CONTRACT")"
[[ -n "$contract" ]] || exit 1
  run_psql -d "$DB_NAME" --single-transaction -v outbox_channel=adms_auth_outbox \
  -f "$SCHEMA_DIR/owners.psql" -f "$SCHEMA_DIR/schema.postgres.sql" \
  -f - -f "$API_CONTRACT" \
  -f "$SCHEMA_DIR/atomic.psql" -f "$SCHEMA_DIR/grants.psql" \
  -c 'GRANT EXECUTE ON FUNCTION identity.bootstrap_credential(text,bigint,uuid) TO adms_auth_app' <<<"$contract"
