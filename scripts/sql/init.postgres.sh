#!/usr/bin/env bash
set -euo pipefail

# 仅由受控 root 生命周期调用；RDaemon 运行时绝不执行 DDL、初始化或修复。
DB_NAME="${ADMS_DB_NAME:-device_manage}"
DB_USER="${ADMS_DB_USER:-AuroraDVM_User}"
DB_OWNER="device_manage_owner"
DB_PASSWORD_FILE="${ADMS_DB_PASSWORD_FILE:?缺少 ADMS_DB_PASSWORD_FILE}"
SCHEMA_DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
COMMON_CONTRACT="$SCHEMA_DIR/common/database-api-contracts.postgres.sql"
API_CONTRACT="$SCHEMA_DIR/api.postgres.sql"
readonly -a SEED_FILES=(seed.iam-catalog.postgres.sql seed.postgres.sql)

[[ "$DB_NAME" == "device_manage" && "$DB_USER" == "AuroraDVM_User" ]] || {
  echo "[adms-db] 数据库或运行角色不在固定 allowlist" >&2
  exit 1
}
[[ -f "$DB_PASSWORD_FILE" && ! -L "$DB_PASSWORD_FILE" ]] || {
  echo "[adms-db] 密码文件必须是普通文件且不得为符号链接" >&2
  exit 1
}
[[ "$(stat -c '%a' "$DB_PASSWORD_FILE")" == "600" ]] || {
  echo "[adms-db] 密码文件权限必须为 0600" >&2
  exit 1
}
DB_PASSWORD="$(<"$DB_PASSWORD_FILE")"
[[ -n "$DB_PASSWORD" && "$DB_PASSWORD" != *$'\n'* && "$DB_PASSWORD" != *$'\r'* ]] || {
  echo "[adms-db] 密码不能为空或包含换行" >&2
  exit 1
}
[[ "${EUID:-$(id -u)}" -eq 0 ]] || {
  echo "[adms-db] 初始化必须经受控 root 生命周期入口执行" >&2
  exit 1
}
[[ -f "$COMMON_CONTRACT" && ! -L "$COMMON_CONTRACT" ]] || {
  echo "[adms-db] 数据库公共合同缺失或类型非法" >&2
  exit 1
}
[[ -f "$API_CONTRACT" && ! -L "$API_CONTRACT" ]] || {
  echo "[adms-db] 主库接口合同缺失或类型非法" >&2
  exit 1
}

run_psql() { runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 --echo-errors "$@"; }
run_db_psql() {
  PGOPTIONS='-c search_path=data,audit,api,pg_catalog' run_psql -d "$DB_NAME" "$@"
}
run_owner_file() {
  run_db_psql --single-transaction -v db_owner="$DB_OWNER" \
    -c "SET ROLE \"$DB_OWNER\";" -f "$1"
}
run_owner_contracts() {
  run_db_psql --single-transaction -v db_owner="$DB_OWNER" \
    -v outbox_channel="adms_core_outbox" \
    -c "SET ROLE \"$DB_OWNER\";" -f "$COMMON_CONTRACT" -f "$API_CONTRACT"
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
run_db_psql -v db_owner="$DB_OWNER" -c "
  SET ROLE \"$DB_OWNER\";
  CREATE SCHEMA IF NOT EXISTS api;
  CREATE SCHEMA IF NOT EXISTS data;
  CREATE SCHEMA IF NOT EXISTS audit;
  CREATE TABLE IF NOT EXISTS audit.schema_migrations (
    filename VARCHAR(255) NOT NULL PRIMARY KEY,
    applied_at BIGINT NOT NULL
  );"

if [[ "$(run_db_psql -Atqc "SELECT to_regclass('public.users') IS NOT NULL OR to_regclass('public.iam_users') IS NOT NULL")" == "t" ]]; then
  echo "[adms-db] 检测到旧 public schema，必须按全量部署合同干净重建" >&2
  exit 1
fi

# 锁、判重、DDL 和登记共享一个事务，中断与并发重试均以提交结果为准。
apply_migration() {
  local filename="$1"
  [[ "$filename" =~ ^[A-Za-z0-9._-]+$ ]] || {
    echo "[adms-db] 迁移文件名非法" >&2
    return 1
  }
  run_db_psql --single-transaction -v db_owner="$DB_OWNER" -v migration_name="$filename" \
    -v migration_sha256="$(sha256sum "$SCHEMA_DIR/$filename" | cut -d ' ' -f 1)" \
    -v migration_file="$SCHEMA_DIR/$filename" -f "$SCHEMA_DIR/common/apply-migration.psql"
}

apply_migration "schema.postgres.sql"

# 公共/接口合同与迁移的顺序约束：
# - 合同创建 `audit.audit_event` 等公共表，20261014_audit_logs_view 等迁移会引用它们；
# - 但合同的 api 函数引用了 data schema 的表（如 data.alerts），必须先应用 schema.postgres.sql。
# 因此合同放在"schema 基线之后、日期化迁移之前"。
run_owner_contracts

for migration in "$SCHEMA_DIR"/[0-9]*.postgres.sql; do
  [[ -f "$migration" ]] || continue
  name="$(basename "$migration")"
  apply_migration "$name"
done
for seed in "${SEED_FILES[@]}"; do
  [[ -f "$SCHEMA_DIR/$seed" ]] && run_owner_file "$SCHEMA_DIR/$seed"
done

run_db_psql -v db_user="$DB_USER" -v db_owner="$DB_OWNER" -c "
  REVOKE ALL ON DATABASE device_manage FROM PUBLIC;
  GRANT CONNECT ON DATABASE device_manage TO \"$DB_USER\";
  REVOKE ALL ON SCHEMA public FROM PUBLIC, \"$DB_USER\";
  REVOKE ALL ON SCHEMA api, data, audit FROM PUBLIC;
  GRANT USAGE ON SCHEMA api, data, audit TO \"$DB_USER\";
  REVOKE CREATE ON SCHEMA api, data, audit FROM \"$DB_USER\";
  GRANT SELECT ON ALL TABLES IN SCHEMA api TO \"$DB_USER\";
  GRANT SELECT ON ALL TABLES IN SCHEMA data TO \"$DB_USER\";
  REVOKE ALL ON data.device_credentials,data.device_method_bindings FROM \"$DB_USER\";
  REVOKE ALL ON data.device_scope_candidates,data.remote_role_candidates,data.asset_capabilities FROM \"$DB_USER\";
  REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA data, audit FROM \"$DB_USER\";
  REVOKE USAGE, UPDATE ON ALL SEQUENCES IN SCHEMA data, audit FROM \"$DB_USER\";
  REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api, data, audit FROM PUBLIC;
  GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO \"$DB_USER\";
  REVOKE EXECUTE ON FUNCTION api.lock_identity_realm(uuid,bigint),
    api.touch_iam_users_bound_to_role(text,bigint),
    api.edit_role_properties(text,text,text,text,text,text,text,text,text),
    api.record_credential_decision(uuid), api.read_credential_decision(uuid),
    api.ack_credential_decision(uuid) FROM \"$DB_USER\";
  REVOKE EXECUTE ON FUNCTION api.create_device(text,text,text,text,text,integer,text,text,text,text,boolean,text,text,text,text,text,text,text,bigint,text,text,text[]), api.delete_device(text), api.update_device(text,text,text,text,integer,text,text,text,text,boolean,text,text,text,text,text,text,text,bigint) FROM \"$DB_USER\";
  REVOKE EXECUTE ON FUNCTION api.create_iam_user_group(text,text,text,text,text,int,int,boolean,text,bigint), api.update_iam_user_group(text,text,text,text,text,int,int,boolean,text,bigint) FROM \"$DB_USER\";
  GRANT EXECUTE ON FUNCTION data.session_tenant() TO \"$DB_USER\";
  ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA api, data, audit
    REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
  ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA api
    GRANT SELECT ON TABLES TO \"$DB_USER\";
  ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA data
    GRANT SELECT ON TABLES TO \"$DB_USER\";
  ALTER DEFAULT PRIVILEGES FOR ROLE \"$DB_OWNER\" IN SCHEMA data
    REVOKE ALL ON SEQUENCES FROM \"$DB_USER\";"

# ALTER ROLE ... IN DATABASE 必须在超级用户会话执行：SET ROLE 到非超级用户后该语句会因
# 缺少 ADMIN/CREATEROLE 报“权限不够”（pipeline #215 实测）。
run_psql -d "$DB_NAME" -c "ALTER ROLE \"$DB_USER\" IN DATABASE device_manage SET search_path = api, data, audit, pg_catalog;"

# PLAN-03 P4b 方案 A：审计 relay 专用角色。
#
# **只授 EXECUTE、不授任何表权限**——相关函数都是 SECURITY DEFINER，relay 只需能调它们。
# 这是刻意的权限收敛：即使 relay 被攻破，也无法读写任何表。
#
# 可选接入：`RELAY_USER` 与 `RELAY_PASSWORD_FILE` 同时存在才创建，否则跳过——这样
# 不涉及 relay 的调用方行为完全不变。
if [[ -n "${RELAY_USER:-}" && -n "${RELAY_PASSWORD_FILE:-}" && -f "$RELAY_PASSWORD_FILE" ]]; then
  [[ "$RELAY_USER" == "adms_snmp_relay" && ! -L "$RELAY_PASSWORD_FILE" && "$(stat -c '%a' "$RELAY_PASSWORD_FILE")" == "600" ]] || {
    echo "[adms-db] relay 角色或密码文件不符合最小权限合同" >&2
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
  # 这些 REVOKE/GRANT 需要由 postgres 管理员执行：DB_OWNER 只负责业务对象所有权，
  # 不一定拥有其他 schema 的授权管理权。run_db_psql 仍将操作限制在目标数据库。
  run_db_psql -v relay_user="$RELAY_USER" -c "
  -- 只给当前 relay 调用的 inbox 与 v2 审计函数权限；**不给任何表权限**。
  REVOKE ALL ON SCHEMA api, data, audit FROM \"$RELAY_USER\";
  GRANT USAGE ON SCHEMA api, audit TO \"$RELAY_USER\";
  REVOKE ALL ON ALL TABLES IN SCHEMA api, data, audit FROM \"$RELAY_USER\";
  REVOKE ALL ON ALL SEQUENCES IN SCHEMA api, data, audit FROM \"$RELAY_USER\";
  REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api, data, audit FROM \"$RELAY_USER\";
  GRANT EXECUTE ON FUNCTION audit.append_audit_event_v2(uuid, text, text, text, jsonb, bigint, text, text, text, text, text, text, text) TO \"$RELAY_USER\";
  GRANT EXECUTE ON FUNCTION api.record_inbox_event(text, uuid, uuid, text, smallint, text, text, bigint) TO \"$RELAY_USER\";"

  # 同上：角色级库内设置以超级用户会话执行。
  run_psql -d "$DB_NAME" -c "ALTER ROLE \"$RELAY_USER\" IN DATABASE \"$DB_NAME\" SET search_path = api, audit, pg_catalog;"
  echo "[adms-db] 审计 relay 角色已就绪（仅 EXECUTE）：$RELAY_USER"
fi

echo "[adms-db] 初始化完成：database=$DB_NAME owner=$DB_OWNER role=$DB_USER"
