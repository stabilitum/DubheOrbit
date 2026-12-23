#!/usr/bin/env bash
set -euo pipefail

# 复用存储测试的独立集群；只读取真实初始化脚本中的 relay 块，不接触部署库。
readonly SOURCE_ROOT="${CI_PROJECT_DIR:?缺少 CI_PROJECT_DIR}"
readonly TEMP_ROOT="${1:?缺少临时集群路径}"
export PGHOST="$TEMP_ROOT"
export PGUSER="$(id -un)"
export PGDATABASE=postgres
source "$SOURCE_ROOT/.gitlab/scripts/lib.sh"
ADMS_DEPLOY_ROOT="$TEMP_ROOT/relay"
mkdir -p "$ADMS_DEPLOY_ROOT/shared"
# 临时文件归当前 CI 身份；运行态 chown 合同另由配置测试检查。
as_root() { if [[ "$1" != chown ]]; then "$@"; fi; }
RELAY_USER="$ADMS_SNMP_RELAY_DATABASE_USER"
RELAY_PASSWORD_FILE="$(ensure_relay_password_file)"
[[ "$RELAY_PASSWORD_FILE" == "$(ensure_relay_password_file)" ]]
run_psql() { psql -X -v ON_ERROR_STOP=1 "$@"; }
run_db_psql() { run_psql -d "$DB_NAME" "$@"; }
role_exists() { [[ "$(run_psql -Atqc "SELECT 1 FROM pg_roles WHERE rolname = '$1'")" == 1 ]]; }
clear_role_memberships() { :; }
for pair in "audit_test:scripts/sql/init.postgres.sh" "snmp_test:Plugins/snmpWatcher/scripts/sql/init.postgres.sh"; do
  DB_NAME="${pair%%:*}"
  DB_OWNER="$PGUSER"
  run_psql -c "REVOKE ALL ON DATABASE \"$DB_NAME\" FROM PUBLIC"
  run_db_psql -c 'REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api, data, audit FROM PUBLIC'
  # 执行仓库真实授权块，防止测试自行复制一份正确授权而漏掉部署回归。
  source /dev/stdin < <(sed -n '/^if \[\[ -n "${RELAY_USER:-}"/,/^fi$/p' "$SOURCE_ROOT/${pair#*:}")
done
# 临时集群为 relay 强制密码认证，避免本地 trust 掩盖密码/角色错误。
{ printf 'local all adms_snmp_relay scram-sha-256\n'; cat "$TEMP_ROOT/data/pg_hba.conf"; } >"$TEMP_ROOT/pg_hba.conf"
mv "$TEMP_ROOT/pg_hba.conf" "$TEMP_ROOT/data/pg_hba.conf"
pg_ctl -D "$TEMP_ROOT/data" reload >/dev/null
password="$(<"$RELAY_PASSWORD_FILE")"
for database in audit_test snmp_test; do
  PGPASSWORD="$password" psql -X -U "$RELAY_USER" -d "$database" -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null
  if PGPASSWORD="incorrect-$password" psql -X -U "$RELAY_USER" -d "$database" -c 'SELECT 1' >/dev/null 2>&1; then
    echo '错误密码被接受' >&2
    exit 1
  fi
done
RELAY_TEST_SNMP_URL="postgresql://$RELAY_USER:$password@localhost/snmp_test?host=$TEMP_ROOT" \
RELAY_TEST_MAIN_URL="postgresql://$RELAY_USER:$password@localhost/audit_test?host=$TEMP_ROOT" \
RELAY_TEST_ADMIN_URL="postgresql:///snmp_test?host=$TEMP_ROOT" \
  cargo test --manifest-path "$SOURCE_ROOT/RDaemon/Cargo.toml" --locked \
  --bin snmp-audit-relay relay_database_contract -- --ignored
