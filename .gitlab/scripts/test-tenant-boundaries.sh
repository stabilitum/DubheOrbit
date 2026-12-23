#!/usr/bin/env bash
set -euo pipefail

# 仅在 Linux CI 中启动独立临时集群，禁用 TCP，不读取或修改部署库。
readonly SOURCE_ROOT="${CI_PROJECT_DIR:?缺少 CI_PROJECT_DIR}"
if command -v pg_config >/dev/null; then
  export PATH="$(pg_config --bindir):$PATH"
fi
command -v initdb >/dev/null
command -v pg_ctl >/dev/null
readonly TEMP_ROOT="$(mktemp -d /tmp/adms-tenant-test.XXXXXXXX)"
cleanup() {
  pg_ctl -D "$TEMP_ROOT/data" -m immediate -w stop >/dev/null 2>&1 || true
  rm -rf -- "$TEMP_ROOT"
}
trap cleanup EXIT
initdb -D "$TEMP_ROOT/data" --auth=trust --no-locale --encoding=UTF8 >/dev/null
pg_ctl -D "$TEMP_ROOT/data" -l "$TEMP_ROOT/server.log" \
  -o "-F -p 5432 -c listen_addresses='' -k $TEMP_ROOT" -w start >/dev/null
# 脚本执行库和主库不共享连接或业务表。使用无绕过权限的 owner 建库、普通角色访问。
psql -X -h "$TEMP_ROOT" -d postgres -v ON_ERROR_STOP=1 \
  -c 'CREATE ROLE idcl_test_owner NOLOGIN NOBYPASSRLS; CREATE ROLE idcl_test_app NOLOGIN NOBYPASSRLS' \
  -c 'CREATE DATABASE idcl_fixture OWNER idcl_test_owner'
# 一个夹具占用一条连接。连接关闭时会自动回滚中途失败的事务。
failed=()
fixture_failed() {
  failed+=("$1")
  printf '[验收失败] %s\n' "$1" >&2
}
pg=(psql -X -h "$TEMP_ROOT" -p 5432 -v ON_ERROR_STOP=1)
fixture_settings="SET search_path = data, audit, api, pg_catalog; SET client_encoding = 'UTF8'"

"${pg[@]}" -d idcl_fixture -v outbox_channel=idcl_fixture \
  -c 'SET ROLE idcl_test_owner' \
  -f "$SOURCE_ROOT/Plugins/idclExecutor/scripts/sql/schema.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/common/database-api-contracts.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/idclExecutor/scripts/sql/api.postgres.sql"
bindings_sql="$(cat "$SOURCE_ROOT/RDaemon/src/repository/idcl-binding-page.sql")"
runs_sql="$(cat "$SOURCE_ROOT/RDaemon/src/repository/idcl-run-page.sql")"
"${pg[@]}" -d idcl_fixture -v outbox_channel=idcl_fixture \
  -c "SET ROLE idcl_test_owner; $fixture_settings" -v bindings_sql="$bindings_sql" -v runs_sql="$runs_sql" \
  -f "$SOURCE_ROOT/scripts/sql/tests/tenant-idcl.postgres.sql" || fixture_failed tenant-idcl

# 与安装入口使用相同的日期迁移选择和顺序，避免新迁移未进入隔离验收。
export LC_ALL=C
migration_args=()
for migration in "$SOURCE_ROOT"/scripts/sql/[0-9]*.postgres.sql; do
  [[ -f "$migration" ]] || { echo '未找到部署迁移' >&2; exit 1; }
  migration_args+=(-f "$migration")
done
"${pg[@]}" -d postgres \
  -c 'CREATE ROLE adms_fixture_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; GRANT CREATE ON DATABASE postgres TO adms_fixture_owner; SET ROLE adms_fixture_owner' \
  -v outbox_channel=adms_audit_test \
  -f "$SOURCE_ROOT/scripts/sql/schema.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/common/database-api-contracts.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/api.postgres.sql" \
  "${migration_args[@]}" \
  -f "$SOURCE_ROOT/scripts/sql/seed.iam-catalog.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/seed.postgres.sql"

# 新建集群尚无种子表的统计信息，权限视图的连接计划依赖这些基数。
"${pg[@]}" -d postgres -c 'ANALYZE'

# 与应用使用同一份查询。预装失败属于环境初始化错误，应立即中止。
fixture_args=(-d postgres -c "$fixture_settings; SET jit = off; SET statement_timeout = '3min'" -v outbox_channel=adms_audit_test)
while read -r variable source; do
  sql="$(cat "$SOURCE_ROOT/$source")"
  fixture_args+=(-v "$variable=$sql")
done <<'QUERIES'
credential_sql RDaemon/src/repository/credential-page.sql
inventory_sql RDaemon/src/repository/device-page.sql
audit_detail_sql RDaemon/src/repository/recording-audit-detail.sql
recording_page_sql RDaemon/src/repository/recording-page.sql
guacd_method_sql RDaemon/src/repository/remote-guacd-method.sql
database_method_sql RDaemon/src/repository/remote-database-method.sql
http_session_sql RDaemon/src/repository/remote-http-session.sql
ftp_method_sql RDaemon/src/repository/remote-ftp-method.sql
file_access_sql RDaemon/src/repository/remote-file-access.sql
directory_sql RDaemon/src/repository/remote-directory.sql
trigger_scope_sql RDaemon/src/repository/trigger-read-scope.sql
alert_page_sql RDaemon/src/repository/alert-page.sql
audit_page_sql RDaemon/src/repository/audit-page.sql
user_page_sql RDaemon/src/modules/iam/directory-page.sql
role_summary_sql RDaemon/src/repository/role-summaries.sql
user_detail_sql RDaemon/src/modules/iam/directory-detail.sql
QUERIES

fixtures=(
  credential-page
  credential-scope
  device-page
  remote-directory
  tenant-device-observation
  tenant-device-batch
  tenant-assets
  tenant-alerts
  tenant-audit
  tenant-registration
  tenant-departments
  member-scopes
  device-creation-ownership
  department-asset-transfers
  session-supervision
  cross-tenant-transfers
  asset-scope
  tenant-role-features
  tenant-provision
  platform-department-root
  operation-session-hash
  customer-transfer
  customer-code-proposals
  customer-package
  customer-asset-assignment
  operator-customer-directory
  directory-operator-provision
  tenant-code-requests
  personal-apps
  device-diagnosis
  business-consent
  tenant-visit
  shadow-sessions
  package-grants
  tenant-notices
  tenant-pool-fixture
)
for fixture in "${fixtures[@]}"; do
  started=$SECONDS
  echo "[验收开始] $fixture"
  "${pg[@]}" "${fixture_args[@]}" -f "$SOURCE_ROOT/scripts/sql/tests/$fixture.postgres.sql" || fixture_failed "$fixture"
  echo "[验收耗时] $fixture $((SECONDS - started))s"
done
# 最后一份 SQL 夹具提交两条竞争连接所需的设备；连接池夹具同样向后续 Rust 进程提交数据。
"${pg[@]}" "${fixture_args[@]}" -v lifecycle_race=1 \
  -f "$SOURCE_ROOT/scripts/sql/tests/asset-lifecycle.postgres.sql" || fixture_failed asset-lifecycle
bash "$SOURCE_ROOT/.gitlab/scripts/test-platform-admin-guard.sh" "$TEMP_ROOT" || fixture_failed platform-admin-guard
bash "$SOURCE_ROOT/.gitlab/scripts/test-device-claim-race.sh" "$TEMP_ROOT" || fixture_failed device-claim-race
export ADMS_TEST_PG_SOCKET="$TEMP_ROOT"
source "$SOURCE_ROOT/.gitlab/scripts/rust-toolchain.sh"
if ! with_rust_toolchain cargo test --manifest-path "$SOURCE_ROOT/RDaemon/Cargo.toml" --locked --lib \
  infrastructure::database::tenant_pool_test::reused_connection_clears_realm -- --ignored --exact | tee "$TEMP_ROOT/result"; then
  fixture_failed tenant-pool-reused-connection
elif ! grep -Fq 'test result: ok. 1 passed;' "$TEMP_ROOT/result"; then
  fixture_failed tenant-pool-reused-connection
fi
if (( ${#failed[@]} )); then
  printf '租户边界验收失败（%d 项）\n' "${#failed[@]}" >&2
  printf '  %s\n' "${failed[@]}" >&2
  exit 1
fi
