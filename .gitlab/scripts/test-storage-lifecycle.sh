#!/usr/bin/env bash
set -euo pipefail

# 仅在 Linux CI 中启动独立临时集群，禁用 TCP，不读取或修改部署库。
readonly SOURCE_ROOT="${CI_PROJECT_DIR:?缺少 CI_PROJECT_DIR}"
if command -v pg_config >/dev/null; then
  export PATH="$(pg_config --bindir):$PATH"
fi
command -v initdb >/dev/null
command -v pg_ctl >/dev/null
readonly TEMP_ROOT="$(mktemp -d /tmp/adms-storage-test.XXXXXXXX)"
cleanup() {
  pg_ctl -D "$TEMP_ROOT/data" -m immediate -w stop >/dev/null 2>&1 || true
  rm -rf -- "$TEMP_ROOT"
}
trap cleanup EXIT
initdb -D "$TEMP_ROOT/data" --auth=trust --no-locale --encoding=UTF8 >/dev/null
pg_ctl -D "$TEMP_ROOT/data" -l "$TEMP_ROOT/server.log" \
  -o "-F -c listen_addresses='' -k $TEMP_ROOT" -w start >/dev/null
# 注入执行中断后重试，并发登记同一文件只允许执行一次。
psql -X -h "$TEMP_ROOT" -d postgres -v ON_ERROR_STOP=1 -c 'CREATE DATABASE migration_test'
psql -X -h "$TEMP_ROOT" -d migration_test -v ON_ERROR_STOP=1 -c \
  'CREATE SCHEMA audit; CREATE TABLE audit.schema_migrations(filename text PRIMARY KEY, applied_at bigint NOT NULL)'
migration_role="$(psql -X -h "$TEMP_ROOT" -d migration_test -Atqc 'SELECT current_user')"
run_test_migration() {
  psql -X -h "$TEMP_ROOT" -d migration_test -v ON_ERROR_STOP=1 --single-transaction \
    -v db_owner="$migration_role" -v migration_name=atomic.sql -v migration_file="$TEMP_ROOT/atomic.sql" \
    -v migration_sha256="$(sha256sum "$TEMP_ROOT/atomic.sql" | cut -d ' ' -f 1)" \
    -f "$SOURCE_ROOT/scripts/sql/common/apply-migration.psql"
}
printf '%s\n' 'CREATE TABLE atomic_probe(id int);' 'SELECT 1/0;' > "$TEMP_ROOT/atomic.sql"
if run_test_migration; then exit 1; fi
[[ "$(psql -X -h "$TEMP_ROOT" -d migration_test -Atqc "SELECT to_regclass('atomic_probe') IS NULL AND NOT EXISTS (SELECT 1 FROM audit.schema_migrations)")" == t ]]
printf '%s\n' 'CREATE TABLE atomic_probe(id int);' 'INSERT INTO atomic_probe VALUES (1);' > "$TEMP_ROOT/atomic.sql"
run_test_migration & first_pid=$!
run_test_migration
wait "$first_pid"
printf '%s\n' 'SELECT 1;' >> "$TEMP_ROOT/atomic.sql"
if run_test_migration; then exit 1; fi
[[ "$(psql -X -h "$TEMP_ROOT" -d migration_test -Atqc "SELECT (SELECT count(*) FROM atomic_probe) = 1 AND (SELECT count(*) FROM audit.schema_migrations) = 1")" == t ]]
psql -X -h "$TEMP_ROOT" -d postgres -v ON_ERROR_STOP=1 \
  -v outbox_channel=adms_storage_test \
  -f "$SOURCE_ROOT/Plugins/storageExecutor/scripts/sql/schema.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/common/database-api-contracts.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/storageExecutor/scripts/sql/20261126_replica_protection.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/storageExecutor/scripts/sql/api.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/storageExecutor/scripts/sql/20261103_storage_avatar_retention.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/storageExecutor/scripts/sql/20261116_recording_v2.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/storageExecutor/scripts/sql/20261103_storage_avatar_retention.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/storageExecutor/scripts/tests/lifecycle.postgres.sql"
psql -X -h "$TEMP_ROOT" -d postgres -v ON_ERROR_STOP=1 -c 'CREATE DATABASE audit_test'
# 审计库按安装顺序执行完整迁移，避免依赖某个旧版本的手写文件列表。
export LC_ALL=C
audit_migrations=()
for migration in "$SOURCE_ROOT"/scripts/sql/[0-9]*.postgres.sql; do
  [[ -f "$migration" ]] || exit 1
  audit_migrations+=(-f "$migration")
  case "${migration##*/}" in
    20261120_virtual_node_endpoint.postgres.sql|20261106_audit_actor_display.postgres.sql)
      audit_migrations+=(-f "$migration");;
  esac
done
psql -X -h "$TEMP_ROOT" -d audit_test -v ON_ERROR_STOP=1 \
  -v outbox_channel=adms_audit_test \
  -f "$SOURCE_ROOT/scripts/sql/schema.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/common/database-api-contracts.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/api.postgres.sql" \
  "${audit_migrations[@]}" \
  -f "$SOURCE_ROOT/scripts/sql/seed.iam-catalog.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/seed.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/tests/package-grants.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/tests/audit-context.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/tests/device-protocols.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/tests/iam-tenant-rls.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/tests/device-credential.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/tests/node-endpoint.postgres.sql"
psql -X -h "$TEMP_ROOT" -d audit_test -v ON_ERROR_STOP=1 \
  -v credential_sql="$(cat "$SOURCE_ROOT/RDaemon/src/repository/credential-page.sql")" \
  -f "$SOURCE_ROOT/scripts/sql/tests/credential-page.postgres.sql" \
  -v inventory_sql="$(cat "$SOURCE_ROOT/RDaemon/src/repository/device-page.sql")" \
  -f "$SOURCE_ROOT/scripts/sql/tests/device-page.postgres.sql"
psql -X -h "$TEMP_ROOT" -d audit_test -v ON_ERROR_STOP=1 \
  -f "$SOURCE_ROOT/scripts/sql/tests/recordings-v2.postgres.sql"
python3 "$SOURCE_ROOT/.gitlab/scripts/test-recordings-concurrency.py" "$TEMP_ROOT"
psql -X -h "$TEMP_ROOT" -d postgres -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE snmp_test_owner NOLOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS;
CREATE ROLE snmp_test_app NOLOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS;
CREATE DATABASE snmp_test OWNER snmp_test_owner;
SQL
snmp_migrations=()
for migration in "$SOURCE_ROOT"/Plugins/snmpWatcher/scripts/sql/[0-9]*.postgres.sql; do
  snmp_migrations+=(-f "$migration")
done
psql -X -1 -h "$TEMP_ROOT" -d snmp_test -v ON_ERROR_STOP=1 \
  -c 'SET ROLE snmp_test_owner' -v outbox_channel=adms_snmp_test \
  -f "$SOURCE_ROOT/Plugins/snmpWatcher/scripts/sql/schema.postgres.sql" \
  -f "$SOURCE_ROOT/scripts/sql/common/database-api-contracts.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/snmpWatcher/scripts/sql/api.postgres.sql" \
  "${snmp_migrations[@]}"
psql -X -h "$TEMP_ROOT" -d snmp_test -v ON_ERROR_STOP=1 <<'SQL'
SET ROLE snmp_test_owner;
REVOKE ALL ON ALL TABLES IN SCHEMA data, audit FROM snmp_test_app;
GRANT USAGE ON SCHEMA data, audit, api TO snmp_test_app;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO snmp_test_app;
REVOKE SELECT ON data.snmp_sample FROM snmp_test_app;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api, data, audit FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO snmp_test_app;
SQL
psql -X -h "$TEMP_ROOT" -d snmp_test -v ON_ERROR_STOP=1 \
  -f "$SOURCE_ROOT/Plugins/snmpWatcher/scripts/tests/diagnosis-nodata.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/snmpWatcher/scripts/tests/device-retirement.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/snmpWatcher/scripts/tests/sample-partitions.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/snmpWatcher/scripts/tests/tenant-action-rules.postgres.sql" \
  -f "$SOURCE_ROOT/Plugins/snmpWatcher/scripts/tests/tenant-dispatch.postgres.sql"
python3 "$SOURCE_ROOT/.gitlab/scripts/test-nodata-locks.py" "$TEMP_ROOT"
# 复用独立临时集群，运行真实凭据准备、批量提交和幂等恢复。
python3 "$SOURCE_ROOT/.gitlab/scripts/test-credential-decisions.py" "$TEMP_ROOT"
psql -X -h "$TEMP_ROOT" -d postgres -v ON_ERROR_STOP=1 -c 'CREATE DATABASE auth_decision_test'
identity_sql="$SOURCE_ROOT/Plugins/identityExecutor/scripts/sql"
bash "$identity_sql/render-contract.sh" "$SOURCE_ROOT/scripts/sql/common/database-api-contracts.postgres.sql" |
  psql -X -h "$TEMP_ROOT" -d auth_decision_test -v ON_ERROR_STOP=1 -v outbox_channel=adms_auth_decision_test \
    -f "$identity_sql/schema.postgres.sql" -f - -f "$identity_sql/api.postgres.sql" \
    -f "$identity_sql/../tests/cleanup-expired.postgres.sql" \
    -f "$identity_sql/../tests/credential-decisions.postgres.sql"
psql -X -h "$TEMP_ROOT" -d postgres -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE adms_auth_owner NOLOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE adms_auth_app NOLOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE "AuroraDVM_User" NOLOGIN NOINHERIT NOBYPASSRLS;
CREATE DATABASE device_manage TEMPLATE audit_test;
SQL
# 只在本作业创建的临时集群验证旧库封存。异常属主必须拒绝且不能改变连接许可。
legacy_psql() { psql -X -h "$TEMP_ROOT" -d postgres -v ON_ERROR_STOP=1 "$@"; }
retire_sql="$SOURCE_ROOT/.gitlab/scripts/retire-identity.psql"
[[ "$(legacy_psql -Atqc 'SHOW data_directory')" == "$TEMP_ROOT/data" ]]
legacy_psql -f "$retire_sql"
legacy_psql -c 'CREATE DATABASE adms_auth'
if legacy_psql -f "$retire_sql"; then exit 1; fi
[[ "$(legacy_psql -Atqc "SELECT datallowconn FROM pg_database WHERE datname='adms_auth'")" == t ]]
legacy_psql -c 'ALTER DATABASE adms_auth OWNER TO adms_auth_owner'
legacy_psql -f "$retire_sql" -f "$retire_sql"
[[ "$(legacy_psql -Atqc "SELECT datallowconn FROM pg_database WHERE datname='adms_auth'")" == f ]]
bash "$identity_sql/render-contract.sh" "$SOURCE_ROOT/scripts/sql/common/database-api-contracts.postgres.sql" |
  psql -X -1 -h "$TEMP_ROOT" -d device_manage -v ON_ERROR_STOP=1 -v outbox_channel=adms_auth_outbox \
    -f "$identity_sql/owners.psql" -f "$identity_sql/schema.postgres.sql" -f - \
    -f "$identity_sql/api.postgres.sql" -f "$identity_sql/atomic.psql" -f "$identity_sql/grants.psql"
psql -X -h "$TEMP_ROOT" -d device_manage -v ON_ERROR_STOP=1 -f "$identity_sql/../tests/atomic.postgres.sql"
python3 "$SOURCE_ROOT/.gitlab/scripts/test-identity-locks.py" "$TEMP_ROOT"
python3 -B -m unittest discover -s "$SOURCE_ROOT/scripts/database"
python3 -B -m unittest discover -s "$SOURCE_ROOT/scripts/benchmark"
STORAGE_TEST_DATABASE_URL="postgresql:///postgres?host=$TEMP_ROOT" \
  cargo test --manifest-path "$SOURCE_ROOT/RDaemon/Cargo.toml" --locked \
  --bin storage-executor raw_binary_stream_persists_and_fails_closed -- --ignored
SNMP_TEST_DATABASE_URL="postgresql:///snmp_test?host=$TEMP_ROOT" \
  cargo test --manifest-path "$SOURCE_ROOT/RDaemon/Cargo.toml" --locked \
  --bin snmp-executor monitoring_persistence -- --ignored
bash "$SOURCE_ROOT/.gitlab/scripts/test-snmp-relay-database.sh" "$TEMP_ROOT"

# 报告只读目录信息；外键没有完整索引不等同于错误，不按报告自动增删索引。
for db in audit_test postgres snmp_test auth_decision_test device_manage; do
  echo "索引与约束审查：$db"
  psql -X -h "$TEMP_ROOT" -d "$db" -v ON_ERROR_STOP=1 -f "$SOURCE_ROOT/scripts/sql/audit-indexes.psql"
done
