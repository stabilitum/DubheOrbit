#!/usr/bin/env bash
set -Eeuo pipefail
# 仅输出行号，不把账号、配置或 SQL 参数写入 CI 日志。
trap 'echo "浏览器验收在启动脚本第 ${LINENO} 行失败" >&2' ERR
umask 077
[[ "$(readlink /proc/self/ns/net)" != "$1" && "$(id -un)" == adms-rdaemon && ! -e /run/devicemanage && ! -e /var/run/postgresql ]] || exit 1
# 在初始化验收库前检查生产预览实际使用的系统名称解析。
node --input-type=module <<'JS'
import { lookup } from 'node:dns/promises';
const addresses = await lookup('localhost', { all: true });
if (!addresses.length || addresses.some(({ address }) => address !== '127.0.0.1')) {
  throw new Error('浏览器验收的 localhost 必须解析到私有网络的 IPv4 回环地址');
}
JS
mkdir -p "$HOME" /run/devicemanage/identity-executor /tmp/db /tmp/config
export PGHOST=/tmp/db PGUSER=adms-rdaemon PGDATABASE=postgres
export PGOPTIONS='-c search_path=data,audit,api,pg_catalog'
initdb -D /tmp/db/data --auth-local=trust --auth-host=scram-sha-256 --no-locale --encoding=UTF8 >/dev/null
pg_ctl -D /tmp/db/data -l /tmp/db/postgres.log -o "-F -k /tmp/db -c listen_addresses=127.0.0.1" -w start >/dev/null
# 派生数据和口令只存在于作业私有 tmpfs，未使用宿主数据库或 Redis 凭据。
CORE_PW="$(openssl rand -hex 32)"
AUTH_PW="$(openssl rand -hex 32)"
IDCL_PW="$(openssl rand -hex 32)"
STORAGE_PW="$(openssl rand -hex 32)"
SNMP_PW="$(openssl rand -hex 32)"
export CORE_PW AUTH_PW IDCL_PW STORAGE_PW SNMP_PW
psql -Xq -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
\getenv core_pw CORE_PW
\getenv auth_pw AUTH_PW
\getenv idcl_pw IDCL_PW
\getenv storage_pw STORAGE_PW
\getenv snmp_pw SNMP_PW
CREATE ROLE adms_snmp_owner NOLOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS;
CREATE ROLE adms_snmp_app LOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS PASSWORD :'snmp_pw';
CREATE DATABASE adms_snmp OWNER adms_snmp_owner;
CREATE ROLE adms_storage_owner NOLOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS;
CREATE ROLE adms_storage_app LOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS PASSWORD :'storage_pw';
CREATE DATABASE adms_storage OWNER adms_storage_owner;
CREATE ROLE adms_idcl_owner NOLOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS;
CREATE ROLE adms_idcl_app LOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS PASSWORD :'idcl_pw';
CREATE DATABASE adms_idcl OWNER adms_idcl_owner;
CREATE ROLE device_manage_owner NOLOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS;
CREATE ROLE adms_auth_owner NOLOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS;
CREATE ROLE "AuroraDVM_User" LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS PASSWORD :'core_pw';
CREATE ROLE adms_auth_app LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS PASSWORD :'auth_pw';
CREATE DATABASE device_manage OWNER device_manage_owner;
SQL
export PGDATABASE=device_manage
psql -Xq -v ON_ERROR_STOP=1 -v outbox_channel=adms_core_outbox -v db_owner=device_manage_owner \
  -c 'SET ROLE device_manage_owner' -f /fixture/sql/schema.postgres.sql -f /fixture/sql/common/database-api-contracts.postgres.sql -f /fixture/sql/api.postgres.sql >/dev/null
for migration in /fixture/sql/[0-9]*.postgres.sql /fixture/sql/seed.iam-catalog.postgres.sql /fixture/sql/seed.postgres.sql; do
  psql -Xq -1 -v ON_ERROR_STOP=1 -v db_owner=device_manage_owner -c 'SET ROLE device_manage_owner' -f "$migration" >/dev/null
done
# 测试套餐显式开通名册；不改变随发布包交付的默认授权。
psql -Xq -v ON_ERROR_STOP=1 <<'SQL'
INSERT INTO data.tenant_package_features(package_id,feature_key)
SELECT id,'feature.system.personal-apps.view' FROM data.tenant_packages WHERE code='default' ON CONFLICT DO NOTHING;
INSERT INTO data.tenant_packages(code,name) VALUES('qa-personal-keys','验收个人密钥');
INSERT INTO data.tenant_package_features(package_id,feature_key)
SELECT p.id, f.feature_key FROM data.tenant_packages p CROSS JOIN data.tenant_package_features f
JOIN data.tenant_packages src ON src.id=f.package_id AND src.code='default' WHERE p.code='qa-personal-keys';
INSERT INTO data.tenant_package_features(package_id,feature_key) SELECT id,'feature.system.personal-apps.manage'
FROM data.tenant_packages WHERE code='qa-personal-keys';
INSERT INTO data.tenant_package_features(package_id,feature_key) SELECT id,'feature.system.personal-apps.invoke'
FROM data.tenant_packages WHERE code='qa-personal-keys';
SQL
psql -Xq -1 -d adms_idcl -v ON_ERROR_STOP=1 -v db_owner=adms_idcl_owner -v outbox_channel=adms_idcl_outbox \
  -c 'SET ROLE adms_idcl_owner' -f /fixture/idcl-sql/schema.postgres.sql -f /fixture/sql/common/database-api-contracts.postgres.sql -f /fixture/idcl-sql/api.postgres.sql >/dev/null
psql -Xq -1 -d adms_storage -v ON_ERROR_STOP=1 -v db_owner=adms_storage_owner -v outbox_channel=adms_storage_outbox \
  -c 'SET ROLE adms_storage_owner' -f /fixture/storage-sql/schema.postgres.sql -f /fixture/storage-sql/20261126_replica_protection.postgres.sql \
  -f /fixture/sql/common/database-api-contracts.postgres.sql -f /fixture/storage-sql/api.postgres.sql \
  -f /fixture/storage-sql/20261103_storage_avatar_retention.postgres.sql -f /fixture/storage-sql/20261116_recording_v2.postgres.sql >/dev/null
psql -Xq -d adms_storage -v ON_ERROR_STOP=1 -c 'GRANT SELECT ON ALL TABLES IN SCHEMA data TO adms_storage_app;'
psql -Xq -1 -d adms_snmp -v ON_ERROR_STOP=1 -v db_owner=adms_snmp_owner -v outbox_channel=adms_snmp_outbox \
  -c 'SET ROLE adms_snmp_owner' -f /fixture/snmp-sql/schema.postgres.sql -f /fixture/sql/common/database-api-contracts.postgres.sql -f /fixture/snmp-sql/api.postgres.sql >/dev/null
for migration in /fixture/snmp-sql/[0-9]*.postgres.sql; do
  psql -Xq -1 -d adms_snmp -v ON_ERROR_STOP=1 -c 'SET ROLE adms_snmp_owner' -f "$migration" >/dev/null
done
psql -Xq -d adms_snmp -v ON_ERROR_STOP=1 -c 'GRANT SELECT ON ALL TABLES IN SCHEMA data TO adms_snmp_app; REVOKE SELECT ON data.snmp_sample FROM adms_snmp_app;'
for entry in 'adms_snmp adms_snmp_app' 'adms_storage adms_storage_app' 'adms_idcl adms_idcl_app' 'device_manage AuroraDVM_User'; do
  read -r db runtime_role <<<"$entry"
  psql -Xq -d "$db" -v ON_ERROR_STOP=1 -v db="$db" -v app="$runtime_role" <<'SQL'
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO :"app";
REVOKE ALL ON SCHEMA public,api,data,audit FROM PUBLIC;
GRANT USAGE ON SCHEMA api,data,audit TO :"app";
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api,data,audit FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO :"app";
GRANT SELECT ON ALL TABLES IN SCHEMA api TO :"app";
ALTER ROLE :"app" IN DATABASE :"db" SET search_path=api,data,audit,pg_catalog;
SQL
done
psql -Xq -d device_manage -v ON_ERROR_STOP=1 -c 'GRANT SELECT ON ALL TABLES IN SCHEMA data TO "AuroraDVM_User"; GRANT EXECUTE ON FUNCTION data.session_tenant() TO "AuroraDVM_User"; REVOKE EXECUTE ON FUNCTION api.create_device(text,text,text,text,text,integer,text,text,text,text,boolean,text,text,text,text,text,text,text,bigint,text,text,text[]), api.delete_device(text), api.update_device(text,text,text,text,integer,text,text,text,text,boolean,text,text,text,text,text,text,text,bigint) FROM "AuroraDVM_User";'
psql -Xq -d device_manage -v ON_ERROR_STOP=1 -c 'REVOKE ALL ON data.device_credentials,data.device_method_bindings FROM "AuroraDVM_User";'
psql -Xq -d device_manage -v ON_ERROR_STOP=1 -c 'REVOKE ALL ON data.device_scope_candidates,data.remote_role_candidates,data.asset_capabilities FROM "AuroraDVM_User";'
psql -Xq -d adms_idcl -v ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT ON ALL TABLES IN SCHEMA data TO adms_idcl_app;
GRANT INSERT, UPDATE, DELETE ON TABLE data.idcl_script_kv TO adms_idcl_app;
GRANT EXECUTE ON FUNCTION data.idcl_realm() TO adms_idcl_app;
SQL
bash /fixture/auth-sql/render-contract.sh /fixture/sql/common/database-api-contracts.postgres.sql |
  psql -Xq -1 -d device_manage -v ON_ERROR_STOP=1 -v outbox_channel=adms_auth_outbox \
    -f /fixture/auth-sql/owners.psql -f /fixture/auth-sql/schema.postgres.sql -f - \
    -f /fixture/auth-sql/api.postgres.sql -f /fixture/auth-sql/atomic.psql -f /fixture/auth-sql/grants.psql >/dev/null
CACHE_SECURITY_PW="$(openssl rand -hex 32)"
CACHE_READ_PW="$(openssl rand -hex 32)"
export CACHE_SECURITY_PW CACHE_READ_PW
PYTHONPATH=/fixture python3 -B - <<'PY'
from managed_redis import instance_config
import os
from pathlib import Path
for section, port, budget, name in [('redis', 6379, 64, 'CACHE_SECURITY_PW'),
                                     ('readRedis', 6380, 128, 'CACHE_READ_PW')]:
    config = instance_config(section, port, budget, os.environ[name])
    Path(f'/tmp/{port}.conf').write_text(config + 'user fixture on nopass -@all +config|get\n')
PY
for port in 6379 6380; do
  redis-server "/tmp/$port.conf" --dir /tmp >"/tmp/redis-$port.log" 2>&1 &
  export REDISCLI_AUTH="$CACHE_SECURITY_PW"
  if [[ $port == 6380 ]]; then export REDISCLI_AUTH="$CACHE_READ_PW"; fi
  for attempt in {1..50}; do
    if [[ $(redis-cli --user rdaemon -p "$port" PING 2>/dev/null) == PONG ]]; then break; fi
    sleep .1
  done
  [[ $(redis-cli --user rdaemon -p "$port" PING) == PONG ]]
  [[ $(redis-cli --user rdaemon -p "$port" GET outside:fixture) == NOPERM* ]]
  unset REDISCLI_AUTH
  policy=noeviction
  if [[ $port == 6380 ]]; then policy=allkeys-lru; fi
  [[ $(REDISCLI_AUTH=fixture redis-cli --user fixture -p "$port" --raw CONFIG GET maxmemory-policy | tail -1) == "$policy" ]] || {
    echo "Redis $port 未就绪或淘汰策略错误" >&2
    exit 1
  }
done
cd /tmp/config
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out private.pem
openssl pkey -in private.pem -pubout -outform DER -out public.der
export ADMS_CONFIG=/tmp/config/rdaemon.json IDENTITY_EXECUTOR_CONFIG=/tmp/config/auth.json
E2E_PLATFORM_PASSWORD="Qa1-$(openssl rand -hex 24)"
export E2E_PLATFORM_USERNAME=admin E2E_PLATFORM_PASSWORD
E2E_SYSTEM_TENANT="$(psql -XAtq -v ON_ERROR_STOP=1 -d device_manage -c 'SELECT id FROM data.tenants WHERE is_system')"
export E2E_SYSTEM_TENANT
python3 /fixture/tools/config.py
unset CACHE_SECURITY_PW CACHE_READ_PW
python3 /fixture/auth-config-contract.py --fixture-json "$ADMS_CONFIG" "$IDENTITY_EXECUTOR_CONFIG"
unset CORE_PW AUTH_PW IDCL_PW STORAGE_PW SNMP_PW
psql -Xq -d device_manage -v ON_ERROR_STOP=1 -c 'GRANT EXECUTE ON FUNCTION identity.bootstrap_credential(text,bigint,uuid) TO adms_auth_app'
env -u PGOPTIONS -u PGHOST -u PGUSER -u PGDATABASE /fixture/bin/identity-executor bootstrap-credential <bootstrap.json >/dev/null
psql -Xq -d device_manage -v ON_ERROR_STOP=1 -c 'REVOKE EXECUTE ON FUNCTION identity.bootstrap_credential(text,bigint,uuid) FROM adms_auth_app'
unset PGOPTIONS PGHOST PGUSER PGDATABASE
rm -- bootstrap.json
/fixture/bin/identity-executor >/tmp/auth.log 2>&1 &
auth_pid=$!
for _ in {1..80}; do [[ -S /run/devicemanage/identity-executor/control.sock ]] && break; kill -0 "$auth_pid"; sleep .1; done
[[ -S /run/devicemanage/identity-executor/control.sock ]]
(cd / && exec env IDCL_EXECUTOR_CONFIG=/tmp/config/idcl.json ADMS_NOTIFICATION_CREDENTIAL_PATH=/tmp/config/notification.credential \
  /fixture/bin/idcl-executor) >/tmp/idcl.log 2>&1 &
idcl_pid=$!
for _ in {1..100}; do [[ -S /run/devicemanage/idcl-executor/control.sock ]] && break; kill -0 "$idcl_pid"; sleep .1; done
[[ -S /run/devicemanage/idcl-executor/control.sock ]] || { echo '作业 IDCL-Executor 未就绪' >&2; exit 1; }
STORAGE_EXECUTOR_CONFIG=/tmp/config/storage.json /fixture/bin/storage-executor >/tmp/storage.log 2>&1 &
storage_pid=$!
for _ in {1..100}; do [[ -S /run/devicemanage/storage-executor/control.sock ]] && break; kill -0 "$storage_pid"; sleep .1; done
[[ -S /run/devicemanage/storage-executor/control.sock ]] || { echo '作业 StorageExecutor 未就绪' >&2; exit 1; }
SNMP_EXECUTOR_CONFIG=/tmp/config/snmp.json /fixture/bin/snmp-executor >/tmp/snmp.log 2>&1 &
snmp_pid=$!
for _ in {1..100}; do [[ -S /run/devicemanage/snmp-watcher/executor.sock ]] && break; kill -0 "$snmp_pid"; sleep .1; done
[[ -S /run/devicemanage/snmp-watcher/executor.sock ]] || { echo '作业 SNMP 执行器未就绪' >&2; exit 1; }
/fixture/bin/rdaemon >/tmp/http.log 2>&1 &
http_pid=$!
export ADMS_E2E_UPSTREAM=http://127.0.0.1:18086
for _ in {1..100}; do
  status="$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' "$ADMS_E2E_UPSTREAM/api/v1/auth/captcha" || true)"
  [[ "$status" == 501 ]] && break
  kill -0 "$http_pid" || { echo '作业 RDaemon 启动失败' >&2; exit 1; }; sleep .1
done
[[ "$status" == 501 ]] || { echo '作业 RDaemon 未就绪' >&2; exit 1; }
run_code="$(openssl rand -hex 8)"
export E2E_TENANT_CODE="a${run_code}" E2E_TENANT_B_CODE="b${run_code}" E2E_TENANT_USERNAME=qa_admin E2E_TENANT_B_USERNAME=qa_b_admin
E2E_TENANT_PASSWORD="Qa1$(openssl rand -hex 24)"
E2E_TENANT_B_PASSWORD="Qb2$(openssl rand -hex 24)"
export E2E_TENANT_PASSWORD E2E_TENANT_B_PASSWORD
cd /web
# 依赖已在外层按锁文件安装。直接启动副本内的 CLI，防止包管理器在隔离网络中重新解析依赖。
# 失败只输出固定类别的计数；原始日志可能含请求或数据库参数，不能上传。
E2E_EMERGENCY_REVIEWER_PASSWORD="Rv9$(openssl rand -hex 24)"
export E2E_EMERGENCY_REVIEWER_PASSWORD E2E_EMERGENCY_REVIEWER="review_${run_code}"
node node_modules/@playwright/test/cli.js test --project=provision
# 两个租户已验证干净 seed 关闭应急入口；现在仅在作业私有数据库中为已登录的实名册员工配置独立职责。
psql -Xq -h /tmp/db -U adms-rdaemon -d device_manage -v ON_ERROR_STOP=1 -v username="$E2E_EMERGENCY_REVIEWER" -f /fixture/sql/maintenance/appoint-emergency-reviewer.psql >/dev/null
isolation_status=0
node node_modules/@playwright/test/cli.js test --project=isolation --project=pagination --no-deps || isolation_status=$?
if (( isolation_status != 0 )); then
  for category in 'SNMP 执行面签名不匹配' 'SNMP 权威操作失败' 'permission denied' 'does not exist'; do
    printf '私有验收日志包含「%s」的行数: ' "$category"
    grep -hF -- "$category" /tmp/snmp.log /tmp/db/postgres.log | wc -l || :
  done
fi
# 同一个 RDaemon、同一组独占租户和 TLS 入口，改为加载上一作业产出的 dist。
# 已完成开通；第二次调用不重复运行会修改租户状态的 provision 项目。
ADMS_E2E_PREVIEW_CSP="$(python3 -c "import runpy;print(runpy.run_path('/fixture/scripts/security/proxy-policy.py')['headers']('nginx')['Content-Security-Policy'])")"
export ADMS_E2E_PREVIEW_CSP ADMS_E2E_DIST=true
node node_modules/@playwright/test/cli.js test --project=platform --project=tenant --no-deps
exit "$isolation_status"
