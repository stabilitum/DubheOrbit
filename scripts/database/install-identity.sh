#!/usr/bin/env bash
set -euo pipefail
# 生产停写窗口专用。复用已有角色，禁止执行开发重置、重新播种或改密。
root="$(cd "$(dirname "$0")/../.." && pwd)"
identity="$root/Plugins/identityExecutor/scripts/sql"
local_psql=(psql -Xqw -h /var/run/postgresql -p 5432 -U postgres -v ON_ERROR_STOP=1)
batch=20270306_directory_batches.postgres.sql
members=20270307_role_members.postgres.sql
members_digest="$(sha256sum "$root/scripts/sql/$members" | cut -d ' ' -f 1)"
[[ "$members_digest" =~ ^[a-f0-9]{64}$ ]] || exit 1
digest="$(sha256sum "$root/scripts/sql/$batch" | cut -d ' ' -f 1)"
[[ "$digest" =~ ^[a-f0-9]{64}$ ]] || exit 1
[[ "$("${local_psql[@]}" -d adms_auth -Atc 'SELECT count(*) FROM data.credential_changes')" == 0 ]] || exit 1
contract="$(bash "$identity/render-contract.sh" "$root/scripts/sql/common/database-api-contracts.postgres.sql")"
[[ -n "$contract" ]] || exit 1
  "${local_psql[@]}" -d device_manage -1 -v outbox_channel=adms_auth_outbox \
    -c "SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='2min';
    LOCK TABLE audit.schema_migrations IN SHARE MODE;
    DO \$\$ BEGIN
      IF EXISTS (SELECT FROM audit.schema_migrations WHERE sha256 IS NULL OR sha256 !~ '^[a-f0-9]{64}$')
        OR NOT EXISTS (SELECT FROM audit.schema_migrations WHERE filename='$batch' AND sha256='$digest')
        OR NOT EXISTS (SELECT FROM audit.schema_migrations WHERE filename='$members' AND sha256='$members_digest')
        OR NOT EXISTS (SELECT FROM audit.schema_migrations WHERE filename='schema.postgres.sql') THEN
        RAISE EXCEPTION '迁移账本未核验或目录迁移未完成';
      END IF;
      IF to_regnamespace('auth') IS NOT NULL OR to_regnamespace('identity') IS NOT NULL
        OR to_regnamespace('auth_audit') IS NOT NULL OR current_user <> 'postgres'
        OR (SELECT count(*) FROM pg_roles WHERE rolname IN ('adms_auth_owner','adms_auth_app')
            AND rolcanlogin=(rolname='adms_auth_app') AND NOT (rolsuper OR rolbypassrls OR rolcreaterole
            OR rolcreatedb OR rolreplication OR rolinherit))<>2
        OR EXISTS (SELECT FROM pg_auth_members WHERE member IN ('adms_auth_app'::regrole,'adms_auth_owner'::regrole)
            OR roleid IN ('adms_auth_app'::regrole,'adms_auth_owner'::regrole)) THEN
        RAISE EXCEPTION '目标身份域已存在或角色权限不符合要求';
      END IF;
    END \$\$;" \
    -f "$identity/owners.psql" -f "$identity/schema.postgres.sql" -f - \
    -f "$identity/api.postgres.sql" -f "$identity/atomic.psql" -f "$identity/grants.psql" <<<"$contract"
