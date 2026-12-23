#!/usr/bin/env bash
set -euo pipefail

readonly socket="${1:?需要隔离测试集群的 Unix socket}"
[[ "$socket" == /tmp/adms-tenant-test.* && -S "$socket/.s.PGSQL.5432" ]]
db=(psql -XqAt -v ON_ERROR_STOP=1 -h "$socket" -p 5432 -d postgres)
# 先取得同一旧版本，再由两个独立连接争用，验证等待提交的一方必须重新检查版本和范围。
realm="$("${db[@]}" -c "SELECT id FROM data.tenants WHERE code='lifecycle-test'")"
version="$("${db[@]}" -c "SELECT ownership_version FROM data.devices WHERE id='lc-race'")"
[[ "$realm" =~ ^[0-9a-f-]{36}$ && "$version" =~ ^[1-9][0-9]*$ ]]
db+=(-v realm="$realm" -v version="$version")
coproc WINNER { "${db[@]}"; }
winner_pid=$WINNER_PID
trap 'kill "$winner_pid" 2>/dev/null || true' EXIT
cat >&"${WINNER[1]}" <<'SQL'
BEGIN;
SET LOCAL adms.tenant_id=:'realm';
SET LOCAL adms.actor_id='lc-first';
SELECT 'claimed' FROM api.claim_orphan_device('lc-race',:version);
SQL
IFS= read -r -t 15 ready <&"${WINNER[0]}"
[[ "$ready" == claimed ]]
PGAPPNAME=adms-claim-contender "${db[@]}" >"$socket/claim-contender" <<'SQL' &
BEGIN;
SET LOCAL statement_timeout='20s';
SET LOCAL adms.tenant_id=:'realm';
SET LOCAL adms.actor_id='lc-last';
SET LOCAL adms.test_expected_version=:'version';
DO $$
BEGIN
    PERFORM api.claim_orphan_device('lc-race',current_setting('adms.test_expected_version')::bigint);
    RAISE EXCEPTION '同一版本被两个用户认领';
EXCEPTION WHEN no_data_found THEN NULL;
END $$;
COMMIT;
SQL
contender=$!
waiting=f
for _ in {1..100}; do
  waiting="$("${db[@]}" -c "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE application_name='adms-claim-contender' AND wait_event_type='Lock')")"
  [[ "$waiting" == t ]] && break
  sleep 0.05
done
[[ "$waiting" == t ]]
printf '%s\n' 'COMMIT;' '\q' >&"${WINNER[1]}"
wait "$winner_pid"
trap - EXIT
wait "$contender"
[[ "$("${db[@]}" -c "SELECT owner_id FROM data.devices WHERE id='lc-race'")" == lc-first ]]
