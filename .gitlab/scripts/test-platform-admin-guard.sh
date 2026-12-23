#!/usr/bin/env bash
set -euo pipefail
# 两个连接修改不同的记录；既有最后一名超管的拒绝用例之外，验证检查本身串行。
readonly socket="${1:?需要隔离测试集群的 Unix socket}"
[[ "$socket" == /tmp/adms-tenant-test.* && -S "$socket/.s.PGSQL.5432" ]] || exit 1
psql_cmd=(psql -X -qAt -v ON_ERROR_STOP=1 -h "$socket" -p 5432 -d postgres)
coproc HOLDER { "${psql_cmd[@]}"; }
holder_pid=$HOLDER_PID
# 发生断言失败时，关闭持锁会话即可回滚，不保留测试状态。
trap 'kill "$holder_pid" 2>/dev/null || true' EXIT
cat >&"${HOLDER[1]}" <<'SQL'
BEGIN;
UPDATE data.iam_user_group_members SET primary_group=primary_group WHERE group_id='grp-root-admins' AND user_id='user-bootstrap-admin';
SET CONSTRAINTS ALL IMMEDIATE;
SELECT 'guard-ready';
SQL
IFS= read -r -t 15 ready <&"${HOLDER[0]}"
[[ "$ready" == guard-ready ]]
"${psql_cmd[@]}" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='500ms';
DO $$
DECLARE ctx text;
BEGIN
    UPDATE data.iam_roles SET status=status WHERE id='role-super-admin';
    IF NOT FOUND THEN RAISE EXCEPTION '缺少已登记的超管角色'; END IF;
    BEGIN
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION '不同记录的管理员检查没有串行';
    EXCEPTION WHEN lock_not_available THEN
        GET STACKED DIAGNOSTICS ctx=PG_EXCEPTION_CONTEXT;
        IF strpos(ctx,'platform_admin_guard')=0 THEN RAISE; END IF;
    END;
END $$;
ROLLBACK;
SQL
printf '%s\n' 'ROLLBACK;' '\q' >&"${HOLDER[1]}"
wait "$holder_pid"
trap - EXIT
"${psql_cmd[@]}" -c "BEGIN; UPDATE data.iam_roles SET status=status WHERE id='role-super-admin'; SET CONSTRAINTS ALL IMMEDIATE; ROLLBACK;"
