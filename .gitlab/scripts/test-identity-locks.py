"""在独立 CI 集群中验证旧版本登录签发与撤销的两个交错顺序。"""
import subprocess
import sys
import time
from pathlib import Path


root = Path(sys.argv[1]).resolve(strict=True)
if root.parent != Path('/tmp') or not root.name.startswith('adms-storage-test.'):
    raise SystemExit('仅接受存储生命周期测试的临时集群')
command = ['psql', '-XqAtw', '-h', str(root), '-d', 'device_manage', '-v', 'ON_ERROR_STOP=1']


def sql(query):
    return subprocess.check_output(command + ['-c', query], timeout=10, text=True).strip()


if sql('SHOW data_directory') != str(root / 'data'):
    raise SystemExit('测试数据库目录不符')
sql("""
BEGIN;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE is_system),true);
INSERT INTO data.iam_user_groups(tenant_id,id,code,name,path,depth,created_at,updated_at)
    VALUES(data.session_tenant(),'race-group','race-group','并发测试','/并发测试',0,1,1);
INSERT INTO data.iam_invitation_codes(id,code_hash,name,target_group_id,status,created_by_user_id,created_by_group_id,created_at)
    VALUES('race-invite','race-hash','并发测试','race-group','active','user-bootstrap-admin','grp-root-admins',1);
INSERT INTO data.iam_users(tenant_id,id,username,invitation_code_id,created_at,updated_at)
    VALUES (data.session_tenant(),'race-user','race-user','race-invite',1,1);
INSERT INTO data.iam_user_group_members(tenant_id,user_id,group_id,primary_group,created_at)
    VALUES (data.session_tenant(),'race-user','race-group',true,1);
DO $$ DECLARE op uuid:=gen_random_uuid(); BEGIN
    PERFORM identity.stage_password(op,NULL,NULL,NULL,'race-user','$argon2id$fixture',data.session_tenant(),'race-invite');
    PERFORM identity.commit_password(op,'race-user',NULL);
END $$;
COMMIT;
""")


def race(first, second, expected):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as owner:
        owner.stdin.write("BEGIN; SET LOCAL idle_in_transaction_session_timeout='15s'; "
                          + first + "; SELECT pg_backend_pid();\n")
        owner.stdin.flush()
        pid = int(owner.stdout.readline())
        with subprocess.Popen(command + ['-c', "SET statement_timeout='10s'; " + second],
                              stdout=subprocess.PIPE, text=True) as waiter:
            try:
                deadline = time.monotonic() + 5
                while sql(f'SELECT EXISTS(SELECT FROM pg_stat_activity WHERE {pid}=ANY(pg_blocking_pids(pid)))') != 't':
                    if waiter.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError('签发与撤销没有在同一凭据行上串行化')
                    time.sleep(0.02)
                owner.communicate('COMMIT;\n', timeout=5)
                output, _ = waiter.communicate(timeout=5)
                if owner.returncode or waiter.returncode or output.strip() != expected:
                    raise RuntimeError('并发提交结果异常')
            finally:
                for proc in (owner, waiter):
                    if proc.poll() is None:
                        proc.kill()


def advance(version):
    return f"""DO $$ BEGIN
      PERFORM set_config('adms.actor_id','race-user',true);
      PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE is_system),true);
      INSERT INTO auth.auth_sessions(session_id,principal_id,authz_version_snapshot,session_epoch,
          created_at,last_seen_at,expires_at,absolute_expires_at)
        SELECT repeat('{version}',43),'race-user',{version},session_epoch,1,1,9223372036854775807,9223372036854775807
        FROM data.tenants WHERE is_system;
      UPDATE data.iam_users SET authz_version=authz_version+1 WHERE id='race-user';
      PERFORM identity.sync_credentials(ARRAY['race-user'],ARRAY[{version}::bigint],repeat('{version}',43));
    END $$"""


def issue(version):
    return f"SELECT identity.issue_login_proof(decode(repeat('0{version}',32),'hex'),'race-user',{version},100,1)"


race(advance(0), issue(0), 'f')
race('DO $$ BEGIN ASSERT ' + issue(1).removeprefix('SELECT ') + '; END $$', advance(1), '')
if sql("SELECT count(*) FROM auth.auth_login_proofs WHERE principal_id='race-user' AND revoked_at IS NOT NULL") != '1':
    raise SystemExit('先签发的证明没有被撤销')
