"""本机离线身份域迁移。默认整笔回滚，仅允许源库停写后在隔离窗口运行。"""
import argparse
import hashlib
from contextlib import contextmanager, suppress
from pathlib import Path
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired


TABLES = {
    'data': ('auth_credentials', 'password_history', 'auth_login_attempts', 'auth_login_proofs',
             'auth_sessions', 'auth_shadow_sessions', 'auth_tickets', 'auth_request_idempotency',
             'auth_request_nonce'),
    'audit': ('audit_event', 'inbox_event', 'outbox_event'),
}


@contextmanager
def session(database):
    # 不回显 COPY 错误上下文，避免敏感行出现在部署日志中。
    with Popen(['psql', '-XqAtw', '-h', '/var/run/postgresql', '-p', '5432', '-U', 'postgres',
                '-v', 'ON_ERROR_STOP=1', '-d', database], stdin=PIPE, stdout=PIPE, stderr=DEVNULL,
               env={'PATH': '/usr/bin:/bin', 'PGCLIENTENCODING': 'UTF8'}) as proc:
        try:
            yield proc
        except BaseException:
            # COPY 中断时源端可能阻塞于已满的管道，先终止会话再关闭本地缓冲区。
            if proc.poll() is None:
                proc.kill()
            raise
        finally:
            with suppress(BrokenPipeError):
                proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def send(proc, sql):
    proc.stdin.write((sql + '\n').encode())
    proc.stdin.flush()


def query(proc, sql):
    send(proc, sql + ';')
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError('数据库会话意外结束，请在本机检查迁移状态')
    return line.strip()


def columns(proc, name):
    return query(proc, f"""SELECT string_agg(attname||':'||atttypid::text||':'||atttypmod::text,',' ORDER BY attnum)
      FROM pg_attribute WHERE attrelid='{name}'::regclass AND attnum>0 AND NOT attisdropped""")


def stream_table(proc, name, expected, target=None):
    # 源库与目标库的物理行序可能不同，以完整主键排序并比较 COPY 字节流。摘要不落盘。
    order = query(proc, f"""SELECT string_agg(quote_ident(a.attname)||
        CASE WHEN a.attcollation=0 THEN '' ELSE ' COLLATE "C"' END,',' ORDER BY k.pos)
        FROM pg_constraint c CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(att,pos)
        JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.att
        WHERE c.conrelid='{name}'::regclass AND c.contype='p'""")
    if not order or not all(c in b'abcdefghijklmnopqrstuvwxyz_0123456789, COLLATE"' for c in order):
        raise RuntimeError('缺少可比较的主键 ' + name)
    send(proc, f"COPY (SELECT * FROM {name} ORDER BY {order.decode('ascii')}) TO STDOUT; SELECT 'done';")
    digest = hashlib.sha256()
    for _ in range(expected):
        row = proc.stdout.readline()
        if not row.endswith(b'\n') or row == b'\\.\n':
            raise RuntimeError('数据流提前结束 ' + name)
        digest.update(row)
        if target is not None:
            target.stdin.write(row)
    if proc.stdout.readline() != b'done\n':
        raise RuntimeError('数据流边界不符合预期 ' + name)
    return digest.digest()


def migrate(commit):
    pairs = [(schema + '.' + table, ('auth.' if schema == 'data' else 'auth_audit.') + table)
             for schema, tables in TABLES.items() for table in tables]
    with session('adms_auth') as src, session('device_manage') as dst:
        for proc in (src, dst):
            send(proc, "BEGIN; SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='15min'; "
                       "SET LOCAL row_security=off; SET LOCAL search_path=pg_catalog; SET LOCAL timezone='UTC'; "
                       "SET LOCAL datestyle='ISO, YMD'; SET LOCAL bytea_output='hex';")
        send(src, 'LOCK TABLE data.credential_changes,' + ','.join(a for a, _ in pairs) + ' IN SHARE MODE;')
        send(dst, 'LOCK TABLE data.iam_users,data.credential_change_decisions,auth.prepared_passwords,'
             + ','.join(b for _, b in pairs) + ' IN ACCESS EXCLUSIVE MODE;')
        if query(src, 'SELECT count(*) FROM data.credential_changes') != b'0':
            raise RuntimeError('原认证库存在未结算操作')
        if query(dst, 'SELECT count(*) FROM data.credential_change_decisions') != b'0':
            raise RuntimeError('主库存在未结算操作')
        for old, new in pairs:
            if not (columns(src, old) == columns(dst, new) and query(dst, 'SELECT count(*) FROM ' + new) == b'0'):
                raise RuntimeError('目标表非空或版本不兼容 ' + new)
        send(dst, 'ALTER TABLE auth_audit.outbox_event DISABLE TRIGGER trg_outbox_event_notify;')
        for old, new in pairs:
            expected = int(query(src, 'SELECT count(*) FROM ' + old))
            send(dst, 'COPY ' + new + ' FROM STDIN;')
            digest = stream_table(src, old, expected, dst)
            send(dst, r'\.')
            if int(query(dst, 'SELECT count(*) FROM ' + new)) != expected:
                raise RuntimeError('目标表行数不符合预期 ' + new)
            if stream_table(dst, new, expected) != digest:
                raise RuntimeError('目标表内容不符合预期 ' + new)
            print(new, expected)
        send(dst, 'ALTER TABLE auth_audit.outbox_event ENABLE TRIGGER trg_outbox_event_notify;')
        send(dst, Path(__file__).with_name('check-identity.sql').read_text(encoding='utf-8'))
        if not dst.stdout.readline().strip().isdigit():
            raise RuntimeError('身份一致性验证失败')
        action = 'COMMIT' if commit else 'ROLLBACK'
        if query(src, 'SELECT 1') != b'1':
            raise RuntimeError('源库锁定会话已失效')
        try:
            if query(dst, action + "; SELECT 'done'") != b'done':
                raise RuntimeError('缺少结束标记')
        except (OSError, RuntimeError) as error:
            if commit:
                raise RuntimeError('提交状态未知，禁止直接重试，请先核对目标库') from error
            raise
        print('已提交' if commit else '演练已回滚')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--commit', action='store_true', help='核对通过后提交数据，默认回滚')
    migrate(parser.parse_args().commit)
