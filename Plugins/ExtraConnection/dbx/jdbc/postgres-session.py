"""验证发布 Agent 与真实数据库间的认证、游标、事务和独立取消。"""
import os
from pathlib import Path
import subprocess
import sys
import time

from workspace_agent import Agent

base, work = map(Path, sys.argv[1:3])
cp = f"{base}/classes:{base}/lib/*:{base}/drivers/postgresql-42.7.10.jar"
params = dict(host="127.0.0.1", port=int(sys.argv[3]), database="postgres", username="workspace",
              password=(work / "password").read_text().strip())
args = [base / 'runtime/bin/java', f'-Dadms.database.rootCert={work}/ca.crt', f'-Duser.home={work}/no-home', '-cp', cp, 'adms.WorkspaceAgent', 'postgres']
agent = Agent(args)
send, read, call, query = agent.send, agent.read, agent.call, agent.query

try:
    assert read()['ready']
    send('test_connection', **{**params, 'password': 'invalid'})
    assert 'error' in read()
    assert call('test_connection', **params)['ok']
    assert call('open_session', **params)['ok']
    assert 'public' in call('list_schemas')
    page = query('SELECT generate_series(1, 7)', 3)
    rows = page['rows'][:]
    while page['has_more']:
        page = call('fetch_query_page', sessionId=page['session_id'], pageSize=3)
        rows.extend(page['rows'])
    assert [int(r[0]) for r in rows] == list(range(1, 8))
    query('CREATE TABLE public.tab_check(id integer primary key)')
    assert any(t['name'] == 'tab_check' for t in call('list_tables', schema='public', limit=10, offset=0))
    call('begin_manual_transaction')
    query('INSERT INTO public.tab_check VALUES (1)')
    call('commit_manual_transaction')
    g = dict(schema='public', table='tab_check', timeout=8, offset=0, pageSize=10, maxRows=10)
    design = dict(column='label', type='text')
    preview = call('adms_design', data=design, **g)['sql']
    call('adms_apply', data={**design, 'preview':preview}, **g)
    result = call('adms_grid', data={}, **g)
    assert result['keys'] == ['id'] and result['rows'] == [['1', None]]
    columns = ','.join(f"repeat(chr(128578),1025) AS c{i}" for i in range(60))
    query(f'CREATE TABLE public.wide_page AS SELECT n,{columns} FROM generate_series(1,2) AS n')
    wide = {**g, 'table':'wide_page'}
    first = call('adms_grid', data={}, **wide)
    last = call('adms_grid', data={}, **{**wide, 'offset':1})
    assert len(first['rows']) == len(last['rows']) == 1 and first['more'] and not last['more']
    assert len(first['rows'][0][1]) == 1025
    edit = dict(column='label', keys={'id':'1'}, original=None, value="a'b")
    assert call('adms_update', data=edit, **g)['updated'] == 1
    send('adms_update', data=edit, **g)
    assert 'error' in read()
    call('begin_manual_transaction')
    query('INSERT INTO public.tab_check(id) VALUES (2)')
    call('rollback_manual_transaction')
    assert int(query('SELECT count(*) FROM public.tab_check')['rows'][0][0]) == 1
    # 用户也可以在编辑器里手写 BEGIN，JDBC 的 autoCommit 标记不能当作事务所有权。
    query('BEGIN')
    query('INSERT INTO public.tab_check(id) VALUES (4)')
    assert len(call('adms_grid', data={}, **g)['rows']) == 2
    raw_edit = {**edit, 'keys':{'id':'4'}, 'original':None, 'value':'pending'}
    assert call('adms_update', data=raw_edit, **g)['updated'] == 1
    send('adms_update', data=raw_edit, **g)
    assert 'error' in read()
    assert query('SELECT label FROM public.tab_check WHERE id=4')['rows'][0][0] == 'pending'
    query('ROLLBACK')
    assert int(query('SELECT count(*) FROM public.tab_check WHERE id=4')['rows'][0][0]) == 0
    # 用第二条连接观察 pg_stat_activity，再发取消，避免依赖固定 sleep 猜测时序。
    sql = 'SELECT pg_sleep(30) /* dbx_cancel */'
    task = send('execute_query_page', sql=sql, pageSize=3, maxRows=20, timeoutSecs=20)
    until = time.monotonic() + 8
    while time.monotonic() < until:
        found = subprocess.check_output(['psql', '-XAt', '-h', str(work), '-p', sys.argv[3], '-U', 'workspace', '-d', 'postgres', '-c', "SELECT count(*) FROM pg_stat_activity WHERE state='active' AND wait_event='PgSleep' AND query LIKE '%dbx_cancel%'"] , env={**os.environ, 'PGPASSWORD':params['password']}, text=True)
        if int(found) == 1: break
        time.sleep(0.1)
    else: raise AssertionError('未观察到待取消的查询')
    stop = send('cancel_session')
    responses = {r['id']: r for r in [read(), read()]}
    assert responses[stop]['result']['ok'] and 'error' in responses[task]
    call('close_session')
    call('open_session', **params)
    call('begin_manual_transaction')
    query('INSERT INTO public.tab_check(id) VALUES (3)')
    call('close_session')
    call('open_session', **params)
    assert int(query('SELECT count(*) FROM public.tab_check')['rows'][0][0]) == 1
    # 第二个标签在持锁事务中进程消失；观察端必须看到后台退出、未提交记录消失且同一把锁可重新获取。
    victim = Agent(args)
    try:
        assert victim.read()['ready'] and victim.call('open_session', **params)['ok']
        victim.call('begin_manual_transaction')
        pid = int(victim.query('SELECT pg_backend_pid()')['rows'][0][0])
        victim.query('SELECT pg_advisory_xact_lock(481683)')
        victim.query('INSERT INTO public.tab_check(id) VALUES (5)')
        assert int(victim.query('SELECT count(*) FROM public.tab_check WHERE id=5')['rows'][0][0]) == 1
        assert int(query('SELECT count(*) FROM public.tab_check WHERE id=5')['rows'][0][0]) == 0
        assert int(query('SELECT pg_try_advisory_xact_lock(481683)::integer')['rows'][0][0]) == 0
    finally:
        victim.close()
    until = time.monotonic() + 8
    while time.monotonic() < until:
        if int(query(f'SELECT count(*) FROM pg_stat_activity WHERE pid={pid}')['rows'][0][0]) == 0:
            break
        time.sleep(0.1)
    else:
        raise AssertionError('数据库未释放中断的连接')
    assert int(query('SELECT pg_try_advisory_xact_lock(481683)::integer')['rows'][0][0]) == 1
    assert int(query('SELECT count(*) FROM public.tab_check WHERE id=5')['rows'][0][0]) == 0
    call('close_session')
finally:
    agent.close()
