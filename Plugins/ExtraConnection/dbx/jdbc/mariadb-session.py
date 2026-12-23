"""使用离线发布包和一次性 InnoDB 数据库验证工作台；不把 MariaDB 结果归给 MySQL。"""
from pathlib import Path
import sys
from workspace_agent import Agent

base, work = map(Path, sys.argv[1:3])
params = dict(host='127.0.0.1', port=int(sys.argv[3]), username='workspace', database='grid_ci',
              password=(work/'password').read_text().strip())
cp = f'{base}/classes:{base}/lib/*:{base}/drivers/mariadb-java-client-3.5.7.jar'
a = Agent([base/'runtime/bin/java', f'-Djavax.net.ssl.trustStore={work}/trust.p12',
           '-Djavax.net.ssl.trustStorePassword=changeit', '-cp', cp, 'adms.WorkspaceAgent', 'mariadb'])

def rejected(method, **fields):
    n = a.send(method, **fields)
    reply = a.read()
    assert reply['id'] == n and ('error' in reply or reply['result'].get('ok') is False), method

g = dict(schema='grid_ci', table='cells', offset=0, pageSize=1, maxRows=8, timeout=6)
try:
    assert a.read()['ready']
    rejected('test_connection', **{**params, 'password':'invalid'})
    assert a.call('test_connection', **params)['ok']
    assert a.call('open_session', **params)['ok']
    assert 'grid_ci' in a.call('list_schemas')
    a.query('CREATE TABLE cells(k1 INT, k2 INT, label VARCHAR(2200), PRIMARY KEY(k1,k2)) ENGINE=InnoDB')
    a.query("INSERT INTO cells VALUES (1,1,'UPPER'), (1,2,NULL)")
    assert any(t['name'] == 'cells' for t in a.call('list_tables', schema='grid_ci', limit=10, offset=0))
    page = a.call('adms_mysql_grid', data={}, **g)
    assert page['keys'] == ['k1','k2'] and page['writable'] == ['label'] and page['more']
    assert a.call('adms_mysql_grid', data={}, **{**g, 'offset':1})['rows'] == [['1','2',None]]
    edit = dict(column='label', keys={'k1':'1','k2':'1'}, original='UPPER', value="a'b")
    rejected('adms_mysql_update', data={**edit, 'original':'upper'}, **g)
    rejected('adms_mysql_update', data={**edit, 'keys':{'k1':'1'}}, **g)
    design = dict(column='new`field', type='integer')
    sql = a.call('adms_mysql_design', data=design, **g)['sql']
    assert 'ADD COLUMN `new``field` integer' in sql
    for manual in (True,False):
        if manual: a.call('begin_manual_transaction')
        else: a.query('START TRANSACTION')
        assert a.call('adms_mysql_update', data=edit, **g)['updated'] == 1
        rejected('adms_mysql_apply', data={**design, 'preview':sql}, **g)
        if manual: a.call('rollback_manual_transaction')
        else: a.query('ROLLBACK')
        assert a.query('SELECT label FROM cells WHERE k1=1 AND k2=1')['rows'][0][0] == 'UPPER'
    a.call('adms_mysql_apply', data={**design, 'preview':sql}, **g)
    a.query('CREATE TABLE no_key(v text) ENGINE=InnoDB')
    assert not a.call('adms_mysql_grid', data={}, **{**g, 'table':'no_key'})['writable']
    a.query('CREATE TEMPORARY TABLE cells(k1 int, k2 int, label varchar(100))')
    rejected('adms_mysql_update', data=edit, **g)
    a.call('close_session')
finally:
    a.close()
