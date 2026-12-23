CREATE FUNCTION pg_temp.bindings(text,text,boolean,bigint,bigint) RETURNS text LANGUAGE sql AS :'bindings_sql';
CREATE FUNCTION pg_temp.runs(text,text,text,bigint,bigint,bigint,bigint) RETURNS text LANGUAGE sql AS :'runs_sql';
-- 会话起初为建库 owner；脚本 API 和 KV 使用独立运行角色，与生产权限一致。
GRANT USAGE ON SCHEMA data,api,audit TO idcl_test_app;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO idcl_test_app;
GRANT INSERT,UPDATE,DELETE ON data.idcl_script_kv TO idcl_test_app;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api,data,audit FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO idcl_test_app;
GRANT EXECUTE ON FUNCTION data.idcl_realm() TO idcl_test_app;
BEGIN;
SET LOCAL adms.tenant_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
INSERT INTO data.idcl_notification_grants VALUES(data.idcl_realm(),'email','a@example.invalid','default');
COMMIT;
RESET ROLE;
SET ROLE idcl_test_app;
BEGIN;
SET LOCAL adms.tenant_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
SELECT * FROM api.upsert_idcl_script('script-a','同名','A','script_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','{}',true,1000,1,8,1,'admin');
SELECT api.replace_idcl_bindings('script-a','[{"event_type":"device.online","handler_function":"main","enabled":true}]');
SET LOCAL adms.idcl_sandbox_id='script_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
INSERT INTO data.idcl_script_kv(k,v) VALUES ('common','A');
SELECT api.insert_idcl_audit('script-a','run-a','device.online','log',null,'A','success',1);
SELECT api.insert_idcl_run_stats('run-a','script-a','device.online',1,2,0,'success',null);
DO $$ BEGIN IF (pg_temp.runs('script-a','同名','success',1,1,10,0)::jsonb #>> '{list,0,runId}') IS DISTINCT FROM 'run-a'
 OR (pg_temp.runs(NULL,NULL,NULL,NULL,NULL,10,10)::jsonb) <> '{"total":1,"list":[]}'::jsonb THEN RAISE EXCEPTION '任务日志筛选或末页总数错误'; END IF; END $$;
DO $$ BEGIN
 IF pg_temp.bindings('同名','device.online',true,1,0)::jsonb #>> '{list,0,handler}' IS DISTINCT FROM 'main'
 OR pg_temp.bindings(NULL,NULL,false,10,0)::jsonb <> '{"total":0,"list":[]}'::jsonb
 OR pg_temp.bindings(NULL,NULL,true,1,1)::jsonb <> '{"total":1,"list":[]}'::jsonb
 THEN RAISE EXCEPTION '事件任务列表条件或分页错误'; END IF;
END $$;
SELECT api.enqueue_idcl_notification('out-a','script-a','run-a','device.online','email','a@example.invalid',null,'A',1);
COMMIT;
BEGIN;
DO $$ BEGIN
 IF EXISTS (SELECT FROM data.idcl_scripts) THEN RAISE EXCEPTION '连接复用保留了旧身份'; END IF;
END $$;
SET LOCAL adms.tenant_id='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
SELECT * FROM api.upsert_idcl_script('script-b','同名','B','script_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','{}',true,1000,1,8,1,'admin');
SET LOCAL adms.idcl_sandbox_id='script_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
DO $$ BEGIN
 IF (SELECT count(*) FROM data.idcl_scripts)<>1 OR EXISTS (SELECT FROM data.idcl_scripts WHERE id='script-a')
 OR pg_temp.bindings(NULL,NULL,NULL,10,0)::jsonb <> '{"total":0,"list":[]}'::jsonb
 OR pg_temp.runs('script-a',NULL,NULL,NULL,NULL,10,0)::jsonb <> '{"total":0,"list":[]}'::jsonb
 OR EXISTS (SELECT FROM data.idcl_event_bindings) OR EXISTS (SELECT FROM data.idcl_script_kv)
 OR EXISTS (SELECT FROM data.idcl_audit_log) OR EXISTS (SELECT FROM data.idcl_run_stats)
 OR EXISTS (SELECT FROM api.claim_idcl_notifications(2,5,10)) OR api.delete_idcl_script('script-a')
 OR api.set_idcl_scripts_status('script-a',false,3) THEN RAISE EXCEPTION '脚本、运行数据或发件箱跨租户'; END IF;
 BEGIN PERFORM api.replace_idcl_bindings('script-a','[]'); RAISE EXCEPTION '允许跨租户替换绑定'; EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN PERFORM api.insert_idcl_audit('script-a','run-b','device.online','log',null,'B','success',1); RAISE EXCEPTION '允许跨租户审计'; EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN PERFORM api.insert_idcl_run_stats('run-b','script-a','device.online',1,2,1,'success',null); RAISE EXCEPTION '允许跨租户运行记录'; EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN INSERT INTO data.idcl_script_kv(k) VALUES ('bad'); RAISE EXCEPTION '允许跨租户写沙箱'; EXCEPTION WHEN foreign_key_violation THEN NULL; END;
 BEGIN PERFORM api.enqueue_idcl_notification('out-b','script-b','run-b','device.online','email','a@example.invalid',null,'B',1); RAISE EXCEPTION '允许借用其他租户通知许可'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
COMMIT;
RESET ROLE;
SET ROLE idcl_test_owner;
BEGIN;
SET LOCAL adms.tenant_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
DELETE FROM data.idcl_notification_grants;
COMMIT;
RESET ROLE;
SET ROLE idcl_test_app;
BEGIN;
SET LOCAL adms.tenant_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
DO $$ BEGIN
 PERFORM * FROM api.claim_idcl_notifications(2,5,10);
 IF FOUND THEN RAISE EXCEPTION '撤销后仍可认领通知'; END IF;
 IF NOT EXISTS (SELECT FROM data.idcl_notification_outbox WHERE id='out-a' AND status='dead_letter') THEN RAISE EXCEPTION '撤销后的通知仍可投递'; END IF;
 IF NOT api.delete_idcl_script('script-a') THEN RAISE EXCEPTION '未删除自己的脚本'; END IF;
 IF NOT EXISTS (SELECT FROM data.idcl_audit_log WHERE script_id='script-a') THEN RAISE EXCEPTION '脚本删除连带删除了历史审计'; END IF;
END $$;
ROLLBACK;

-- 先在真实权限下登记，再仅用测试 owner 调快时钟；不需等待生产最短间隔。
BEGIN;
SET LOCAL adms.tenant_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
SET LOCAL adms.timer_actor='writer';
SELECT api.replace_idcl_bindings('script-a','[{"event_type":"timer.10m","handler_function":"main","enabled":true},{"event_type":"timer.daily","handler_function":"other","enabled":true}]');
SELECT id AS timer_id,next_run_at AS future_due FROM data.idcl_event_bindings WHERE event_type='timer.10m' \gset
SELECT FROM api.claim_idcl_timer(:timer_id,'writer',:future_due,true,'future',(extract(epoch FROM clock_timestamp())*1000)::bigint);
RESET ROLE;
SET LOCAL ROLE idcl_test_owner;
UPDATE data.idcl_event_bindings SET next_run_at=1 WHERE id=:timer_id;
SET LOCAL ROLE idcl_test_app;
SET LOCAL adms.tenant_id='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
SELECT FROM api.claim_idcl_timer(:timer_id,'writer',1,true,'foreign',(extract(epoch FROM clock_timestamp())*1000)::bigint);
SET LOCAL adms.tenant_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
SELECT FROM api.claim_idcl_timer(:timer_id,'wrong',1,true,'actor',(extract(epoch FROM clock_timestamp())*1000)::bigint);
SELECT FROM api.claim_idcl_timer(:timer_id,'writer',1,true,'expired',1);
SELECT FROM api.claim_idcl_timer(:timer_id,'writer',1,true,'accepted',(extract(epoch FROM clock_timestamp())*1000)::bigint);
SELECT FROM api.claim_idcl_timer(:timer_id,'writer',1,true,'duplicate',(extract(epoch FROM clock_timestamp())*1000)::bigint);
DO $$ BEGIN
 IF (SELECT count(*) FROM data.idcl_run_stats WHERE event_type LIKE 'timer.%')<>1 OR NOT EXISTS
    (SELECT FROM data.idcl_run_stats WHERE run_id='accepted' AND status='running') OR NOT EXISTS
    (SELECT FROM data.idcl_event_bindings WHERE event_type='timer.10m' AND next_run_at > 1) THEN RAISE EXCEPTION '到期认领隔离或去重失败'; END IF;
 PERFORM api.finish_idcl_timer('accepted','success',5,null);
 BEGIN PERFORM api.finish_idcl_timer('accepted','failed',0,null); RAISE EXCEPTION '完成的任务可被改写'; EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
SET LOCAL ROLE idcl_test_owner;
UPDATE data.idcl_event_bindings SET next_run_at=2 WHERE id=:timer_id;
SET LOCAL ROLE idcl_test_app;
SELECT FROM api.claim_idcl_timer(:timer_id,'writer',2,false,'denied',(extract(epoch FROM clock_timestamp())*1000)::bigint);
DO $$ BEGIN IF NOT EXISTS (SELECT FROM data.idcl_run_stats WHERE run_id='denied' AND status='revoked' AND finished_at IS NOT NULL)
  OR EXISTS (SELECT FROM data.idcl_event_bindings WHERE event_type='timer.10m' AND enabled)
  OR NOT EXISTS (SELECT FROM data.idcl_event_bindings WHERE event_type='timer.daily' AND enabled)
  THEN RAISE EXCEPTION '撤权未持久化或影响了其他绑定'; END IF; END $$;
ROLLBACK;
