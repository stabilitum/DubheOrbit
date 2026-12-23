-- 仅在作业专用集群执行：同一连接模拟两个独立请求，覆盖正式安装后 PUBLIC 不再能执行租户函数的情形。
BEGIN;
CREATE ROLE audit_realm_reader NOLOGIN NOSUPERUSER NOBYPASSRLS;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api,data,audit FROM PUBLIC;
GRANT USAGE ON SCHEMA data,api TO audit_realm_reader;
GRANT SELECT ON data.audit_logs TO audit_realm_reader;
GRANT EXECUTE ON FUNCTION data.session_tenant(), api.can_audit_customer(uuid), api.audit_reader_is_admin(), api.insert_audit_log(text,text,text,text,text,text,text,text,text,bigint,text,text) TO audit_realm_reader;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT id AS package FROM data.tenant_packages WHERE code='default' \gset
SELECT tenant_id AS tenant_a,principal_id AS admin_a FROM api.provision_tenant('audit-a','审计甲',:'package','audit-admin-a') \gset
SELECT tenant_id AS tenant_b,principal_id AS admin_b FROM api.provision_tenant('audit-other','审计乙',:'package','audit-admin-b') \gset
SELECT set_config('adms.tenant_id',:'tenant_a',true),set_config('adms.actor_id',:'admin_a',true);
SELECT group_id AS grp FROM data.iam_user_role_bindings WHERE user_id=:'admin_a' \gset
SELECT api.create_tenant_role(:'grp','审计读取','audit-self','',true) AS reader_role \gset
SELECT api.set_role_features(:'reader_role',1,ARRAY['feature.system','feature.system.audit-log.view']);
SELECT api.create_department_user(:'grp','audit-reader',NULL,NULL,true,ARRAY[:'reader_role'],'{}') AS reader \gset
SET LOCAL ROLE audit_realm_reader;
SELECT set_config('adms.tenant_id',:'tenant_a',true),set_config('adms.actor_id',:'admin_a',true);
SELECT api.insert_audit_log(gen_random_uuid()::text,'INFO','backend','后端','fixture.credential','甲事件','同名',NULL,'{}',1,NULL,NULL);
SELECT set_config('adms.tenant_id',:'tenant_b',true),set_config('adms.actor_id',:'admin_b',true);
SELECT api.insert_audit_log(gen_random_uuid()::text,'INFO','backend','后端','fixture.credential','乙事件','同名',NULL,'{}',1,NULL,NULL);
DO $$ BEGIN
  IF (SELECT array_agg(summary::text) FROM data.audit_logs WHERE event_type='fixture.credential') IS DISTINCT FROM ARRAY['乙事件']::text[] THEN RAISE EXCEPTION '乙租户审计归属错误'; END IF;
END $$;
SELECT set_config('adms.tenant_id',:'tenant_a',true),set_config('adms.actor_id',:'admin_a',true);
DO $$ BEGIN
  IF (SELECT array_agg(summary::text) FROM data.audit_logs WHERE event_type='fixture.credential') IS DISTINCT FROM ARRAY['甲事件']::text[] THEN RAISE EXCEPTION '甲租户审计归属错误'; END IF;
END $$;
CREATE FUNCTION pg_temp.audit_page(text,text,text,text,bigint,bigint,bigint,bigint)
RETURNS TABLE(total bigint,items text) LANGUAGE SQL AS :'audit_page_sql';
SELECT api.insert_audit_log(gen_random_uuid()::text,'WARN','backend','后端','fixture.page','含有_%字样','同名',NULL,'{}',9,NULL,NULL);
DO $$ DECLARE r record; BEGIN
  SELECT * INTO r FROM pg_temp.audit_page('WARN','backend','fixture.page','_%',9,9,1,0);
  IF r.total <> 1 OR r.items::jsonb#>>'{0,summary}' IS DISTINCT FROM '含有_%字样' THEN RAISE EXCEPTION '筛选或关键词未按字面匹配'; END IF;
  SELECT * INTO r FROM pg_temp.audit_page(NULL,NULL,'fixture.page',NULL,9,9,1,1);
  IF r.total <> 1 OR r.items::jsonb <> '[]'::jsonb THEN RAISE EXCEPTION '越界页总数或列表错误'; END IF;
  SELECT * INTO r FROM pg_temp.audit_page(NULL,NULL,'fixture.page',NULL,10,NULL,1,0);
  IF r.total <> 0 THEN RAISE EXCEPTION '日期下限未生效'; END IF;
END $$;
SELECT set_config('adms.actor_id',:'reader',true);
DO $$ DECLARE r record; BEGIN
  SELECT * INTO r FROM pg_temp.audit_page(NULL,NULL,'fixture.page',NULL,NULL,NULL,10,0);
  IF r.total<>0 OR r.items::jsonb<>'[]'::jsonb THEN RAISE EXCEPTION '本人范围暴露他人日志或总数'; END IF;
END $$;
SELECT api.insert_audit_log(gen_random_uuid()::text,'INFO','backend','后端','fixture.self','本人事件','同名',NULL,'{}',10,NULL,NULL);
DO $$ BEGIN IF NOT EXISTS(SELECT FROM data.audit_logs WHERE event_type='fixture.self' AND username='[audit-a]audit-reader') THEN
  RAISE EXCEPTION '本人日志不可见'; END IF; END $$;
SELECT set_config('adms.actor_id',:'admin_a',true);
DO $$ BEGIN IF NOT EXISTS(SELECT FROM data.audit_logs WHERE event_type='fixture.self') THEN RAISE EXCEPTION '租户管理员不能读本租户成员审计'; END IF; END $$;
RESET ROLE;
SAVEPOINT split_audit_grants;
-- 保留管理员角色的功能，撤销其读取接口；另一个角色只能提供本人范围。
DELETE FROM data.iam_role_effective_api_grants WHERE role_id IN (
  SELECT role_id FROM data.iam_user_role_bindings WHERE user_id=:'admin_a'
) AND api_code='GET:/api/v1/system/audit-logs';
SET LOCAL ROLE audit_realm_reader;
DO $$ BEGIN IF api.audit_reader_is_admin() IS NOT NULL OR EXISTS(SELECT FROM data.audit_logs) THEN
  RAISE EXCEPTION '审计接口撤销后仍能读取'; END IF; END $$;
RESET ROLE;
INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,group_id,role_id,created_at)
VALUES(:'tenant_a',:'admin_a',:'grp',:'reader_role',0);
SET LOCAL ROLE audit_realm_reader;
DO $$ BEGIN IF api.audit_reader_is_admin() IS DISTINCT FROM false
  OR EXISTS(SELECT FROM data.audit_logs WHERE event_type='fixture.self')
  OR NOT EXISTS(SELECT FROM data.audit_logs WHERE event_type='fixture.credential') THEN
  RAISE EXCEPTION '本人审计角色与管理员范围拼接或缺失本人事件'; END IF; END $$;
ROLLBACK TO split_audit_grants;
SELECT api.set_role_features(:'reader_role',2,'{}');
SET LOCAL ROLE audit_realm_reader;
SELECT set_config('adms.actor_id',:'reader',true);
DO $$ BEGIN IF EXISTS(SELECT FROM data.audit_logs) THEN RAISE EXCEPTION '撤权后仍可查询日志'; END IF; END $$;
SELECT set_config('adms.tenant_id','',true);
DO $$ BEGIN IF EXISTS(SELECT FROM data.audit_logs) THEN RAISE EXCEPTION '空上下文读取了租户审计'; END IF; END $$;
ROLLBACK;
