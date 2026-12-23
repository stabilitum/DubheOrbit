-- 使用真实的投影写入函数和分页语句；读取角色只有安装合同中的权限，不能绕过 RLS。
BEGIN;
SET LOCAL search_path=data,api,pg_catalog;
CREATE FUNCTION pg_temp.alert_page(text,text,text,bigint,bigint,bigint,bigint) RETURNS TABLE(total bigint, items text) LANGUAGE sql AS :'alert_page_sql';
CREATE FUNCTION pg_temp.trigger_scope(text[],text,text DEFAULT NULL) RETURNS TABLE(devices jsonb,wildcard boolean) LANGUAGE sql AS :'trigger_scope_sql';
CREATE FUNCTION pg_temp.project(text,text,bigint,text DEFAULT 'default') RETURNS void LANGUAGE sql AS $$
 SELECT FROM api.upsert_snmp_alert_projection($1,$3,'WARN','监控','fixture','%_告警',NULL,$2,'同名设备',NULL,NULL,NULL,1,$3,$3,'active',(SELECT id FROM data.tenants WHERE code=$4));
$$;
CREATE ROLE alerts_reader NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO alerts_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO alerts_reader;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO alerts_reader;
INSERT INTO tenants(code,name,package_id) SELECT 'alert-other','告警乙',package_id FROM tenants WHERE code='default';
DO $$ DECLARE realm record; k text; BEGIN
 FOR realm IN SELECT id,code FROM tenants WHERE code IN ('default','alert-other') LOOP
  PERFORM set_config('adms.tenant_id',realm.id::text,true);
  k:='fixture-'||realm.code;
  INSERT INTO iam_users(id,username,created_at,updated_at) VALUES(k,'读者'||k,0,0),(k||'-peer','其他成员'||k,0,0);
  INSERT INTO iam_user_groups(id,code,name,path,depth,created_at,updated_at) VALUES(k,k,k,'/'||k,0,0,0);
  INSERT INTO iam_user_group_members(user_id,group_id,created_at) VALUES(k,k,0),(k||'-peer',k,0);
  INSERT INTO iam_roles(id,name,code,group_id,created_at,updated_at) VALUES(k,k,k,k,0,0);
  INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES(k,k,k,0);
  INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES(k,'feature.alert-panel.records.view',0);
  INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(k,'GET:/api/v1/alerts/records',0);
  INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES(k,'feature.alert-panel.trigger-rules.view',0);
  INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(k,'GET:/api/v1/snmp/triggers',0);
  PERFORM set_config('adms.actor_id',k,true);
  INSERT INTO devices(id,name,type,status) VALUES(k||1,'同名设备1','Linux','online');
  PERFORM set_config('adms.actor_id',k||'-peer',true);
  INSERT INTO devices(id,name,type,status) VALUES(k||2,'同名设备2','Linux','online');
 END LOOP;
END $$;
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','',true);
SET LOCAL ROLE alerts_reader;
SELECT pg_temp.project('a1','fixture-default1',100), pg_temp.project('a2','fixture-default1',101);
SELECT pg_temp.project('a3','fixture-default2',200), pg_temp.project('b1','fixture-alert-other1',300,'alert-other');
DO $$ BEGIN
 PERFORM pg_temp.project('a1','fixture-default1',101);
 BEGIN PERFORM pg_temp.project('mismatch','fixture-alert-other1',101); RAISE EXCEPTION '其他租户任务的结果被接受'; EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN PERFORM pg_temp.project('a1','fixture-default2',1); RAISE EXCEPTION '告警被重新归属'; EXCEPTION WHEN unique_violation THEN NULL; END;
 IF data.session_tenant() IS NOT NULL OR EXISTS (SELECT FROM alerts) THEN RAISE EXCEPTION '后台投影泄漏租户上下文'; END IF;
END $$;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='default'),true),set_config('adms.actor_id','fixture-default',true);
DO $$ DECLARE p record; BEGIN
 IF (SELECT array_agg(id::text ORDER BY id) FROM alerts) IS DISTINCT FROM ARRAY['a1','a2'] THEN RAISE EXCEPTION '基表泄漏未授权设备或跨租户数据'; END IF;
 SELECT * INTO p FROM pg_temp.trigger_scope(ARRAY['fixture-default1','fixture-default2','fixture-alert-other1'],'GET:/api/v1/snmp/triggers');
 IF p.devices IS DISTINCT FROM jsonb_build_object('fixture-default1','同名设备1') OR p.wildcard THEN RAISE EXCEPTION '触发规则列表泄漏设备或通配范围'; END IF;
 SELECT * INTO p FROM pg_temp.trigger_scope(ARRAY['fixture-default1'],'GET:/api/v1/snmp/triggers/{id}');
 IF p.devices <> '{}'::jsonb OR p.wildcard THEN RAISE EXCEPTION '列表授权被用作详情授权'; END IF;
 SELECT * INTO p FROM pg_temp.trigger_scope(ARRAY['fixture-default1'],'POST:/api/v1/snmp/triggers');
 IF p.devices <> '{}'::jsonb OR p.wildcard THEN RAISE EXCEPTION '查看权限被用于写入'; END IF;
 SELECT * INTO p FROM pg_temp.alert_page('WARN','fixture','%_',101,101,1,0);
 IF p.total<>2 OR p.items::jsonb #>> '{0,id}' IS DISTINCT FROM 'a2' THEN RAISE EXCEPTION '过滤或稳定排序错误'; END IF;
 SELECT * INTO p FROM pg_temp.alert_page(NULL,NULL,NULL,NULL,NULL,5,5);
 IF p.total<>2 OR p.items::jsonb <> '[]'::jsonb THEN RAISE EXCEPTION '空页总数错误'; END IF;
 BEGIN PERFORM pg_temp.project('invalid','fixture-default1',1); RAISE EXCEPTION '用户会话可以写入后台投影'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 PERFORM set_config('adms.actor_id','fixture-alert-other',true);
 IF EXISTS (SELECT FROM visible_device_alerts) THEN RAISE EXCEPTION '错误的身份租户组合仍可读取'; END IF;
END $$;
RESET ROLE;
SELECT set_config('adms.actor_id','fixture-default',true);
INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES('fixture-default','feature.alert-panel.trigger-rules.manage',0);
INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES('fixture-default','POST:/api/v1/snmp/triggers',0);
SET LOCAL ROLE alerts_reader;
DO $$ DECLARE p record; BEGIN
 SELECT * INTO p FROM pg_temp.trigger_scope(NULL,'POST:/api/v1/snmp/triggers','同名设备');
 IF p.devices IS DISTINCT FROM jsonb_build_object('fixture-default1','同名设备1') OR p.wildcard THEN RAISE EXCEPTION '设备选择器泄漏未授权设备或通配范围'; END IF;
 SELECT * INTO p FROM pg_temp.trigger_scope(ARRAY['fixture-default1','fixture-default2','fixture-alert-other1'],'POST:/api/v1/snmp/triggers');
 IF p.devices IS DISTINCT FROM jsonb_build_object('fixture-default1','同名设备1') OR p.wildcard THEN RAISE EXCEPTION '触发规则写入授权越过设备范围'; END IF;
 SELECT * INTO p FROM pg_temp.trigger_scope(ARRAY['fixture-default1'],'DELETE:/api/v1/snmp/triggers/{id}');
 IF p.devices <> '{}'::jsonb OR p.wildcard THEN RAISE EXCEPTION '编辑授权被用于删除'; END IF;
END $$;
RESET ROLE;
INSERT INTO data.device_access_rules(user_id,device_id,action,effect) VALUES('fixture-default','fixture-default1','read','deny');
SET LOCAL ROLE alerts_reader;
DO $$ BEGIN IF EXISTS(SELECT FROM alerts) THEN RAISE EXCEPTION '设备撤权后仍可读取'; END IF; END $$;
DO $$ BEGIN IF EXISTS(SELECT FROM pg_temp.trigger_scope(ARRAY['fixture-default1'],'GET:/api/v1/snmp/triggers') WHERE devices <> '{}'::jsonb OR wildcard) THEN RAISE EXCEPTION '触发规则仍使用撤销的设备授权'; END IF; END $$;
RESET ROLE;
UPDATE devices SET ownership_state='ARCHIVED' WHERE id='fixture-default2';
SELECT set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='alert-other'),true),set_config('adms.actor_id','fixture-alert-other',true);
UPDATE data.iam_roles SET code='admin',system_builtin=true WHERE id='fixture-alert-other';
SET LOCAL ROLE alerts_reader;
DO $$ BEGIN
 IF NOT (SELECT wildcard FROM pg_temp.trigger_scope('{}','GET:/api/v1/snmp/triggers')) THEN RAISE EXCEPTION '内置管理员缺少获准的通配视图'; END IF;
 IF (SELECT wildcard FROM pg_temp.trigger_scope('{}','GET:/api/v1/snmp/triggers/{id}')) THEN RAISE EXCEPTION '内置管理员跳过了详情接口授权'; END IF;
END $$;
RESET ROLE;
UPDATE tenants SET enabled=false WHERE code='alert-other';
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','',true);
SET LOCAL ROLE alerts_reader;
DO $$ BEGIN
 BEGIN PERFORM pg_temp.project('late','fixture-default2',400); RAISE EXCEPTION '接收了已归档设备的事件'; EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN PERFORM pg_temp.project('late','fixture-alert-other1',400,'alert-other'); RAISE EXCEPTION '接收了已停用租户的事件'; EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
DELETE FROM data.tenant_package_features WHERE package_id=(SELECT package_id FROM data.tenants WHERE code='default')
 AND feature_key IN ('feature.alert-panel.trigger-rules.view','feature.alert-panel.trigger-rules.manage');
SET LOCAL ROLE alerts_reader;
DO $$ BEGIN
 BEGIN PERFORM pg_temp.project('late-package','fixture-default1',401); RAISE EXCEPTION '套餐撤权后写入迟到的告警'; EXCEPTION WHEN no_data_found THEN NULL; END;
 IF data.session_tenant() IS NOT NULL THEN RAISE EXCEPTION '拒绝写回后连接仍带租户身份'; END IF;
END $$;
ROLLBACK;
