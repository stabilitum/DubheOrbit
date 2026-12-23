-- 只在 CI 独立库验证。使用真实租户、套餐、资源授权及无 RLS 绕过权的调用角色。
BEGIN;
CREATE ROLE batch_fixture_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO batch_fixture_app;
GRANT SELECT ON data.devices,data.device_platforms,data.device_cleanup_jobs TO batch_fixture_app;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA data,api,audit FROM PUBLIC;
GRANT EXECUTE ON FUNCTION api.write_device_platform(text,jsonb,jsonb,text),api.set_preferred_device_platform(text,text,text),api.register_device(text,text,text,text,text,integer,text,text,text,text,boolean,text,text,text,text,text,text,text,bigint,boolean,text,text,text[]),api.lock_assigned_device_monitoring(text,boolean),data.session_tenant(),api.lock_assigned_device_edit(text),api.update_assigned_device(text,text,text,text,integer,text,text,text,text,boolean,text,text,text,text,text,text,text,bigint),api.batch_assigned_devices(text[],text,text) TO batch_fixture_app;
DO $$
DECLARE pkg uuid := (SELECT id FROM data.tenant_packages WHERE code='default'); a record; b record;
BEGIN
  PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
  SELECT * INTO STRICT a FROM api.provision_tenant('qa-batch-a','甲',pkg,'qa-batch-a-admin');
  SELECT * INTO STRICT b FROM api.provision_tenant('qa-batch-b','乙',pkg,'qa-batch-b-admin');
  PERFORM set_config('adms.tenant_id',b.tenant_id::text,true);
  PERFORM set_config('adms.actor_id',b.principal_id,true);
  INSERT INTO data.device_platforms(name,defaults) SELECT '乙专用',defaults FROM data.device_platforms WHERE tenant_id=b.tenant_id AND name='Windows';
  PERFORM api.set_preferred_device_platform('windows',NULL,'乙专用');
  INSERT INTO data.devices(id,name,type,status) VALUES ('zz-foreign','乙一','other','offline');
  INSERT INTO data.user_resources(user_id,resource_id,device_id) VALUES (b.principal_id,'zz-foreign','zz-foreign');
  PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
  PERFORM set_config('adms.actor_id',a.principal_id,true);
  PERFORM api.manage_device_group_v2('create','甲运维',NULL,NULL,false,NULL,NULL,NULL);
  INSERT INTO data.devices(id,name,type,status,group_name) VALUES
    ('qa-1','甲一','other','offline','DEFAULT'),('qa-2','甲二','other','offline','DEFAULT'),('zz-hidden','未分配','other','offline','DEFAULT');
  INSERT INTO data.user_resources(user_id,resource_id,device_id) VALUES (a.principal_id,'qa-1','qa-1'),(a.principal_id,'qa-2','qa-2');
  INSERT INTO data.device_access_rules(user_id,device_id,action,effect)
    SELECT a.principal_id,'zz-hidden',op,'deny' FROM unnest(ARRAY['read','manage']) op;
END $$;
SET LOCAL ROLE batch_fixture_app;
DO $$
DECLARE d jsonb; expected jsonb; input jsonb; preset jsonb; op text:='create';
BEGIN
  SELECT defaults INTO STRICT d FROM data.device_platforms WHERE name='Windows';
  FOR preset,input,expected IN SELECT * FROM (VALUES
    ('{"version":"v2c"}'::jsonb,'{"community":"c","privPassphrase":"unused"}'::jsonb,'{"community":"c"}'::jsonb),
    ('{"version":"v1"}','{}','{"community":"c"}'),
    ('{"version":"v3","securityLevel":"authPriv"}','{"authPassphrase":"a","privPassphrase":"p"}','{"authPassphrase":"a","privPassphrase":"p"}'),
    ('{"version":"v3","securityLevel":"authNoPriv"}','{}','{"authPassphrase":"a"}'),
    ('{"version":"v3","securityLevel":"authPriv"}','{}','{"authPassphrase":"a"}'),
    ('null','{}','{}'),
    ('{"version":"v3","securityLevel":"authPriv"}','{}','{}')
  ) AS cases(monitoring,supplied,stored) LOOP
    IF NOT api.write_device_platform('密钥生命周期',jsonb_set(d,'{monitoring}',preset),input,op) THEN RAISE EXCEPTION '平台写入失败'; END IF;
    IF NOT EXISTS (SELECT FROM data.device_platforms WHERE name='密钥生命周期' AND secrets=expected) THEN
      RAISE EXCEPTION '平台密钥保留范围不正确';
    END IF;
    op:='update';
  END LOOP;
END $$;
DO $$
DECLARE denied text;
BEGIN
  IF EXISTS(SELECT FROM data.device_platforms WHERE preferred) THEN RAISE EXCEPTION '甲看到了乙的默认选型'; END IF;
  PERFORM api.set_preferred_device_platform('windows',NULL,'Windows-RDP');
  BEGIN
    PERFORM api.set_preferred_device_platform('windows',NULL,'Windows');
    RAISE EXCEPTION '陈旧的选择覆盖了最新值' USING ERRCODE='XX000';
  EXCEPTION WHEN raise_exception THEN NULL; END;
  FOREACH denied IN ARRAY ARRAY['Linux','乙专用'] LOOP
    BEGIN
      PERFORM api.set_preferred_device_platform('windows','Windows-RDP',denied);
      RAISE EXCEPTION '选型系统或归属未校验';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  END LOOP;
  IF NOT EXISTS(SELECT FROM data.device_platforms WHERE preferred AND name='Windows-RDP') THEN RAISE EXCEPTION '被拒的更改清除了默认值'; END IF;
  PERFORM api.set_preferred_device_platform('windows','Windows-RDP',NULL);
  IF EXISTS(SELECT FROM data.device_platforms WHERE preferred) THEN RAISE EXCEPTION '未恢复自动选择'; END IF;
  PERFORM api.register_device('qa-new','未分配登记','other','unknown',NULL,2049,NULL,NULL,'none','nfs',true,NULL,NULL,NULL,'192.0.2.5',NULL,NULL,NULL,1001,false);
  IF NOT api.lock_assigned_device_monitoring('qa-new',false) THEN RAISE EXCEPTION '创建者不能读取本次登记的设备'; END IF;
  BEGIN
    PERFORM api.register_device('qa-new','同编号登记','other','unknown',NULL,2049,NULL,NULL,'none','nfs',true,NULL,NULL,NULL,'192.0.2.5',NULL,NULL,NULL,1001,true);
    RAISE EXCEPTION '可以重新登记已有设备';
  EXCEPTION WHEN unique_violation THEN NULL; END;
  IF NOT api.lock_assigned_device_monitoring('qa-new',false) THEN RAISE EXCEPTION '冲突的登记影响了原创建者权限'; END IF;
  PERFORM api.register_device('qa-assigned','显式分配登记','other','unknown',NULL,2049,NULL,NULL,'none','nfs',true,NULL,NULL,NULL,'192.0.2.5',NULL,NULL,NULL,1001,true);
  IF NOT api.lock_assigned_device_monitoring('qa-assigned',false) THEN RAISE EXCEPTION '首次分配未生效'; END IF;
  IF has_function_privilege(current_user,'api.delete_device(text)','EXECUTE') THEN RAISE EXCEPTION '运行角色可绕开批量删除授权'; END IF;
  IF has_function_privilege(current_user,'api.update_device(text,text,text,text,integer,text,text,text,text,boolean,text,text,text,text,text,text,text,bigint)','EXECUTE') THEN RAISE EXCEPTION '运行角色可直接编辑设备'; END IF;
  IF NOT api.update_assigned_device('qa-2','修改后的设备','other',NULL,2049,NULL,NULL,'none','nfs',true,NULL,NULL,NULL,'192.0.2.5',NULL,NULL,NULL,1001)
    THEN RAISE EXCEPTION '有明确授权的租户账号不能编辑设备'; END IF;
  IF NOT api.lock_assigned_device_monitoring('qa-1',false) OR NOT api.lock_assigned_device_monitoring('qa-1',true) THEN
    RAISE EXCEPTION '已授权的设备监控不可读写'; END IF;
  FOREACH denied IN ARRAY ARRAY['zz-foreign','zz-hidden','zz-missing'] LOOP
    IF api.lock_assigned_device_monitoring(denied,false) OR api.lock_assigned_device_monitoring(denied,true) THEN
      RAISE EXCEPTION '无授权的设备监控未拒绝'; END IF;
    IF api.lock_assigned_device_edit(denied) OR api.update_assigned_device(denied,'越权','other',NULL,2049,NULL,NULL,'none','nfs',true,NULL,NULL,NULL,'192.0.2.5',NULL,NULL,NULL,1002)
      THEN RAISE EXCEPTION '单台设备编辑未拒绝不可见资源'; END IF;
    BEGIN
      PERFORM api.batch_assigned_devices(ARRAY['qa-1',denied],'group','甲运维'); RAISE EXCEPTION '批量编辑没有整批拒绝';
    EXCEPTION WHEN no_data_found THEN NULL; END;
    BEGIN
      PERFORM api.batch_assigned_devices(ARRAY['qa-1',denied],'delete',NULL); RAISE EXCEPTION '批量删除没有整批拒绝';
    EXCEPTION WHEN no_data_found THEN NULL; END;
    IF NOT EXISTS(SELECT FROM data.devices WHERE id='qa-1' AND group_name='默认分组' AND ownership_state='OWNED') OR
       EXISTS(SELECT FROM data.device_cleanup_jobs WHERE device_id='qa-1') THEN RAISE EXCEPTION '失败留下部分改动'; END IF;
  END LOOP;
  BEGIN
    PERFORM api.batch_assigned_devices(ARRAY['qa-1','qa-1'],'group','甲运维'); RAISE EXCEPTION '允许重复提交';
  EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  IF api.batch_assigned_devices(ARRAY['qa-2','qa-1'],'group','甲运维')<>2 THEN RAISE EXCEPTION '返回数量错误'; END IF;
  IF (SELECT count(*) FROM data.devices WHERE group_name='甲运维')<>2 THEN RAISE EXCEPTION '分组未更新'; END IF;
  IF api.batch_assigned_devices(ARRAY['qa-1'],'delete',NULL)<>1 THEN RAISE EXCEPTION '删除数量错误'; END IF;
  IF NOT EXISTS(SELECT FROM data.devices WHERE id='qa-1' AND ownership_state='ARCHIVED')
     OR EXISTS(SELECT FROM data.device_cleanup_jobs WHERE device_id='qa-1') THEN
    RAISE EXCEPTION '设备归档没有保留历史或触发了删除'; END IF;
END $$;
RESET ROLE;
INSERT INTO data.devices(id,name,type,status) VALUES('qa-recreated','甲一','other','offline');
DO $$ BEGIN
  IF (SELECT count(DISTINCT object_uuid) FROM data.devices WHERE id IN ('qa-1','qa-recreated'))<>2 THEN
    RAISE EXCEPTION '同名重建未保留历史设备'; END IF;
  BEGIN
    INSERT INTO data.devices(id,name,type,status) VALUES('qa-duplicate','甲一','other','offline');
    RAISE EXCEPTION '活动设备名未限制唯一';
  EXCEPTION WHEN unique_violation THEN NULL; END;
END $$;
-- 撤销写接口授权后，同一角色原有的读授权仍应有效。
DELETE FROM data.iam_role_effective_api_grants WHERE role_id IN
  (SELECT id FROM data.iam_roles WHERE tenant_id=data.session_tenant() AND code='admin')
  AND api_code='PUT:/api/v1/my-assets/devices/{id}/monitoring';
SET LOCAL ROLE batch_fixture_app;
DO $$ BEGIN
  IF NOT api.lock_assigned_device_monitoring('qa-2',false) OR api.lock_assigned_device_monitoring('qa-2',true) THEN
    RAISE EXCEPTION '监控未区分读写权限'; END IF;
END $$;
RESET ROLE;
DO $$ BEGIN
  IF NOT EXISTS(SELECT FROM data.device_platforms WHERE tenant_id=(SELECT id FROM data.tenants WHERE code='qa-batch-b') AND name='乙专用' AND preferred) THEN
    RAISE EXCEPTION '甲的操作改变了乙的默认选型'; END IF;
END $$;
-- 保留管理功能和设备授权，只把角色变为非内置；之后再模拟套餐撤权。
UPDATE data.iam_roles SET system_builtin=false WHERE tenant_id=data.session_tenant() AND code='admin';
SET LOCAL ROLE batch_fixture_app;
DO $$ BEGIN
  IF api.batch_assigned_devices(ARRAY['qa-2'],'group','DEFAULT')<>1 THEN RAISE EXCEPTION '普通管理角色不能改组'; END IF;
  BEGIN
    PERFORM api.register_device('qa-denied','不允许首次分配','other','unknown',NULL,2049,NULL,NULL,'none','nfs',true,NULL,NULL,NULL,'192.0.2.5',NULL,NULL,NULL,1001,true);
    RAISE EXCEPTION '普通角色可以取得首次分配';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  IF EXISTS(SELECT FROM data.devices WHERE id='qa-denied') THEN RAISE EXCEPTION '拒绝首次分配却创建了设备'; END IF;
  BEGIN
    PERFORM api.batch_assigned_devices(ARRAY['qa-2'],'delete',NULL); RAISE EXCEPTION '普通角色可以删除设备';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
DELETE FROM data.tenant_package_features WHERE package_id=(SELECT package_id FROM data.tenants WHERE id=data.session_tenant())
  AND feature_key='feature.my-assets.device-management.manage';
SET LOCAL ROLE batch_fixture_app;
DO $$ BEGIN
  BEGIN
    PERFORM api.batch_assigned_devices(ARRAY['qa-2'],'group','甲运维'); RAISE EXCEPTION '套餐收缩后仍能修改';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  IF api.lock_assigned_device_monitoring('qa-2',false) OR api.lock_assigned_device_monitoring('qa-2',true) THEN
    RAISE EXCEPTION '套餐撤权后监控仍可访问'; END IF;
  BEGIN
    PERFORM api.set_preferred_device_platform('windows',NULL,'Windows'); RAISE EXCEPTION '套餐收缩后仍能设置默认选型';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  IF api.lock_assigned_device_edit('qa-2') THEN RAISE EXCEPTION '套餐撤权后仍能取得编辑锁'; END IF;
  IF NOT EXISTS(SELECT FROM data.devices WHERE id='qa-2' AND group_name='默认分组') THEN RAISE EXCEPTION '保留的设备被改动'; END IF;
END $$;
ROLLBACK;
