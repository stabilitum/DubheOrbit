-- 只在独立测试库：同名资产及分组、跨租户外键、连接上下文清理。
BEGIN;
\ir credential-manager.inc.sql
CREATE ROLE assets_test_reader NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO assets_test_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO assets_test_reader;
REVOKE ALL ON data.device_credentials,data.device_method_bindings FROM assets_test_reader;
GRANT EXECUTE ON FUNCTION api.credential_department_active(text) TO assets_test_reader;
GRANT EXECUTE ON FUNCTION api.active_asset_capabilities() TO assets_test_reader;
GRANT EXECUTE ON FUNCTION api.manage_device_group_v2(text,text,text,text[],boolean,text,text[],text[]) TO assets_test_reader;
GRANT EXECUTE ON FUNCTION api.create_device_credential(text,text,text,text,text,text,text,text,text,bigint),
  api.update_device_credential(text,text,text,text,text,text,text,boolean,text,boolean,text,bigint),
  api.delete_device_credential(text) TO assets_test_reader;
INSERT INTO data.tenants(code,name,package_id) SELECT 'qa-assets-b','资产租户乙',package_id FROM data.tenants WHERE code='default';
DO $$
DECLARE realm record;
BEGIN
  IF nullif(current_setting('adms.tenant_id',true),'') IS NOT NULL THEN RAISE EXCEPTION '新租户污染调用方上下文'; END IF;
  PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
  INSERT INTO data.tenants(code,name,package_id) SELECT 'qa-context','上下文恢复测试',package_id FROM data.tenants WHERE code='default';
  IF current_setting('adms.tenant_id',true) IS DISTINCT FROM (SELECT id::text FROM data.tenants WHERE code='default') THEN
    RAISE EXCEPTION '新租户触发器未恢复原租户上下文'; END IF;
  FOR realm IN SELECT id,code FROM data.tenants WHERE code IN ('default','qa-assets-b') LOOP
    PERFORM set_config('adms.tenant_id',realm.id::text,true);
    PERFORM set_config('adms.actor_id','qa-owner-'||realm.code,true);
    INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES ('qa-owner-'||realm.code,'负责人'||realm.code,0,0);
    INSERT INTO data.iam_user_groups(id,code,name,path,depth,created_at,updated_at)
        VALUES('qa-dept-'||realm.code,'qa-assets','验收部门','/qa-dept-'||realm.code,0,0,0);
    INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES
        ('qa-owner-'||realm.code,'qa-dept-'||realm.code,0);
    PERFORM pg_temp.credential_manager('qa-owner-'||realm.code);
    INSERT INTO data.devices(id,name,type,status) VALUES ('qa-device-'||realm.code,'同名设备','other','offline');
    INSERT INTO data.device_credentials(id,category,protocol,auth_type,type,name,username,created_at,updated_at)
      VALUES ('qa-cred-'||realm.code,'device-auth','ssh','password','password','同名凭据','qa',0,0);
    INSERT INTO data.device_methods(device_id,protocol,port,position) VALUES ('qa-device-'||realm.code,'ssh',22,1);
    INSERT INTO data.device_accounts(device_id,credential_id,position) VALUES ('qa-device-'||realm.code,'qa-cred-'||realm.code,1);
    INSERT INTO data.user_resources(user_id,resource_id,device_id) VALUES ('qa-owner-'||realm.code,'qa-device-'||realm.code,'qa-device-'||realm.code);
    PERFORM api.write_device_platform('同名选型', jsonb_build_object('description',realm.code,'layout',jsonb_build_object('accounts',jsonb_build_array('qa-cred-'||realm.code))), '{}','create');
    PERFORM api.manage_device_group_v2('create','同名分组',NULL,NULL,false,realm.code,NULL,NULL);
  END LOOP;
  PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='qa-assets-b'),true);
  PERFORM set_config('adms.actor_id','qa-owner-qa-assets-b',true);
  PERFORM api.manage_device_group_v2('create','乙专用',NULL,NULL,false,NULL,NULL,NULL);
  PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
  PERFORM set_config('adms.actor_id','qa-owner-default',true);
  INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at)
    VALUES ('qa-assets-transfer','交接验收','qa-assets-transfer','qa-dept-default',0,0);
  INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at)
    VALUES ('qa-owner-default','qa-assets-transfer','qa-dept-default',0);
  INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
    VALUES ('qa-assets-transfer','feature.my-assets.device-management.manage',0);
  INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
    VALUES ('qa-assets-transfer','POST:/api/v1/my-assets/devices/{id}/transfer',0);
  IF NOT EXISTS (SELECT FROM data.device_platforms WHERE tenant_id=(SELECT id FROM data.tenants WHERE code='qa-assets-b') AND name='Windows-RDP') THEN
    RAISE EXCEPTION '新租户未取得标准预设'; END IF;
  PERFORM api.write_device_platform('待删除','{}','{}','create');
  PERFORM api.write_device_platform('甲独有','{}','{}','create');
  BEGIN
    PERFORM api.write_device_platform('无效引用', jsonb_build_object('layout',jsonb_build_object('accounts',jsonb_build_array('qa-cred-qa-assets-b'))), '{}','create');
    RAISE EXCEPTION '选型可以绑定其他租户凭据';
  EXCEPTION WHEN insufficient_privilege OR foreign_key_violation THEN NULL; END;
  BEGIN
    INSERT INTO data.user_resources(user_id,resource_id,device_id) VALUES ('qa-owner-default','qa-device-qa-assets-b','qa-device-qa-assets-b');
    RAISE EXCEPTION '跨租户设备授权绑定成功';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  BEGIN
    INSERT INTO data.user_resources(user_id,resource_id,device_id) VALUES ('qa-owner-qa-assets-b','qa-device-default','qa-device-default');
    RAISE EXCEPTION '向其他租户用户分配了本租户设备';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  BEGIN
    PERFORM api.assign_device_group('qa-device-default','乙专用');
    RAISE EXCEPTION '跨租户分组成功';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  BEGIN
    UPDATE data.devices SET credential_id='qa-cred-qa-assets-b' WHERE id='qa-device-default';
    RAISE EXCEPTION '跨租户主凭据绑定成功';
  EXCEPTION WHEN insufficient_privilege OR foreign_key_violation THEN NULL; END;
  BEGIN
    INSERT INTO data.device_accounts(device_id,credential_id,position) VALUES ('qa-device-default','qa-cred-qa-assets-b',2);
    RAISE EXCEPTION '跨租户附加凭据绑定成功';
  EXCEPTION WHEN insufficient_privilege OR foreign_key_violation THEN NULL; END;
  BEGIN
    PERFORM api.transfer_device_owner('qa-device-default',
      (SELECT ownership_version FROM data.devices WHERE (tenant_id,id)=(data.session_tenant(),'qa-device-default')),
      'qa-owner-default','qa-owner-qa-assets-b','跨租户交接验收');
    RAISE EXCEPTION '跨租户负责人绑定成功';
  EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
END $$;
GRANT EXECUTE ON FUNCTION api.batch_device_platforms(text[],text,text) TO assets_test_reader;
UPDATE data.devices SET platform_name='同名选型' WHERE id='qa-device-default';
GRANT EXECUTE ON FUNCTION api.lock_assigned_device_node(text) TO assets_test_reader;
INSERT INTO data.user_resources(user_id,resource_id,node_id) VALUES ('qa-owner-default','node-local','node-local');
SET LOCAL ROLE assets_test_reader;
DO $$ BEGIN
  PERFORM set_config('adms.actor_id','qa-owner-default',true);
  IF NOT api.lock_assigned_device_node('node-local') THEN RAISE EXCEPTION '不能使用已分配节点'; END IF;
  PERFORM set_config('adms.actor_id','qa-owner-qa-assets-b',true);
  IF api.lock_assigned_device_node('node-local') THEN RAISE EXCEPTION '其他用户可使用未分配节点'; END IF;
  PERFORM set_config('adms.actor_id','qa-owner-default',true);
  IF (SELECT count(*) FROM data.user_resources)<>2 OR EXISTS (SELECT FROM data.readable_device_ids) THEN RAISE EXCEPTION '跨租户授权泄露或无查看权限可读设备'; END IF;
  IF (SELECT count(*) FROM data.devices WHERE name='同名设备')<>1 OR
     (SELECT count(*) FROM data.device_groups WHERE is_default AND department_id IN (SELECT department_id FROM data.devices))<>1 THEN RAISE EXCEPTION '行级资产范围错误'; END IF;
  IF (SELECT count(*) FROM data.credential_metadata)<>1 OR (SELECT count(*) FROM data.device_methods)<>1 OR (SELECT count(*) FROM data.device_accounts)<>1 THEN RAISE EXCEPTION '跨租户读取设备账户或连接配置'; END IF;
  PERFORM api.create_device_credential('qa-write','account-template','ssh','password','同名凭据',NULL,'甲',NULL,NULL,0);
  IF api.update_device_credential('qa-cred-qa-assets-b','device-auth','ssh','password','越权',NULL,'乙',false,NULL,false,NULL,1)
     OR api.delete_device_credential('qa-cred-qa-assets-b') THEN RAISE EXCEPTION '跨租户凭据写入成功'; END IF;
  IF NOT api.update_device_credential('qa-write','account-template','ssh','password','同名凭据',NULL,'甲',false,NULL,false,NULL,1)
     OR NOT api.delete_device_credential('qa-write') THEN RAISE EXCEPTION '租户内维护凭据失败'; END IF;
  IF api.batch_device_platforms(ARRAY['同名选型','甲独有'],'describe','批量备注')<>2 THEN RAISE EXCEPTION '批量修改数量错误'; END IF;
  IF (SELECT count(*) FROM data.device_platforms WHERE defaults->>'description'='批量备注')<>2 THEN RAISE EXCEPTION '备注未生效'; END IF;
  BEGIN
    PERFORM api.batch_device_platforms(ARRAY['甲独有','同名选型'],'delete',NULL); RAISE EXCEPTION '允许删除使用中的选型';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  BEGIN
    PERFORM api.batch_device_platforms(ARRAY['Windows','甲独有'],'delete',NULL); RAISE EXCEPTION '允许删除内置选型';
  EXCEPTION WHEN check_violation THEN NULL; END;
  BEGIN
    PERFORM api.batch_device_platforms(ARRAY['甲独有','甲独有'],'delete',NULL); RAISE EXCEPTION '允许重复提交';
  EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  IF NOT EXISTS(SELECT FROM data.device_platforms WHERE name='甲独有') THEN RAISE EXCEPTION '失败的批量删除残留副作用'; END IF;
  IF api.batch_device_platforms(ARRAY['待删除'],'delete',NULL)<>1 THEN RAISE EXCEPTION '合法删除未返回正确数量'; END IF;
  IF EXISTS (SELECT FROM data.device_platforms WHERE name='待删除') THEN RAISE EXCEPTION '删除成功后选型仍存在'; END IF;
  IF api.manage_device_group_v2('delete','乙专用',NULL,NULL,NULL,NULL,NULL,NULL) THEN RAISE EXCEPTION '跨租户删除成功'; END IF;
  IF NOT api.manage_device_group_v2('update','同名分组',NULL,NULL,NULL,'仅甲改动',NULL,NULL) THEN RAISE EXCEPTION '租户内编辑失败'; END IF;
  PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='qa-assets-b'),true);
  BEGIN
    PERFORM api.batch_device_platforms(ARRAY['同名选型','甲独有'],'describe','越权'); RAISE EXCEPTION '接受了跨租户目标';
  EXCEPTION WHEN no_data_found THEN NULL; END;
  IF EXISTS (SELECT FROM data.device_platforms WHERE name='甲独有') OR
     (SELECT defaults->>'description' FROM data.device_platforms WHERE name='同名选型') IS DISTINCT FROM 'qa-assets-b' OR
     EXISTS (SELECT FROM data.platform_accounts WHERE credential_id='qa-cred-default') THEN RAISE EXCEPTION '选型或模板跨租户可见'; END IF;
  IF (SELECT description FROM data.device_groups WHERE name='同名分组') IS DISTINCT FROM 'qa-assets-b' THEN RAISE EXCEPTION '同名分组被其他租户修改'; END IF;
  PERFORM set_config('adms.tenant_id','',true);
  BEGIN
    PERFORM api.batch_device_platforms(ARRAY['同名选型'],'delete',NULL); RAISE EXCEPTION '无上下文可删除选型';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  IF EXISTS (SELECT FROM data.device_platforms) OR EXISTS (SELECT FROM data.device_groups) OR EXISTS (SELECT FROM data.devices)
     OR EXISTS (SELECT FROM data.credential_metadata) OR EXISTS (SELECT FROM data.device_accounts) THEN RAISE EXCEPTION '平台或无上下文读取了资产'; END IF;
END $$;
ROLLBACK;
