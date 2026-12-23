-- 远端 CI 将仓储的实际查询传入函数体，用同一份 SQL 覆盖筛选、总数与分页。
BEGIN;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
SET LOCAL search_path = data, api, audit, pg_catalog;
CREATE FUNCTION pg_temp.device_page(TEXT, TEXT, TEXT, TEXT, TEXT, BIGINT, BIGINT, BIGINT)
RETURNS TABLE(total BIGINT, items TEXT) LANGUAGE SQL AS :'inventory_sql';

INSERT INTO data.device_platforms(name, defaults) VALUES ('分页平台', '{}'::jsonb);
INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES
    ('inventory-creator','登记人',0,0),('inventory-reader','资产查看者',0,0),('inventory-owner','设备负责人',0,0);
INSERT INTO data.iam_user_groups(id,code,name,path,depth,created_at,updated_at) VALUES ('inventory-team','inv','资产组','/inv',0,0,0);
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES
    ('inventory-creator','inventory-team',0),('inventory-reader','inventory-team',0),('inventory-owner','inventory-team',0);
SELECT set_config('adms.actor_id','inventory-creator',true);
UPDATE data.tenants SET self_grants_enabled=true WHERE id=data.session_tenant();
INSERT INTO devices (id, name, type, status, status_source, status_reason, status_checked_at, node_name, node_location)
VALUES
  ('page-a', 'A Inventory', '分页平台', 'online', 'tcp', 'tcp_connected', 3000, '节点甲', '北京机房'),
  ('page-b', 'B Inventory', '分页平台', 'online', 'tcp', 'tcp_connected', 1000, '上海备用机房', NULL);

INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at) VALUES ('inventory-role','设备查看','inv','inventory-team',0,0);
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES ('inventory-reader','inventory-role','inventory-team',0);
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES ('inventory-role','feature.my-assets.device-management.view',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES ('inventory-role','GET:/api/v1/my-assets/devices',0);
INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at)
    VALUES ('inventory-transfer','设备交接','inventory-transfer','inventory-team',0,0);
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at)
    VALUES ('inventory-creator','inventory-transfer','inventory-team',0);
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
    VALUES ('inventory-transfer','feature.my-assets.device-management.manage',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
    VALUES ('inventory-transfer','POST:/api/v1/my-assets/devices/{id}/transfer',0);
SELECT set_config('adms.actor_id','inventory-reader',true);
\ir credential-manager.inc.sql
SELECT pg_temp.credential_manager('inventory-reader');
SELECT api.replace_iam_user_resources('inventory-reader',ARRAY['page-a','page-b']);

DO $$
DECLARE
  result RECORD;
  revision bigint;
  layout_version bigint;
BEGIN
  IF NOT EXISTS (SELECT FROM device_platforms WHERE name='Windows' AND defaults->>'protocol'='rdp'
        AND defaults #> '{layout,methods}' @> '[{"protocol":"rdp","port":3389}]'::jsonb)
    OR NOT EXISTS (SELECT FROM device_platforms WHERE name='Linux' AND defaults->>'protocol'='ssh'
        AND defaults #> '{layout,methods}' @> '[{"protocol":"ssh","port":22}]'::jsonb) THEN
    RAISE EXCEPTION '缺少内置平台或默认端口错误'; END IF;
  PERFORM api.create_device_credential('page-template','account-template','ssh','password','测试模板',NULL,'operator','encrypted-test',NULL,1000::bigint);
  PERFORM api.write_device_platform('引用测试','{"layout":{"accounts":["page-template"]}}','{}','create');
  BEGIN
    DELETE FROM device_credentials WHERE id='page-template';
    RAISE EXCEPTION '允许删除平台使用中的模板';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  PERFORM api.set_device_layout('page-a','分页平台','{"methods":[{"protocol":"ssh","port":66},{"protocol":"vnc","port":1024}],"accounts":[]}');
  SELECT v.revision INTO STRICT layout_version FROM data.device_layout_versions v WHERE device_id='page-a';
  UPDATE data.device_methods SET port=67 WHERE device_id='page-a' AND protocol='ssh';
  ASSERT (SELECT v.revision=layout_version+1 FROM data.device_layout_versions v WHERE device_id='page-a');
  ASSERT NOT EXISTS (SELECT FROM data.device_layout_versions WHERE device_id='page-b');
  IF api.device_layout('page-a') #>> '{methods,1,port}' IS DISTINCT FROM '1024' THEN
    RAISE EXCEPTION '没有保留自定义端口和顺序'; END IF;
  BEGIN
    PERFORM api.write_device_platform('分页平台',NULL,'{}','delete');
    RAISE EXCEPTION '删除了在用平台';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  PERFORM set_config('adms.actor_id','inventory-creator',true);
  SELECT ownership_version INTO STRICT revision FROM data.devices WHERE (tenant_id,id)=(data.session_tenant(),'page-a');
  BEGIN
    PERFORM api.transfer_device_owner('page-a',revision,'inventory-creator','no-such-owner','校验目标成员');
    RAISE EXCEPTION '设备引用了不存在的负责人';
  EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  IF api.transfer_device_owner('page-a',revision,'inventory-creator','inventory-owner','设备负责人交接') IS DISTINCT FROM revision+1 THEN
    RAISE EXCEPTION '负责人转移未推进归属版本';
  END IF;
  PERFORM set_config('adms.actor_id','inventory-reader',true);
  SELECT * INTO result FROM pg_temp.device_page('A Inventory', '', '', '', '{"tcp":true}', 2000, 0, 50);
  ASSERT (result.items::jsonb #>> '{0,layout_revision}')::bigint=layout_version+1;
  ASSERT (result.items::jsonb #>> '{0,object_uuid}')::uuid=(SELECT object_uuid FROM devices WHERE id='page-a');
  IF result.items::jsonb #>> '{0,owner_id}' IS DISTINCT FROM 'inventory-owner' THEN
    RAISE EXCEPTION '设备负责人未随设备分页返回';
  END IF;
  IF result.items::jsonb #>> '{0,department_id}' IS DISTINCT FROM 'inventory-team' THEN
    RAISE EXCEPTION '设备所属部门未随设备分页返回';
  END IF;
  UPDATE iam_users SET status=false WHERE id='inventory-owner';
  IF NOT EXISTS (SELECT FROM devices WHERE id='page-a' AND owner_id IS NULL AND ownership_state='ORPHANED') THEN
    RAISE EXCEPTION '负责人失效后应保留待认领设备';
  END IF;
  IF NOT api.manage_device_group('create','机房甲',NULL) THEN RAISE EXCEPTION '分组创建失败'; END IF;
  PERFORM api.assign_device_group('page-a','机房甲');
  PERFORM api.manage_device_group('rename','机房甲','机房乙');
  IF (SELECT group_name FROM devices WHERE id='page-a') IS DISTINCT FROM '机房乙'
    OR (SELECT group_name FROM devices WHERE id='page-b') IS DISTINCT FROM '默认分组' THEN
    RAISE EXCEPTION '设备分组级联或默认归属错误'; END IF;
  BEGIN
    PERFORM api.manage_device_group('delete','机房乙',NULL);
    RAISE EXCEPTION '允许删除有设备的分组';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  SELECT * INTO result FROM pg_temp.device_page('分页平台', '', '分页平台', '', '{"tcp":true}', 2000, 1, 1);
  IF result.total <> 2 OR result.items::jsonb #>> '{0,id}' IS DISTINCT FROM 'page-b'
     OR result.items::jsonb #>> '{0,status_reason}' IS DISTINCT FROM 'observation_stale' THEN
    RAISE EXCEPTION '资产类型名称、分页排序或观测过期处理异常';
  END IF;
  SELECT * INTO result FROM pg_temp.device_page('inventory', '北京', '', 'online', '{"tcp":true}', 2000, 0, 50);
  IF result.total <> 1 OR result.items::jsonb #>> '{0,id}' IS DISTINCT FROM 'page-a' THEN
    RAISE EXCEPTION '关键词、部分位置和有效状态组合筛选异常';
  END IF;
  SELECT * INTO result FROM pg_temp.device_page('', '上海备用', '分页平台', 'unknown', '{"tcp":false}', 2000, 0, 50);
  IF result.total <> 1 OR result.items::jsonb #>> '{0,status_reason}' IS DISTINCT FROM 'policy_disabled' THEN
    RAISE EXCEPTION '节点名称回退或禁用协议状态筛选异常';
  END IF;
  SELECT * INTO result FROM pg_temp.device_page('', '', '分页平台', '', '{"tcp":true}', 2000, 2, 1);
  IF result.total <> 2 OR result.items::jsonb <> '[]'::jsonb THEN
    RAISE EXCEPTION '末页后应返回总数和空数组';
  END IF;
  PERFORM api.replace_iam_user_resources('inventory-reader',ARRAY['page-a']);
  SELECT * INTO result FROM pg_temp.device_page('inventory','','','', '{}',0,0,50);
  IF result.total<>1 OR jsonb_array_length(result.items::jsonb)<>1 OR result.items::jsonb #>> '{0,id}' IS DISTINCT FROM 'page-a' THEN
    RAISE EXCEPTION '撤销资源授权后列表或总数仍包含未授权设备'; END IF;
  SELECT * INTO result FROM pg_temp.device_page('B Inventory','','','', '{}',0,0,50);
  IF result.total<>0 OR result.items::jsonb<>'[]'::jsonb THEN RAISE EXCEPTION '搜索命中无权设备'; END IF;
  PERFORM api.create_node('page-node','节点勾选','virtual','offline','255.255.255.255',784,NULL,NULL,FALSE,NULL);
  BEGIN
    PERFORM api.replace_iam_user_resources('inventory-reader',ARRAY['page-node','page-b']);
    RAISE EXCEPTION '没有本租户设备的节点被授权';
  EXCEPTION WHEN invalid_parameter_value THEN
    IF SQLERRM <> 'invalid_resource_assignment' THEN RAISE; END IF;
  END;
  SELECT * INTO result FROM pg_temp.device_page('inventory','','','', '{}',0,0,50);
  IF result.total<>1 OR result.items::jsonb #>> '{0,id}' IS DISTINCT FROM 'page-a' THEN
    RAISE EXCEPTION '失败的替换改变了原授权'; END IF;
  UPDATE data.devices SET node_id='page-node' WHERE id IN ('page-a','page-b');
  PERFORM api.replace_iam_user_resources('inventory-reader',ARRAY['page-node','page-a']);
  BEGIN
    PERFORM api.delete_node('page-node');
    RAISE EXCEPTION '删除已分配的节点会隐式撤销授权';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  SELECT * INTO result FROM pg_temp.device_page('inventory','','','', '{}',0,0,50);
  IF result.total<>1 OR result.items::jsonb #>> '{0,id}' IS DISTINCT FROM 'page-a' THEN RAISE EXCEPTION '节点勾选隐式授予设备访问'; END IF;
  DELETE FROM data.tenant_package_features WHERE package_id=(SELECT package_id FROM data.tenants WHERE code='default')
    AND feature_key='feature.my-assets.device-management.view';
  SELECT * INTO result FROM pg_temp.device_page('inventory','','','', '{}',0,0,50);
  IF result.total<>0 THEN RAISE EXCEPTION '套餐撤权未生效'; END IF;
END;
$$;
ROLLBACK;
