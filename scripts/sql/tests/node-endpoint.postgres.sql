-- 仅在 CI 临时数据库验证；覆盖受限 API、更新、唯一性及事务回滚。
BEGIN;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
CREATE ROLE node_test_runtime NOLOGIN;
SELECT set_config('adms.actor_id','node-test-owner',true);
INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES ('node-test-owner','节点验收成员',0,0);
INSERT INTO data.iam_user_groups(id,code,name,path,depth,created_at,updated_at)
  VALUES ('node-test-team','node-test','节点验收部门','/node-test',0,0,0);
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES ('node-test-owner','node-test-team',0);
INSERT INTO data.devices(id,name,type,status) VALUES ('node-test-device','分组验收设备','other','offline');
GRANT USAGE ON SCHEMA data, api, audit TO node_test_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO node_test_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO node_test_runtime;
SET LOCAL ROLE node_test_runtime;
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM data.nodes WHERE id='node-local' AND type='physical') THEN
    RAISE EXCEPTION '缺少本地物理节点'; END IF;
  IF NOT EXISTS (SELECT FROM data.devices d JOIN data.device_groups g
      ON (g.tenant_id,g.department_id,g.name)=(d.tenant_id,d.department_id,d.group_name)
      WHERE d.id='node-test-device' AND g.is_default) THEN
    RAISE EXCEPTION '设备登记后未关联本部门默认分组'; END IF;
  IF NOT api.manage_device_group('create','实验室',NULL) OR api.manage_device_group('delete','DEFAULT.node-test-team',NULL) THEN
    RAISE EXCEPTION '分组创建或默认分组保护失败'; END IF;
  IF NOT api.manage_device_group_v2('update','实验室',NULL,NULL,true,'机房',ARRAY['10.0.0.0/8'],NULL)
    OR api.manage_device_group_v2('delete','DEFAULT.node-test-team',NULL,NULL,NULL,NULL,NULL,NULL)
    OR api.manage_device_group_v2('update','DEFAULT.node-test-team','改名',NULL,NULL,NULL,NULL,NULL)
    OR NOT api.manage_device_group_v2('update','DEFAULT.node-test-team',NULL,NULL,NULL,'默认组备注',NULL,NULL) THEN
    RAISE EXCEPTION '分组属性更新或默认分组保护失败'; END IF;
  PERFORM api.manage_device_group_v2('update','实验室',NULL,NULL,NULL,NULL,ARRAY['::/0'],ARRAY['192.0.2.0/24']);
  IF NOT EXISTS (SELECT 1 FROM data.device_groups WHERE name='实验室' AND auto_assign AND description='机房'
    AND cardinality(cidrs)=2 AND cidrs @> ARRAY['::/0','10.0.0.0/8']) THEN RAISE EXCEPTION '增量编辑覆盖未填写属性'; END IF;
END $$;
DO $$ BEGIN
  IF api.delete_node('node-local') THEN RAISE EXCEPTION '删除了本地节点'; END IF;
  PERFORM api.update_node('node-local','被改名','virtual','192.0.2.10',785,'位置验收','不可写',false,NULL);
  IF NOT EXISTS (SELECT FROM data.nodes WHERE id='node-local' AND name='本地节点' AND type='physical'
      AND location='位置验收' AND host='localhost' AND port=784 AND description IS DISTINCT FROM '不可写') THEN
    RAISE EXCEPTION '本地节点未限制为仅位置可编辑'; END IF;
END $$;
SELECT api.create_node('node-test-a','虚拟节点甲','virtual','offline','255.255.255.255',784,NULL,NULL,FALSE,NULL);
SELECT api.create_node('node-test-b','虚拟节点乙','virtual','offline','255.255.255.255',784,NULL,NULL,FALSE,NULL);
SELECT api.update_node('node-test-b','虚拟节点乙修改','virtual','255.255.255.255',784,NULL,NULL,FALSE,NULL);
SELECT api.create_node('node-test-c','物理节点甲','physical','offline','192.0.2.10',784,NULL,NULL,FALSE,NULL);
SELECT api.create_node('node-test-d','其他虚拟节点甲','virtual','offline','192.0.2.11',784,NULL,NULL,FALSE,NULL);
SELECT api.create_node('node-test-e','其他端口虚拟节点甲','virtual','offline','255.255.255.255',785,NULL,NULL,FALSE,NULL);
SELECT api.create_node('node-test-f','占位地址物理节点甲','physical','offline','255.255.255.255',784,NULL,NULL,FALSE,NULL);
DO $$
BEGIN
  IF (SELECT count(*) FROM data.nodes WHERE id IN ('node-test-a','node-test-b')
      AND type='virtual' AND host='255.255.255.255' AND port=784) <> 2 THEN
    RAISE EXCEPTION '多个虚拟节点未成功保存';
  END IF;
  BEGIN
    PERFORM api.create_node('node-test-name','虚拟节点甲','virtual','offline','255.255.255.255',784,NULL,NULL,FALSE,NULL);
    RAISE EXCEPTION '名称唯一性未生效';
  EXCEPTION WHEN unique_violation THEN NULL; END;
  BEGIN
    PERFORM api.create_node('node-test-physical','物理节点乙','backup','offline','192.0.2.10',784,NULL,NULL,FALSE,NULL);
    RAISE EXCEPTION '真实地址唯一性未生效';
  EXCEPTION WHEN unique_violation THEN NULL; END;
  BEGIN
    PERFORM api.create_node('node-test-other','其他虚拟节点乙','virtual','offline','192.0.2.11',784,NULL,NULL,FALSE,NULL);
    RAISE EXCEPTION '非占位地址唯一性未生效';
  EXCEPTION WHEN unique_violation THEN NULL; END;
  BEGIN
    PERFORM api.create_node('node-test-port','其他端口虚拟节点乙','virtual','offline','255.255.255.255',785,NULL,NULL,FALSE,NULL);
    RAISE EXCEPTION '非占位端口唯一性未生效';
  EXCEPTION WHEN unique_violation THEN NULL; END;
  BEGIN
    PERFORM api.create_node('node-test-type','占位地址物理节点乙','physical','offline','255.255.255.255',784,NULL,NULL,FALSE,NULL);
    RAISE EXCEPTION '非虚拟类型唯一性未生效';
  EXCEPTION WHEN unique_violation THEN NULL; END;
  BEGIN
    PERFORM api.update_node('node-test-d','其他虚拟节点甲','virtual','192.0.2.10',784,NULL,NULL,FALSE,NULL);
    RAISE EXCEPTION '更新地址唯一性未生效';
  EXCEPTION WHEN unique_violation THEN NULL; END;
  PERFORM api.create_node('node-test-relayed','中继引用测试','physical','offline','192.0.2.15',784,NULL,NULL,true,'node-test-c');
  BEGIN
    PERFORM api.delete_node('node-test-c');
    RAISE EXCEPTION '仍在使用的中继节点被删除';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
END;
$$;
ROLLBACK;
