-- 使用独占租户，覆盖列表裁剪与写入入口，不向现有租户写入验收数据。
BEGIN;
INSERT INTO data.tenants(code,name,package_id)
    SELECT 'visibility-qa','资产范围验收',package_id FROM data.tenants WHERE code='default';
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='visibility-qa'),true);
SELECT set_config('adms.actor_id','v-reader',true);
INSERT INTO data.iam_user_groups(id,name,code,parent_id,path,depth,created_at,updated_at) VALUES
    ('v-root','根部门','v-root',NULL,'/v-root',0,0,0),
    ('v-home','本部门','v-home','v-root','/v-root/v-home',1,0,0),
    ('v-child','子部门','v-child','v-home','/v-root/v-home/v-child',2,0,0),
    ('v-peer','平级部门','v-peer','v-root','/v-root/v-peer',1,0,0);
INSERT INTO data.iam_users(id,username,created_at,updated_at)
    SELECT 'v-'||code,'v_'||code,0,0 FROM unnest(ARRAY['reader','other','childuser','peeruser']) code;
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES
    ('v-reader','v-home',0),('v-other','v-home',0),('v-childuser','v-child',0),('v-peeruser','v-peer',0);
INSERT INTO data.devices(id,name,type,status,protocol) VALUES ('v-own','本人设备','server','offline','ssh');
SELECT set_config('adms.actor_id','v-other',true);
INSERT INTO data.devices(id,name,type,status,protocol) VALUES ('v-same','同级设备','server','offline','ssh');
SELECT set_config('adms.actor_id','v-childuser',true);
INSERT INTO data.devices(id,name,type,status,protocol) VALUES ('v-sub','下级设备','server','offline','ssh');
SELECT set_config('adms.actor_id','v-peeruser',true);
INSERT INTO data.devices(id,name,type,status,protocol) VALUES ('v-out','旁支设备','server','offline','ssh');
SELECT set_config('adms.actor_id','v-reader',true);
DO $$ BEGIN
    IF EXISTS(SELECT FROM data.readable_device_ids) OR api.lock_assigned_device_edit('v-own') THEN
        RAISE EXCEPTION '所有权越过了角色功能点'; END IF;
END $$;
INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at) VALUES
    ('v-role','资产管理员','v-role','v-home',0,0);
INSERT INTO data.iam_user_role_bindings(user_id,group_id,role_id,created_at) VALUES ('v-reader','v-home','v-role',0);
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES
    ('v-role','feature.my-assets.device-management.view',0),('v-role','feature.my-assets.device-management.manage',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES
    ('v-role','GET:/api/v1/my-assets/devices',0),('v-role','PUT:/api/v1/my-assets/devices/{id}',0);
INSERT INTO data.user_resources(user_id,resource_id,device_id) VALUES ('v-reader','v-out','v-out');
DO $$ BEGIN
    IF (SELECT array_agg(device_id::text ORDER BY device_id) FROM data.readable_device_ids)
        IS DISTINCT FROM ARRAY['v-own'] THEN RAISE EXCEPTION 'SELF 默认纳入了他人资产'; END IF;
END $$;
INSERT INTO data.iam_roles(id,name,code,group_id,system_builtin,created_at,updated_at) VALUES
    ('v-admin','验收管理员','tenant.admin','v-home',true,0,0),
    ('v-owner','验收所有者','tenant.owner','v-peer',true,0,0);
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES
    ('v-other','v-admin','v-home',0),('v-peeruser','v-owner','v-peer',0);
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES
    ('v-role','asset.self-grants.configure',0),('v-admin','asset.self-grants.configure',0),('v-owner','asset.self-grants.configure',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
    SELECT role_id,api_code,0 FROM unnest(ARRAY['v-role','v-admin','v-owner']) role_id
    CROSS JOIN unnest(ARRAY['GET:/api/v1/my-assets/self-grant-policy','PUT:/api/v1/my-assets/self-grant-policy']) api_code;
DO $$ BEGIN
    BEGIN
        PERFORM api.set_self_grant_policy(false,true);
        RAISE EXCEPTION '普通角色获得配置功能后能修改租户策略';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT api.set_audit_context('v-other','policy-enable',NULL,NULL);
DO $$ BEGIN
    IF api.read_self_grant_policy() OR NOT api.set_self_grant_policy(false,true) THEN
        RAISE EXCEPTION '租户策略未默认关闭或启用失败'; END IF;
    BEGIN
        PERFORM api.set_self_grant_policy(false,false);
        RAISE EXCEPTION '旧表单可覆盖新的租户策略';
    EXCEPTION WHEN serialization_failure THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id','v-reader',true);
DO $$ BEGIN
    IF NOT EXISTS(SELECT FROM data.readable_device_ids WHERE device_id='v-out')
       OR api.lock_assigned_device_edit('v-out') THEN RAISE EXCEPTION '单资产授权未正确限制动作'; END IF;
END $$;
SELECT api.set_audit_context('v-peeruser','policy-disable',NULL,NULL);
SELECT api.set_self_grant_policy(true,false);
SELECT set_config('adms.actor_id','v-reader',true);
DO $$ BEGIN
    IF EXISTS(SELECT FROM data.readable_device_ids WHERE device_id='v-out') THEN
        RAISE EXCEPTION '关闭后仍能访问普通授权的设备'; END IF;
    IF (SELECT count(*) FROM audit.audit_event WHERE action='asset.self_grants.changed'
        AND actor_tenant_id=data.session_tenant()
        AND (request_id,actor_id,detail->>'enabled') IN (('policy-enable','v-other','true'),('policy-disable','v-peeruser','false')))<>2 THEN
        RAISE EXCEPTION '租户策略缺少启停审计'; END IF;
END $$;
SELECT set_config('adms.actor_id','v-other',true);
INSERT INTO data.iam_role_api_overrides(role_id,api_code,override_mode,created_at)
    VALUES('v-admin','PUT:/api/v1/my-assets/self-grant-policy','deny',0);
DO $$ BEGIN
    BEGIN
        PERFORM api.set_self_grant_policy(false,true);
        RAISE EXCEPTION '显式接口拒绝未阻止租户管理员修改策略';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
DELETE FROM data.iam_role_api_overrides WHERE role_id='v-admin';
SELECT api.set_self_grant_policy(false,true);
DELETE FROM data.iam_user_role_bindings WHERE role_id='v-admin' AND user_id='v-other';
SELECT set_config('adms.actor_id','v-reader',true);
DELETE FROM data.user_resources WHERE user_id='v-reader';
UPDATE data.iam_roles SET data_scope=3 WHERE id='v-role';
DO $$ BEGIN
    IF (SELECT array_agg(device_id::text ORDER BY device_id) FROM data.readable_device_ids)
        IS DISTINCT FROM ARRAY['v-own','v-same'] THEN RAISE EXCEPTION '本部门读范围不正确'; END IF;
END $$;
UPDATE data.iam_roles SET data_scope=2 WHERE id='v-role';
DO $$ DECLARE root_group text;
BEGIN
    IF NOT api.manage_device_group_v3('create','机房 Rack',NULL,NULL,false,NULL,NULL,NULL,'v-home',NULL)
       OR NOT api.manage_device_group_v3('create','机房 Rack',NULL,NULL,false,NULL,NULL,NULL,'v-child',NULL)
       OR api.manage_device_group_v3('create','机房 Rack',NULL,NULL,false,NULL,NULL,NULL,'v-peer',NULL) THEN
        RAISE EXCEPTION '跨部门同名或部门范围校验错误'; END IF;
    SELECT group_id INTO STRICT root_group FROM data.device_groups WHERE name='机房 Rack' AND department_id='v-home';
    BEGIN
        PERFORM api.manage_device_group_v3('create','Rack B',NULL,NULL,false,NULL,NULL,NULL,'v-child',root_group);
        RAISE EXCEPTION '跨部门继承分组成功';
    EXCEPTION WHEN foreign_key_violation THEN NULL; END;
END $$;
DO $$ BEGIN
    IF (SELECT array_agg(device_id::text ORDER BY device_id) FROM data.readable_device_ids)
        IS DISTINCT FROM ARRAY['v-own','v-same','v-sub'] THEN RAISE EXCEPTION '子树读范围不正确'; END IF;
END $$;
INSERT INTO data.device_access_rules(user_id,device_id,action,effect) VALUES ('v-reader','v-own','read','deny');
DO $$ BEGIN
    IF EXISTS(SELECT FROM data.readable_device_ids WHERE device_id='v-own')
       OR NOT api.lock_assigned_device_edit('v-own') THEN RAISE EXCEPTION '拒绝未覆盖创建者或影响了无关动作'; END IF;
END $$;
UPDATE data.iam_roles SET data_scope=4 WHERE id='v-role';
INSERT INTO data.asset_co_owners(tenant_id,device_id,user_id)
    VALUES(data.session_tenant(),'v-same','v-reader');
DO $$ BEGIN
    IF NOT api.lock_assigned_device_edit('v-same') THEN RAISE EXCEPTION '协管角色未获得目标数据范围'; END IF;
END $$;
INSERT INTO data.device_access_rules(user_id,department_id,action,effect) VALUES ('v-reader','v-home','manage','deny');
DO $$ BEGIN
    IF api.lock_assigned_device_edit('v-same') THEN RAISE EXCEPTION '部门拒绝未覆盖协管'; END IF;
END $$;
INSERT INTO data.device_groups(department_id,name) VALUES('v-peer','v-parent');
INSERT INTO data.device_groups(department_id,name,parent_group_id) SELECT 'v-peer','v-branch',group_id FROM data.device_groups WHERE name='v-parent';
UPDATE data.devices SET group_name='v-branch' WHERE id='v-out';
INSERT INTO data.device_groups(department_id,name) VALUES('v-home','v-branch');
DO $$ DECLARE prior text; BEGIN
    SELECT group_id INTO prior FROM data.devices WHERE id='v-out';
    UPDATE data.device_groups SET name='生产区 Production' WHERE group_id=prior;
    IF NOT EXISTS (SELECT FROM data.devices WHERE id='v-out' AND group_id=prior AND group_name='生产区 Production') THEN
        RAISE EXCEPTION '分组改名改变设备归属或名称未同步'; END IF;
END $$;
INSERT INTO data.device_access_rules(user_id,group_id,action,effect) SELECT 'v-reader',group_id,'read','allow' FROM data.device_groups WHERE name='v-parent';
DO $$ BEGIN
    IF NOT EXISTS(SELECT FROM data.readable_device_ids WHERE device_id='v-out') OR api.lock_assigned_device_edit('v-out') THEN
        RAISE EXCEPTION '父组读授权未继承或越权到写操作'; END IF;
END $$;
INSERT INTO data.device_access_rules(user_id,group_id,action,effect) SELECT 'v-reader',group_id,'read','deny' FROM data.device_groups WHERE name='生产区 Production';
DO $$ BEGIN
    IF EXISTS(SELECT FROM data.readable_device_ids WHERE device_id='v-out') THEN RAISE EXCEPTION '子组拒绝未覆盖父组允许'; END IF;
END $$;
UPDATE data.iam_roles SET data_scope=2 WHERE id='v-role';
UPDATE data.iam_user_groups SET status=false WHERE id='v-child';
DO $$ BEGIN
    IF NOT EXISTS(SELECT FROM data.readable_device_ids WHERE device_id='v-sub')
        OR EXISTS(SELECT FROM data.current_device_scope WHERE device_id='v-sub' AND action IN ('manage','connect')) THEN
        RAISE EXCEPTION '冻结子树读取或连接限制异常'; END IF;
END $$;
DO $$ BEGIN
    BEGIN
        PERFORM api.change_asset_access_rule('device','v-own','v-other','read','allow',false,'成员无委派功能');
        RAISE EXCEPTION '普通成员可授予资产访问权';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES ('v-reader','v-admin','v-home',0);
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
    VALUES('v-admin','asset.grant.manage',0),('v-admin','asset.deny.manage',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
    VALUES('v-admin','PUT:/api/v1/my-assets/grants',0),('v-admin','PUT:/api/v1/my-assets/denials',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
    VALUES('v-role','POST:/api/v1/my-assets/devices/{id}/creator-grant/revoke',0);
SELECT set_config('adms.actor_id','v-other',true);
INSERT INTO data.devices(id,name,type,status,owner_id) VALUES('v-gift','代为登记','server','online','v-reader');
DO $$ BEGIN
    IF NOT EXISTS(SELECT FROM data.current_device_scope WHERE device_id='v-gift' AND action='connect')
       OR EXISTS(SELECT FROM data.current_device_scope WHERE device_id='v-gift' AND action='manage') THEN
       RAISE EXCEPTION '代建者访问或管理范围错误'; END IF;
END $$;
SELECT set_config('adms.actor_id','v-reader',true);
DO $$ BEGIN
    BEGIN PERFORM api.revoke_device_creator_grant('v-gift','部门拒绝期间撤权');
        RAISE EXCEPTION '负责人越过部门拒绝撤销了代建者授权';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
DELETE FROM data.device_access_rules WHERE tenant_id=data.session_tenant() AND user_id='v-reader'
    AND department_id='v-home' AND action='manage' AND effect='deny';
SELECT api.revoke_device_creator_grant('v-gift','负责人收回代建者授权');
SELECT set_config('adms.actor_id','v-other',true);
DO $$ BEGIN
    IF EXISTS(SELECT FROM data.current_device_scope WHERE device_id='v-gift') THEN
        RAISE EXCEPTION '代建者授权撤销后仍保留对象权'; END IF;
END $$;
SELECT set_config('adms.actor_id','v-reader',true);
DO $$ DECLARE prior bigint;
BEGIN
    SELECT ownership_version INTO STRICT prior FROM data.devices WHERE id='v-own';
    IF NOT api.change_asset_access_rule('device','v-own','v-other','read','allow',false,'协作只读')
        OR api.change_asset_access_rule('device','v-own','v-other','read','allow',false,'重复保存') THEN
        RAISE EXCEPTION '允许规则写入或幂等处理错误'; END IF;
    IF (SELECT ownership_version FROM data.devices WHERE id='v-own')<>prior+1 THEN RAISE EXCEPTION '授权未推进设备版本'; END IF;
    PERFORM api.change_asset_access_rule('group',(SELECT group_id FROM data.device_groups WHERE name='v-parent'),'v-other','connect','deny',false,'临时禁连');
    BEGIN
        PERFORM api.change_asset_access_rule('group',(SELECT group_id FROM data.device_groups WHERE name='v-parent'),'v-other','connect','deny',true,'管理员撤销');
        RAISE EXCEPTION '管理员可以撤销 owner 专属的拒绝规则';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
DO $$ BEGIN
    IF EXISTS(SELECT FROM data.readable_device_ids) OR api.lock_assigned_device_edit('v-own') THEN
        RAISE EXCEPTION '租户边界泄漏'; END IF;
    BEGIN
        PERFORM api.read_self_grant_policy();
        RAISE EXCEPTION '管理员在其他租户可读取策略';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK;
