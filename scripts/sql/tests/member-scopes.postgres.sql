-- 隔离库与现有套餐目录；事务结束后撤销所有验收数据。
BEGIN;
INSERT INTO data.tenants(code,name,package_id) SELECT 'scope-qa','成员范围验收',package_id FROM data.tenants WHERE code='default';
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='scope-qa'),true);
SELECT set_config('adms.actor_id','scope-member',true);
INSERT INTO data.iam_user_groups(id,name,code,parent_id,path,depth,created_at,updated_at) VALUES
    ('scope-root','根','root',NULL,'/root',0,0,0),
    ('scope-home','主管部门','home','scope-root','/root/home',1,0,0),
    ('scope-leaf','下级','leaf','scope-home','/root/home/leaf',2,0,0),
    ('scope-peer','平级','peer','scope-root','/root/peer',1,0,0);
INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES('scope-member','范围验收用户',0,0);
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES('scope-member','scope-home',0);
INSERT INTO data.iam_roles(id,name,code,group_id,system_builtin,data_scope,created_at,updated_at) VALUES
    ('scope-operator','组织读取','scope-operator','scope-home',false,1,0,0),
    ('scope-deny','另一角色','scope-deny','scope-home',false,4,0,0);
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES
    ('scope-member','scope-operator','scope-home',0),('scope-member','scope-deny','scope-home',0);
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES
    ('scope-operator','feature.usage-management.department-management.view',0),
    ('scope-operator','feature.usage-management.department-management.update',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES
    ('scope-operator','GET:/api/v1/usage/user-groups/tree',0),
    ('scope-operator','PATCH:/api/v1/usage/user-groups/{id}/properties',0);
DO $$ BEGIN
    IF (SELECT effective_scope FROM data.member_effective_scopes) IS DISTINCT FROM 'SELF'
       OR NOT EXISTS (SELECT FROM data.role_department_scopes WHERE id='scope-peer') THEN RAISE EXCEPTION '租户范围的角色未覆盖同租户部门'; END IF;
    BEGIN
        INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES ('scope-member','scope-peer',0);
        RAISE EXCEPTION '允许同时挂靠两个部门';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    BEGIN
        INSERT INTO data.iam_user_group_members(user_id,group_id,primary_group,created_at) VALUES ('scope-member','scope-peer',false,0);
        RAISE EXCEPTION '普通租户成员保留了第二部门';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        DELETE FROM data.iam_user_group_members WHERE user_id='scope-member';
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION '普通租户成员可以没有部门';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE data.iam_users SET default_scope='ALL' WHERE id='scope-member';
        RAISE EXCEPTION '允许显式选择全部范围';
    EXCEPTION WHEN check_violation THEN NULL; END;
END $$;
SAVEPOINT independent_scopes;
UPDATE data.iam_roles SET data_scope=3,group_id='scope-leaf' WHERE id='scope-deny';
UPDATE data.iam_role_feature_grants SET role_id='scope-deny' WHERE role_id='scope-operator' AND feature_key LIKE '%.update';
UPDATE data.iam_role_effective_api_grants SET role_id='scope-deny' WHERE role_id='scope-operator' AND api_code LIKE 'PATCH:%';
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM data.role_department_scopes WHERE id='scope-peer' AND api_code LIKE 'GET:%')
       OR NOT EXISTS (SELECT FROM data.role_department_scopes WHERE id='scope-leaf' AND api_code LIKE 'PATCH:%')
       OR EXISTS (SELECT FROM data.role_department_scopes WHERE id<>'scope-leaf' AND api_code LIKE 'PATCH:%') THEN
        RAISE EXCEPTION '查看范围扩大了其他角色的修改权限或错误使用用户主部门';
    END IF;
END $$;
ROLLBACK TO independent_scopes;
INSERT INTO data.iam_invitation_codes(id,code_hash,name,target_group_id,status,created_by_user_id,created_by_group_id,created_at)
    VALUES ('scope-invite','scope-invite-hash','默认邀请','scope-home','active','scope-member','scope-home',0);
INSERT INTO data.iam_users(id,username,invitation_code_id,created_at,updated_at)
    VALUES ('scope-invited','默认邀请账号','scope-invite',0,0);
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES ('scope-invited','scope-home',0);
UPDATE data.iam_invitation_codes SET default_scope='DEPT' WHERE id='scope-invite';
INSERT INTO data.iam_users(id,username,invitation_code_id,created_at,updated_at)
    VALUES ('scope-invited-dept','部门邀请账号','scope-invite',0,0);
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES ('scope-invited-dept','scope-home',0);
DO $$ BEGIN
    IF (SELECT default_scope FROM data.iam_users WHERE id='scope-invited') IS DISTINCT FROM 'SELF'
       OR (SELECT default_scope FROM data.iam_users WHERE id='scope-invited-dept') IS DISTINCT FROM 'DEPT' THEN
        RAISE EXCEPTION '修改邀请影响了既有成员或新成员未继承最新范围';
    END IF;
END $$;
UPDATE data.iam_users SET default_scope='DEPT_SUBTREE' WHERE id='scope-member';
INSERT INTO data.iam_role_api_overrides(role_id,api_code,override_mode,created_at) VALUES
    ('scope-deny','GET:/api/v1/usage/user-groups/tree','deny',0);
DO $$ BEGIN
    IF EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id='scope-member' AND api_code='GET:/api/v1/usage/user-groups/tree')
       OR EXISTS (SELECT FROM data.role_department_scopes WHERE api_code='GET:/api/v1/usage/user-groups/tree')
       OR NOT EXISTS (SELECT FROM data.role_department_scopes WHERE id='scope-leaf' AND api_code LIKE 'PATCH:%') THEN
        RAISE EXCEPTION '跨角色拒绝未生效或错误扩大到其他动作';
    END IF;
END $$;
DELETE FROM data.iam_role_api_overrides WHERE role_id='scope-deny';
INSERT INTO data.iam_roles(id,name,code,group_id,system_builtin,created_at,updated_at) VALUES
    ('scope-admin','租户管理','tenant.admin','scope-home',true,0,0);
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES ('scope-member','scope-admin','scope-home',0);
DO $$ BEGIN
    IF (SELECT effective_scope FROM data.member_effective_scopes) IS DISTINCT FROM 'ALL'
       OR NOT EXISTS (SELECT FROM data.role_department_scopes WHERE id='scope-peer' AND api_code LIKE 'GET:%') THEN
        RAISE EXCEPTION '有效内置角色未授予本租户范围';
    END IF;
END $$;
UPDATE data.iam_roles SET status=false WHERE id='scope-admin';
UPDATE data.iam_user_groups SET hidden=true WHERE id='scope-root';
DO $$ BEGIN
    IF EXISTS (SELECT FROM data.role_department_scopes) THEN RAISE EXCEPTION '从下级部门绕过了隐藏祖先'; END IF;
END $$;
UPDATE data.iam_user_groups SET hidden=false WHERE id='scope-root';
INSERT INTO data.iam_roles(id,name,code,group_id,system_builtin,created_at,updated_at)
    VALUES ('scope-owner','租户所有者','admin','scope-root',true,0,0);
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at)
    VALUES ('scope-invited','scope-owner','scope-home',0);
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
DO $$ BEGIN
    BEGIN
        UPDATE data.iam_users SET status=false WHERE id='scope-invited';
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION '允许停用最后一名租户所有者';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        DELETE FROM data.iam_user_role_bindings WHERE role_id='scope-owner';
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION '允许撤回最后一名租户所有者';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE data.iam_user_groups SET status=false WHERE id='scope-root';
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION '允许通过停用祖先部门移除最后一名租户所有者';
    EXCEPTION WHEN check_violation THEN NULL; END;
END $$;
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at)
    VALUES ('scope-invited-dept','scope-owner','scope-home',0);
DELETE FROM data.iam_user_role_bindings WHERE role_id='scope-owner' AND user_id='scope-invited';
SET CONSTRAINTS ALL IMMEDIATE;
ROLLBACK;
