-- 独立 CI 库。以应用同级的无写权限角色验证授权范围，不修改部署数据。
BEGIN;
CREATE FUNCTION pg_temp.directory_page(text,boolean,text,bigint,bigint) RETURNS jsonb LANGUAGE sql AS :'user_page_sql';
SELECT format('CREATE TEMP VIEW role_summary_check WITH (security_invoker=true) AS %s', :'role_summary_sql') \gexec
CREATE FUNCTION pg_temp.directory_detail(text) RETURNS jsonb LANGUAGE sql AS :'user_detail_sql';
CREATE ROLE dept_reader NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT SELECT ON role_summary_check TO dept_reader;
GRANT USAGE ON SCHEMA data, api TO dept_reader;
GRANT EXECUTE ON FUNCTION api.set_self_login_tenant(text) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.update_iam_username(text,text,bigint) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.update_iam_user_profile(text,text,text,bigint,text) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.create_department_child(text,text,text,text,integer,boolean) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.edit_department_properties(text,text,integer,text,text,integer,text,boolean,boolean) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.delete_iam_role(text) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.create_tenant_role(text,text,text,text,boolean,text) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.set_iam_user_status(text,boolean,bigint) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.role_member_directory(uuid,text,boolean,text,text,bigint,bigint) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.set_department_user_roles(text,text,text[],text[]) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.edit_user_contacts(text,text,text,text,text) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.edit_role_properties(text,text,text,text,text,text,text,text,text) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.edit_role_members(text,text,text,text,text,text,text,text,text) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.delete_iam_user_group(text) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.create_department_user(text,text,text,text,boolean,text[],text[]) TO dept_reader;
GRANT EXECUTE ON FUNCTION api.department_move_targets(text), api.move_tenant_department(bigint,bigint,text,text,text,text) TO dept_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO dept_reader;
INSERT INTO data.tenants(code,name,package_id) SELECT 'dept-other','租户乙',package_id FROM data.tenants WHERE code='default';
DO $$
DECLARE realm record; suffix text; branch text;
BEGIN
    FOR realm IN SELECT id,code FROM data.tenants WHERE code IN ('default','dept-other') LOOP
        suffix := CASE WHEN realm.code='default' THEN '-a' ELSE '-b' END;
        PERFORM set_config('adms.tenant_id',realm.id::text,true);
        INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES ('dept-reader'||suffix,'主管'||suffix,0,0);
        UPDATE data.iam_users SET nickname='共享昵称',default_scope='DEPT_SUBTREE' WHERE id='dept-reader'||suffix;
        FOREACH branch IN ARRAY ARRAY['root','team','sub','peer','hidden','inactive'] LOOP
            INSERT INTO data.iam_user_groups(id,code,name,parent_id,path,depth,hidden,status,created_at,updated_at)
            VALUES ('dept-'||branch||suffix,branch,branch,CASE branch WHEN 'root' THEN NULL WHEN 'sub' THEN 'dept-team'||suffix
                WHEN 'hidden' THEN 'dept-team'||suffix ELSE 'dept-root'||suffix END,'/不应暴露',0,branch='hidden',branch<>'inactive',0,0);
            INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES ('member-'||branch||suffix,'用户'||branch||suffix,0,0);
            INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES ('member-'||branch||suffix,'dept-'||branch||suffix,0);
        END LOOP;
        INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at,data_scope) VALUES
            ('list'||suffix,'部门监督','list','dept-team'||suffix,0,0,2),('members'||suffix,'成员监督','members','dept-sub'||suffix,0,0,2);
        INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES
            ('dept-reader'||suffix,'list'||suffix,'dept-team'||suffix,0),('dept-reader'||suffix,'list'||suffix,'dept-inactive'||suffix,0),
            ('dept-reader'||suffix,'members'||suffix,'dept-sub'||suffix,0),('dept-reader'||suffix,'members'||suffix,'dept-peer'||suffix,0);
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES
            ('list'||suffix,'feature.usage-management.department-management.delete',0),('list'||suffix,'feature.usage-management.department-management.update',0),('list'||suffix,'feature.usage-management.department-management.create',0),('list'||suffix,'feature.usage-management.department-management.view',0),('members'||suffix,'feature.usage-management.user-management.view',0);
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES
            ('list'||suffix,'DELETE:/api/v1/usage/user-groups/{id}',0),('list'||suffix,'PATCH:/api/v1/usage/user-groups/{id}/properties',0),('list'||suffix,'POST:/api/v1/usage/user-groups/{id}/children',0),('list'||suffix,'GET:/api/v1/usage/user-groups/tree',0),('list'||suffix,'GET:/api/v1/usage/user-groups/{id}',0),
            ('members'||suffix,'GET:/api/v1/usage/user-groups/{id}/members',0);
        INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at) VALUES ('peer-role'||suffix,'平级部门角色','peer','dept-peer'||suffix,0,0);
        INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES
            ('member-peer'||suffix,'members'||suffix,'dept-peer'||suffix,0);
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES
            ('list'||suffix,'feature.usage-management.role-management.view',0),('list'||suffix,'feature.usage-management.role-management.delete',0),('list'||suffix,'feature.usage-management.role-management.create',0),('list'||suffix,'feature.usage-management.role-management.update',0),('members'||suffix,'feature.usage-management.role-management.view',0);
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES
            ('list'||suffix,'GET:/api/v1/usage/roles',0),('list'||suffix,'DELETE:/api/v1/usage/roles/{id}',0),('list'||suffix,'POST:/api/v1/usage/role-creation',0),('list'||suffix,'PATCH:/api/v1/usage/roles/{id}/properties',0),('members'||suffix,'GET:/api/v1/usage/roles/{id}',0);
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES
            ('list'||suffix,'feature.usage-management.user-management.view',0),('list'||suffix,'feature.usage-management.user-management.create',0);
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES
            ('list'||suffix,'POST:/api/v1/usage/user-creation',0),('list'||suffix,'GET:/api/v1/usage/users',0),('members'||suffix,'GET:/api/v1/usage/users/{id}',0);
        INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES
            ('dept-reader'||suffix,'dept-team'||suffix,0);
        -- 持有辖外部门角色的下属可读，主管不能借修改用户信息改变该角色的持有人。
        INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES
            ('member-sub'||suffix,'peer-role'||suffix,'dept-sub'||suffix,0);
    END LOOP;
END $$;
SAVEPOINT move_department;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true),set_config('adms.actor_id','dept-reader-a',true);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES ('list-a','POST:/api/v1/usage/user-groups/{id}/move',0),('members-a','POST:/api/v1/usage/user-groups/{id}/move',0);
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES ('members-a','feature.usage-management.department-management.update',0);
SET LOCAL ROLE dept_reader;
DO $$ DECLARE child text; e bigint; v bigint; BEGIN
    SELECT session_epoch INTO STRICT e FROM data.tenants WHERE id=data.session_tenant();
    SELECT authz_version INTO STRICT v FROM data.iam_users WHERE id='dept-reader-a';
    child:=api.create_department_child('dept-team-a','可移动部门','move-child','',0,true);
    IF EXISTS(SELECT FROM api.department_move_targets(child) p WHERE p IN ('dept-peer-a','dept-root-a','dept-sub-b',child)) OR
        NOT EXISTS(SELECT FROM api.department_move_targets(child) p WHERE p='dept-sub-a') THEN RAISE EXCEPTION '可选上级与同一角色范围不符'; END IF;
    BEGIN PERFORM api.move_tenant_department(e,v,child,'dept-team-a','dept-peer-a','跨角色拼接'); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.move_tenant_department(e,v,child,'dept-team-a','dept-sub-b','跨租户'); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.move_tenant_department(e,v+1,child,'dept-team-a','dept-sub-a','旧登录'); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM api.move_tenant_department(e,v,child,'dept-team-a','dept-sub-a','主管移动子部门');
    IF NOT EXISTS(SELECT FROM data.iam_user_groups WHERE id=child AND parent_id='dept-sub-a') OR NOT EXISTS(SELECT FROM data.tenants WHERE id=data.session_tenant() AND session_epoch=e+1) THEN RAISE check_violation; END IF;
    BEGIN PERFORM api.move_tenant_department(e,v,child,'dept-sub-a','dept-team-a','旧登录不能移回'); RAISE check_violation; EXCEPTION WHEN raise_exception THEN NULL; END;
END $$;
RESET ROLE;
DO $$ BEGIN IF NOT EXISTS(SELECT FROM audit.audit_event WHERE action='iam.department.move' AND actor_id='dept-reader-a' AND detail->>'reason'='主管移动子部门') THEN RAISE check_violation; END IF; END $$;
ROLLBACK TO move_department;
SAVEPOINT org_data_scopes;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true),set_config('adms.actor_id','dept-reader-a',true);
UPDATE data.iam_users SET default_scope='SELF' WHERE id='dept-reader-a';
UPDATE data.iam_roles SET data_scope=4 WHERE id IN ('members-a','list-a');
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
 IF EXISTS(SELECT FROM data.department_read_scopes) OR EXISTS(SELECT FROM data.role_creation_targets) THEN
    RAISE EXCEPTION '角色上的历史范围扩大了本人范围'; END IF;
 IF NOT EXISTS(SELECT FROM data.principal_effective_apis WHERE user_id='dept-reader-a' AND api_code='GET:/api/v1/usage/users') THEN
    RAISE EXCEPTION '成员对象范围影响了角色功能点'; END IF;
 BEGIN PERFORM api.create_tenant_role('dept-team-a','拒绝','org-self','',true);
    RAISE EXCEPTION '本人范围可创建部门角色'; EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
UPDATE data.iam_roles SET data_scope=3 WHERE id IN ('members-a','list-a');
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
 IF (SELECT array_agg(id ORDER BY id) FROM data.role_creation_targets) IS DISTINCT FROM ARRAY['dept-team-a']::varchar[]
    OR EXISTS (SELECT FROM data.visible_departments WHERE can_create_child) THEN RAISE EXCEPTION '直属部门范围偏差'; END IF;
 BEGIN PERFORM api.create_tenant_role('dept-sub-a','跨部门','org-sub','',true);
    RAISE EXCEPTION '直属范围在下级部门创建角色'; EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
UPDATE data.iam_users SET default_scope='DEPT_SUBTREE' WHERE id='dept-reader-a';
INSERT INTO data.role_selected_departments SELECT tenant_id,id,'dept-peer-a' FROM data.iam_roles WHERE id='list-a';
UPDATE data.iam_roles SET data_scope=2 WHERE id='list-a';
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
 IF (SELECT array_agg(id ORDER BY id) FROM data.role_creation_targets)
      IS DISTINCT FROM ARRAY['dept-sub-a','dept-team-a']::varchar[] THEN RAISE EXCEPTION '旧角色的自定义范围覆盖了成员子树'; END IF;
 IF EXISTS(SELECT FROM data.role_department_scopes WHERE id IN ('dept-hidden-a','dept-peer-a','dept-sub-b')) THEN
    RAISE EXCEPTION '部门子树越过租户或可见边界'; END IF;
END $$;
ROLLBACK TO org_data_scopes;
SAVEPOINT before_creation;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
INSERT INTO data.user_resources(user_id,resource_id,node_id) VALUES('dept-reader-a','node-local','node-local');
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES ('list-a','feature.usage-management.user-management.update',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES ('list-a','PATCH:/api/v1/usage/users/{id}/properties',0),('list-a','GET:/api/v1/usage/users/{id}',0),('list-a','GET:/api/v1/usage/roles/{id}',0);

SET LOCAL ROLE dept_reader;
DO $$ DECLARE uid text; denied text;
BEGIN
 PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
 PERFORM set_config('adms.actor_id','dept-reader-a',true);
 IF (SELECT array_agg(id ORDER BY id) FROM data.user_creation_groups) IS DISTINCT FROM ARRAY['dept-sub-a','dept-team-a']::varchar[] THEN RAISE EXCEPTION '候选部门越权或缺失'; END IF;
 FOREACH denied IN ARRAY ARRAY['dept-peer-a','dept-hidden-a','dept-sub-b','dept-inactive-a'] LOOP
  BEGIN PERFORM api.create_department_user(denied,'不可创建',NULL,NULL,true,'{}','{}'); RAISE EXCEPTION '允许越权部门'; EXCEPTION WHEN no_data_found THEN NULL; END;
 END LOOP;
 BEGIN PERFORM api.create_department_user('dept-team-a','禁止委派',NULL,NULL,true,ARRAY['members-a'],'{}'); RAISE EXCEPTION '允许越部门角色'; EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN PERFORM api.create_department_user('dept-team-a','禁止委派',NULL,NULL,true,'{}',ARRAY['unowned-node']); RAISE EXCEPTION '允许委派未授权节点'; EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN PERFORM api.create_department_user('dept-team-a','禁止委派',NULL,NULL,true,ARRAY['list-a','list-a'],'{}'); RAISE EXCEPTION '接受重复角色'; EXCEPTION WHEN no_data_found THEN NULL; END;
 IF EXISTS (SELECT FROM data.iam_users WHERE username='禁止委派') THEN RAISE EXCEPTION '拒绝授权留下用户'; END IF;
 uid:=api.create_department_user('dept-team-a','同名新用户',NULL,NULL,true,ARRAY['list-a'],ARRAY['node-local']);
 IF NOT EXISTS (SELECT FROM data.user_resources WHERE user_id=uid AND node_id='node-local') OR NOT EXISTS (SELECT FROM data.iam_user_group_members WHERE user_id=uid AND group_id='dept-team-a' AND primary_group)
    OR NOT EXISTS (SELECT FROM data.iam_user_role_bindings WHERE user_id=uid AND role_id='list-a') THEN RAISE EXCEPTION '有效绑定缺失'; END IF;
 IF api.role_member_directory(NULL,'list-a',false,'同名新用户',NULL,10,0)#>>'{list,0,id}' IS DISTINCT FROM uid THEN RAISE EXCEPTION '已绑定成员未显示'; END IF;
 BEGIN PERFORM api.role_member_directory(data.session_tenant(),'list-a',true,'',NULL,10,0); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 IF NOT EXISTS(SELECT FROM api.set_department_user_roles(uid,'dept-team-a',ARRAY['list-a'],'{}')) THEN RAISE EXCEPTION '角色撤回未推进身份版本'; END IF;
 BEGIN PERFORM api.set_department_user_roles(uid,'dept-team-a',ARRAY['list-a'],'{}'); RAISE check_violation; EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
 IF NOT EXISTS(SELECT FROM api.set_department_user_roles(uid,'dept-team-a','{}',ARRAY['list-a'])) THEN RAISE EXCEPTION '未写入委派角色'; END IF;
 BEGIN PERFORM api.create_department_user('dept-team-a','同名新用户',NULL,NULL,true,ARRAY['list-a'],'{}'); RAISE EXCEPTION '租户内创建重名用户'; EXCEPTION WHEN unique_violation THEN NULL; END;
 PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='dept-other'),true);
 IF EXISTS (SELECT FROM data.user_creation_groups) THEN RAISE EXCEPTION '身份和租户错配仍可委派'; END IF;
 PERFORM set_config('adms.actor_id','dept-reader-b',true);
 BEGIN PERFORM api.create_department_user('dept-sub-b','同名新用户',NULL,NULL,true,'{}','{}'); RAISE EXCEPTION '跨租户重名未拒绝'; EXCEPTION WHEN unique_violation THEN NULL; END;
 uid:=api.create_department_user('dept-sub-b','乙新用户',NULL,NULL,true,'{}','{}');
 IF EXISTS (SELECT FROM data.iam_user_role_bindings WHERE user_id=uid) THEN RAISE EXCEPTION '未授权时自动绑定角色'; END IF;
END $$;
ROLLBACK TO SAVEPOINT before_creation;
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
    PERFORM set_config('adms.actor_id','dept-reader-a',true);
    IF EXISTS (SELECT FROM role_summary_check n FULL JOIN data.visible_role_directory o USING(id)
        WHERE n.id IS NULL OR o.id IS NULL OR (n.feature_count,n.api_count,n.user_count)
        IS DISTINCT FROM (o.feature_count,o.api_count,o.user_count)) THEN
        RAISE EXCEPTION '批量角色统计与权限视图不一致';
    END IF;
    IF pg_temp.directory_page('',NULL,NULL,1,0)->>'total' IS DISTINCT FROM '3'
       OR pg_temp.directory_page('',NULL,NULL,1,100000)->'list' IS DISTINCT FROM '[]'::jsonb
       OR pg_temp.directory_page('',NULL,NULL,1,100000)->>'total' IS DISTINCT FROM '3'
       OR pg_temp.directory_page('%',NULL,NULL,10,0)->>'total' IS DISTINCT FROM '0'
       OR pg_temp.directory_page('_',NULL,NULL,10,0)->>'total' IS DISTINCT FROM '0'
       OR pg_temp.directory_page('用户SUB',true,NULL,10,0)#>>'{list,0,id}' IS DISTINCT FROM 'member-sub-a'
       OR jsonb_array_length(pg_temp.directory_page('',NULL,NULL,1,1)->'list') <> 1
       OR pg_temp.directory_page('用户sub',true,NULL,10,0)#>>'{list,0,id}' IS DISTINCT FROM 'member-sub-a'
       OR pg_temp.directory_page('用户peer',NULL,NULL,10,0)->>'total' IS DISTINCT FROM '0'
       OR pg_temp.directory_page('',false,NULL,10,0)->>'total' IS DISTINCT FROM '0' THEN
        RAISE EXCEPTION '用户列表未按可见部门去重、筛选和分页'; END IF;
    IF pg_temp.directory_detail('member-sub-a')->'groups' IS DISTINCT FROM '["sub"]'::jsonb
       OR pg_temp.directory_detail('member-team-a') IS NOT NULL
       OR pg_temp.directory_detail('member-peer-a') IS NOT NULL
       OR pg_temp.directory_detail('member-sub-b') IS NOT NULL THEN
        RAISE EXCEPTION '用户详情未按租户、列表和属性授权的部门交集隔离'; END IF;
    IF (SELECT array_agg(id::text) FROM data.self_account_profile) IS DISTINCT FROM ARRAY['dept-reader-a'] THEN RAISE EXCEPTION '自助资料未限定为本人'; END IF;
    IF NOT api.set_self_login_tenant('DeFaUlt') THEN RAISE EXCEPTION '无法设置本租户偏好'; END IF;
    IF api.set_self_login_tenant('dept-other') THEN RAISE EXCEPTION '接受了其他租户作为登录偏好'; END IF;
    IF (SELECT default_tenant_code FROM data.self_account_profile) IS DISTINCT FROM 'default' THEN RAISE EXCEPTION '错误代码破坏了原偏好'; END IF;
    IF NOT api.set_self_login_tenant('') THEN RAISE EXCEPTION '不能清除默认租户'; END IF;
    IF (SELECT default_tenant_code FROM data.self_account_profile) IS NOT NULL THEN RAISE EXCEPTION '清除后仍然固定租户'; END IF;
    IF api.update_iam_username('dept-reader-b','bad',1) OR api.update_iam_username('member-peer-a','bad',1) THEN RAISE EXCEPTION '自助更名允许修改他人'; END IF;
    IF api.update_iam_user_profile('dept-reader-b','foreign@example.invalid',NULL,1,'越界修改')
       OR api.update_iam_user_profile('member-peer-a','foreign@example.invalid',NULL,1) THEN
        RAISE EXCEPTION '自助资料允许修改他人'; END IF;
    IF NOT api.update_iam_user_profile('dept-reader-a','owner@example.invalid',NULL,1) OR
       NOT EXISTS (SELECT FROM data.self_account_profile WHERE id='dept-reader-a') THEN RAISE EXCEPTION '本人无法更新联系方式'; END IF;
    IF (SELECT nickname FROM data.self_account_profile) IS DISTINCT FROM '共享昵称' THEN RAISE EXCEPTION '旧版资料更新不应清空昵称'; END IF;
    IF NOT api.update_iam_user_profile('dept-reader-a','owner@example.invalid',NULL,1,'') THEN RAISE EXCEPTION '清空本人昵称被拒绝'; END IF;
    IF EXISTS (SELECT FROM data.self_account_profile WHERE nickname IS NOT NULL) THEN RAISE EXCEPTION '无法清空本人昵称'; END IF;
    IF (SELECT email FROM data.self_account_profile) IS DISTINCT FROM 'owner@example.invalid' THEN RAISE EXCEPTION '本人资料未更新'; END IF;
    IF (SELECT array_agg(id::text ORDER BY id) FROM data.visible_role_directory) IS DISTINCT FROM ARRAY['list-a','members-a']
        OR NOT EXISTS (SELECT FROM data.visible_role_directory WHERE id='members-a' AND can_read_detail AND user_count=1)
        OR NOT EXISTS (SELECT FROM data.visible_role_directory WHERE id='list-a' AND NOT can_read_detail) THEN
        RAISE EXCEPTION '角色列表、属性或绑定人数超出部门授权'; END IF;
    IF (SELECT array_agg(id::text ORDER BY id) FROM data.visible_departments) IS DISTINCT FROM ARRAY['dept-sub-a','dept-team-a'] THEN
        RAISE EXCEPTION '部门树越权或漏项'; END IF;
    IF NOT EXISTS (SELECT FROM data.visible_departments WHERE id='dept-team-a' AND parent_id IS NULL AND parent_name IS NULL
        AND path='/team' AND depth=0 AND can_read_detail AND NOT can_read_members) THEN RAISE EXCEPTION '子树根泄露上级或错误授予成员访问'; END IF;
    IF (SELECT array_agg(id::text ORDER BY id) FROM data.visible_department_members) IS DISTINCT FROM ARRAY['member-sub-a'] THEN
        RAISE EXCEPTION '直属成员超出两项授权的交集'; END IF;
    PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='dept-other'),true);
    IF pg_temp.directory_page('',NULL,NULL,10,0)->>'total' IS DISTINCT FROM '0' THEN RAISE EXCEPTION '用户目录身份域错配'; END IF;
    IF EXISTS (SELECT FROM data.self_account_profile) THEN RAISE EXCEPTION '租户错配暴露个人资料'; END IF;
    IF EXISTS (SELECT FROM data.visible_role_directory) OR EXISTS (SELECT FROM data.visible_departments) OR EXISTS (SELECT FROM data.visible_department_members) THEN RAISE EXCEPTION '身份和租户错配'; END IF;
    PERFORM set_config('adms.tenant_id','',true);
    IF EXISTS (SELECT FROM data.self_account_profile) THEN RAISE EXCEPTION '租户用户越入平台域'; END IF;
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    PERFORM set_config('adms.platform_scope','true',true);
    IF (SELECT array_agg(id::text) FROM data.self_account_profile) IS DISTINCT FROM ARRAY['user-bootstrap-admin'] THEN RAISE EXCEPTION '平台自助身份错误'; END IF;
    PERFORM set_config('adms.platform_scope','',true);
    PERFORM set_config('adms.actor_id','dept-reader-a',true);
    IF EXISTS (SELECT FROM data.visible_departments) THEN RAISE EXCEPTION '无租户上下文泄露部门'; END IF;
END $$;
DO $$ DECLARE denied text; BEGIN
    PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
    PERFORM set_config('adms.actor_id','dept-reader-a',true);
    IF EXISTS(SELECT FROM api.edit_role_members('members-a','更名','本租户备注','成员监督','')) THEN
        RAISE EXCEPTION '仅改名称不应撤销会话'; END IF;
    IF NOT EXISTS (SELECT FROM data.visible_role_directory WHERE id='members-a' AND name='更名' AND description='本租户备注') THEN
        RAISE EXCEPTION '授权角色修改未生效'; END IF;
    BEGIN PERFORM api.edit_role_members('members-a','过期覆盖','','成员监督',''); RAISE EXCEPTION '接受陈旧编辑';
        EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
    FOREACH denied IN ARRAY ARRAY['', '   ', repeat('字',129), E'名\n称'] LOOP
        BEGIN PERFORM api.edit_role_properties('members-a',denied,'','更名','本租户备注'); RAISE EXCEPTION '接受无效角色名称';
            EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    END LOOP;
    BEGIN PERFORM api.edit_role_properties('members-a','更名',repeat('字',1001),'更名','本租户备注'); RAISE EXCEPTION '接受超长角色备注';
        EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    FOREACH denied IN ARRAY ARRAY['members-b','peer-role-a'] LOOP
        BEGIN PERFORM api.edit_role_properties(denied,'越权','','成员监督',''); RAISE EXCEPTION '不应允许写入 %',denied;
            EXCEPTION WHEN SQLSTATE 'P0002' THEN NULL; END;
    END LOOP;
END $$;
DO $$ DECLARE new_role text; denied text; BEGIN
    IF (SELECT array_agg(id ORDER BY id) FROM data.role_creation_targets) IS DISTINCT FROM ARRAY['dept-sub-a','dept-team-a']::varchar[] THEN
        RAISE EXCEPTION '角色可选部门偏离创建范围'; END IF;
    FOREACH denied IN ARRAY ARRAY['dept-sub-b','dept-peer-a','dept-hidden-a','dept-inactive-a'] LOOP
        BEGIN PERFORM api.create_tenant_role(denied,'新角色','qa-role','',true); RAISE EXCEPTION '允许在未授权部门新增角色';
            EXCEPTION WHEN no_data_found THEN NULL; END;
    END LOOP;
    new_role := api.create_tenant_role('dept-sub-a','新角色','qa-role','新角色备注',true);
    IF NOT EXISTS(SELECT FROM data.visible_role_directory WHERE id=new_role AND editable AND user_count=0 AND feature_count=0 AND api_count=0) THEN
        RAISE EXCEPTION '新建角色不可见或自带未授予的权限'; END IF;
    BEGIN PERFORM api.create_tenant_role('dept-sub-a','同编码','qa-role','',true); RAISE EXCEPTION '接受重复角色编码';
        EXCEPTION WHEN unique_violation THEN NULL; END;
    FOREACH denied IN ARRAY ARRAY['members-b','peer-role-a'] LOOP
        IF api.delete_iam_role(denied) THEN RAISE EXCEPTION '越权删除角色 %',denied; END IF;
    END LOOP;
    IF api.delete_iam_role('list-a') OR NOT EXISTS (SELECT FROM data.iam_roles WHERE id='list-a') THEN
        RAISE EXCEPTION '删除了无详情权限的当前账号角色'; END IF;
    BEGIN PERFORM api.delete_iam_role('members-a'); RAISE EXCEPTION '删除了已绑定角色';
        EXCEPTION WHEN foreign_key_violation THEN NULL; END;
    IF NOT api.delete_iam_role(new_role) THEN RAISE EXCEPTION '未删除空角色'; END IF;
    IF EXISTS (SELECT FROM data.visible_role_directory WHERE id=new_role) THEN
        RAISE EXCEPTION '未删除授权范围内的未使用角色'; END IF;
    BEGIN PERFORM api.create_tenant_role('dept-sub-a','无效','a b','',true); RAISE EXCEPTION '接受无效角色编码';
        EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
END $$;
RESET ROLE;
INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at) VALUES ('invite-only-a','邀请码角色','invite-only','dept-sub-a',0,0);
INSERT INTO data.iam_invitation_codes(id,code_hash,name,target_group_id,status,created_by_user_id,created_by_group_id,created_at)
    VALUES ('qa-invite-role','qa-invite-role-hash','角色引用','dept-sub-a','active','dept-reader-a','dept-sub-a',0);
INSERT INTO data.iam_invitation_code_roles(invitation_code_id,role_id,created_at) VALUES ('qa-invite-role','invite-only-a',0);
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    BEGIN PERFORM api.delete_iam_role('invite-only-a'); RAISE EXCEPTION '删除了邀请码引用的角色';
        EXCEPTION WHEN foreign_key_violation THEN NULL; END;
END $$;
RESET ROLE;
DELETE FROM data.iam_invitation_code_roles WHERE role_id='invite-only-a';
UPDATE data.iam_roles SET system_builtin=true WHERE id='members-a';
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    IF api.delete_iam_role('members-a') THEN RAISE EXCEPTION '删除了内置角色'; END IF;
    BEGIN PERFORM api.edit_role_properties('members-a','覆盖内置','','更名','本租户备注'); RAISE EXCEPTION '允许编辑内置角色';
        EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
UPDATE data.iam_roles SET system_builtin=false WHERE id='members-a';
DELETE FROM data.iam_role_effective_api_grants WHERE role_id='list-a' AND api_code IN ('PATCH:/api/v1/usage/roles/{id}/properties','DELETE:/api/v1/usage/roles/{id}');
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM data.visible_role_directory WHERE id='members-a' AND can_read_detail AND NOT editable) THEN
        RAISE EXCEPTION '撤销更新权限后应保留只读属性'; END IF;
    IF api.delete_iam_role('invite-only-a') THEN RAISE EXCEPTION '撤权后删除了无绑定角色'; END IF;
    BEGIN PERFORM api.edit_role_properties('members-a','撤权后覆盖','','更名','本租户备注'); RAISE EXCEPTION '撤权后仍允许修改';
        EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
-- 可编辑范围必须覆盖账号的全部部门；下属用户可查看不意味着可以修改。
INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES('contact-member','联系对象',0,0);
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES('contact-member','dept-sub-a',0);
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES('list-a','feature.usage-management.user-management.update',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES('list-a','PATCH:/api/v1/usage/users/{id}/properties',0);
SET LOCAL ROLE dept_reader;
DO $$ DECLARE denied text; BEGIN
    IF pg_temp.directory_detail('contact-member')->>'editable' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION '授权成员未开放编辑'; END IF;
    IF pg_temp.directory_detail('contact-member')->>'canDelete' <> 'false' OR pg_temp.directory_detail('contact-member')->>'canResetPassword' <> 'false' THEN RAISE EXCEPTION '资料编辑权扩大到了凭据'; END IF;
    BEGIN PERFORM api.set_department_user_roles('member-peer-a','dept-peer-a','{}','{}'); RAISE EXCEPTION '跨部门分配角色' USING ERRCODE='XX000'; EXCEPTION WHEN no_data_found THEN NULL; END;
    IF api.set_iam_user_status('contact-member',false,1) THEN RAISE EXCEPTION '联系方式授权允许了停用账号'; END IF;
    PERFORM api.edit_user_contacts('contact-member','before@example.invalid','13900000000','','');
    IF pg_temp.directory_detail('contact-member') ? 'email' OR (SELECT email FROM data.iam_users WHERE id='contact-member') IS DISTINCT FROM 'before@example.invalid' THEN RAISE EXCEPTION '联系方式未写入'; END IF;
    BEGIN PERFORM api.edit_user_contacts('contact-member',NULL,NULL,'',''); RAISE EXCEPTION '过期表单覆盖了资料';
        EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
    FOREACH denied IN ARRAY ARRAY['member-sub-b','member-peer-a','member-sub-a','dept-reader-a','user-bootstrap-admin'] LOOP
      BEGIN PERFORM api.edit_user_contacts(denied,NULL,NULL,'',''); RAISE EXCEPTION '可修改跨域或未完整授权的用户';
        EXCEPTION WHEN no_data_found THEN NULL; END;
    END LOOP;
    BEGIN PERFORM api.edit_user_contacts('contact-member',NULL,'123','before@example.invalid','13900000000'); RAISE EXCEPTION '接受了非法电话';
        EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    PERFORM api.edit_user_contacts('contact-member',NULL,NULL,'before@example.invalid','13900000000');
    IF pg_temp.directory_detail('contact-member') ? 'phone' OR (SELECT phone FROM data.iam_users WHERE id='contact-member') IS NOT NULL THEN RAISE EXCEPTION '无法清空联系方式'; END IF;
END $$;
RESET ROLE;
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES('list-a','feature.usage-management.user-management.status.update',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES('list-a','PATCH:/api/v1/usage/users/{id}/status',0);
SET LOCAL ROLE dept_reader;
DO $$ DECLARE denied text; version_before bigint; BEGIN
    SELECT authz_version INTO STRICT version_before FROM data.iam_users WHERE id='contact-member';
    IF pg_temp.directory_detail('contact-member')->>'canChangeStatus' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION '启停授权未显示'; END IF;
    IF NOT api.set_iam_user_status('contact-member',false,1) THEN RAISE EXCEPTION '无法停用授权用户'; END IF;
    IF api.set_iam_user_status('contact-member',false,2) THEN RAISE EXCEPTION '重复停用推进版本'; END IF;
    IF NOT api.set_iam_user_status('contact-member',true,3) THEN RAISE EXCEPTION '无法启用授权用户'; END IF;
    IF NOT EXISTS (SELECT FROM data.iam_users WHERE id='contact-member' AND status AND authz_version=version_before+2) THEN RAISE EXCEPTION '启停后版本或状态错误'; END IF;
    FOREACH denied IN ARRAY ARRAY['member-sub-b','member-peer-a','member-sub-a','dept-reader-a','user-bootstrap-admin'] LOOP
        IF api.set_iam_user_status(denied,false,4) THEN RAISE EXCEPTION '允许停用受保护账号'; END IF;
    END LOOP;
END $$;
RESET ROLE;
INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at,system_builtin) VALUES('protected-admin-a','保护角色','protected-admin','dept-sub-a',0,0,true);
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES('contact-member','protected-admin-a','dept-sub-a',0);
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    IF api.set_iam_user_status('contact-member',false,5) THEN RAISE EXCEPTION '角色保护未限制停用'; END IF;
    BEGIN PERFORM api.edit_user_contacts('contact-member',NULL,NULL,'',''); RAISE EXCEPTION '允许编辑内置角色持有人';
        EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
DELETE FROM data.iam_user_role_bindings WHERE user_id='contact-member' AND role_id='protected-admin-a';
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES('contact-member','peer-role-a','dept-sub-a',0);
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    IF api.set_iam_user_status('contact-member',false,5) THEN RAISE EXCEPTION '角色保护未限制停用'; END IF;
    BEGIN PERFORM api.edit_user_contacts('contact-member',NULL,NULL,'',''); RAISE EXCEPTION '允许编辑持有其他部门角色的成员';
        EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
DELETE FROM data.iam_user_role_bindings WHERE user_id='contact-member' AND role_id='peer-role-a';
DELETE FROM data.iam_role_effective_api_grants WHERE role_id='list-a' AND api_code IN ('PATCH:/api/v1/usage/users/{id}/properties','PATCH:/api/v1/usage/users/{id}/status');
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    IF api.set_iam_user_status('contact-member',false,6) THEN RAISE EXCEPTION '撤权后允许停用'; END IF;
    IF pg_temp.directory_detail('contact-member')->>'editable' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION '撤权后仍可编辑'; END IF;
    BEGIN PERFORM api.edit_user_contacts('contact-member',NULL,NULL,'',''); RAISE EXCEPTION '撤权后修改了联系方式';
        EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
DELETE FROM data.iam_role_effective_api_grants WHERE role_id='members-a';
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
    IF pg_temp.directory_detail('member-sub-a') IS NOT NULL THEN RAISE EXCEPTION '撤权后仍可查看用户属性'; END IF;
    IF EXISTS (SELECT FROM data.visible_role_directory WHERE can_read_detail) THEN RAISE EXCEPTION '撤权后可读角色属性'; END IF;
    IF EXISTS (SELECT FROM data.visible_department_members) THEN RAISE EXCEPTION '撤权后仍可读取成员'; END IF;
END $$;
DO $$ DECLARE child text; denied text; BEGIN
    FOREACH denied IN ARRAY ARRAY['dept-team-b','dept-root-a','dept-peer-a','dept-hidden-a','dept-inactive-a'] LOOP
        IF api.delete_iam_user_group(denied) THEN RAISE EXCEPTION '允许删除未授权部门'; END IF;
        BEGIN
            PERFORM api.edit_department_properties(denied,'未授权修改',0,'','旧值',0,'',true,true);
            RAISE EXCEPTION '允许编辑不可见或停用部门';
        EXCEPTION WHEN no_data_found THEN NULL; END;
        BEGIN
            PERFORM api.create_department_child(denied,'新部门','new-team','',0,true);
            RAISE EXCEPTION '在未授权部门成功创建子部门';
        EXCEPTION WHEN no_data_found THEN NULL; END;
    END LOOP;
    child := api.create_department_child('dept-sub-a','新部门','new-team','备注',3,true);
    IF NOT EXISTS (SELECT FROM data.visible_departments WHERE id=child AND parent_id='dept-sub-a' AND sort_order=3 AND can_create_child)
        THEN RAISE EXCEPTION '新部门未继承父部门的授权范围'; END IF;
    PERFORM api.edit_department_properties(child,'新名称',4,'新备注','新部门',3,'备注',true,true);
    IF NOT EXISTS (SELECT FROM data.visible_departments WHERE id=child AND parent_id='dept-sub-a' AND code='new-team'
                  AND editable AND name='新名称' AND sort_order=4 AND remark='新备注') THEN RAISE EXCEPTION '属性未正确保存'; END IF;
    BEGIN
        PERFORM api.edit_department_properties(child,'覆盖',0,'','新部门',3,'备注',true,true);
        RAISE EXCEPTION '陈旧表单覆盖了最新值';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
    BEGIN
        PERFORM api.edit_department_properties(child,'   ',4,'','新名称',4,'新备注',true,true);
        RAISE EXCEPTION '接受了空白名称';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    BEGIN
        PERFORM api.edit_department_properties(child,'名称',-1,'','新名称',4,'新备注',true,true);
        RAISE EXCEPTION '接受了负排序';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    PERFORM api.edit_department_properties(child,'新名称',4,'新备注','新名称',4,'新备注',false,true);
    IF NOT EXISTS (SELECT FROM data.visible_departments WHERE id=child AND NOT status AND editable AND NOT can_create_child)
        THEN RAISE EXCEPTION '停用后的可管理范围不正确'; END IF;
    BEGIN
        PERFORM api.edit_department_properties(child,'新名称',4,'新备注','新名称',4,'新备注',true,true);
        RAISE EXCEPTION '陈旧状态覆盖了停用';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
    PERFORM api.edit_department_properties(child,'新名称',4,'新备注','新名称',4,'新备注',true,false);
    IF NOT EXISTS (SELECT FROM data.visible_departments WHERE id=child AND status AND can_create_child)
        THEN RAISE EXCEPTION '上级管理员未能恢复部门'; END IF;
    BEGIN
        PERFORM api.create_department_child('dept-team-a','同编码','new-team','',0,true);
        RAISE EXCEPTION '允许同租户重复部门编码';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    BEGIN
        PERFORM api.delete_iam_user_group('dept-sub-a');
        RAISE EXCEPTION '未拒绝使用中的部门';
    EXCEPTION WHEN foreign_key_violation THEN NULL; END;
    IF NOT api.delete_iam_user_group(child) THEN
        RAISE EXCEPTION '无法删除授权下的空部门';
    END IF;
    IF EXISTS (SELECT FROM data.visible_departments WHERE id=child) OR api.delete_iam_user_group(child) THEN
        RAISE EXCEPTION '删除后的部门仍可见或仍可删除';
    END IF;
END $$;
RESET ROLE;
UPDATE data.iam_user_groups SET system_builtin=true WHERE id='dept-sub-a';
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    IF api.delete_iam_user_group('dept-sub-a') THEN RAISE EXCEPTION '允许删除内置部门'; END IF;
    IF NOT EXISTS (SELECT FROM data.visible_departments WHERE id='dept-sub-a' AND NOT editable) THEN RAISE EXCEPTION '内置部门应可见且只读'; END IF;
    BEGIN
        PERFORM api.edit_department_properties('dept-sub-a','新名称',1,'','sub',0,'',true,true);
        RAISE EXCEPTION '接受了内置部门修改';
    EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
DELETE FROM data.tenant_package_features WHERE feature_key IN ('feature.usage-management.department-management.delete','feature.usage-management.department-management.create','feature.usage-management.department-management.update')
  AND package_id=(SELECT package_id FROM data.tenants WHERE code='default');
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    IF api.delete_iam_user_group('dept-team-a') THEN RAISE EXCEPTION '撤权后仍可删除'; END IF;
    IF EXISTS (SELECT FROM data.visible_departments WHERE can_create_child OR editable OR deletable) THEN RAISE EXCEPTION '套餐撤销后仍显示操作权限'; END IF;
    BEGIN
        PERFORM api.edit_department_properties('dept-team-a','修改',0,'','team',0,'',true,true);
        RAISE EXCEPTION '套餐撤销后允许编辑';
    EXCEPTION WHEN no_data_found THEN NULL; END;
    BEGIN
        PERFORM api.create_department_child('dept-sub-a','新部门','revoked','',0,true);
        RAISE EXCEPTION '套餐撤销后允许创建';
    EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
UPDATE data.tenants SET enabled=false WHERE code='default';
SET LOCAL ROLE dept_reader;
DO $$ BEGIN
    IF EXISTS (SELECT FROM data.self_account_profile) THEN RAISE EXCEPTION '停用租户仍可读自助资料'; END IF;
    IF EXISTS (SELECT FROM data.visible_role_directory) OR EXISTS (SELECT FROM data.visible_departments) THEN RAISE EXCEPTION '已停用租户仍可查看部门'; END IF;
END $$;
ROLLBACK;
