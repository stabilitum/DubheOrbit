-- 显式使用无写表权限的运行角色，通过 API 开通；整个用例回滚。
BEGIN;
CREATE ROLE provision_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO provision_client;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO provision_client;
GRANT EXECUTE ON FUNCTION api.provision_tenant(text,text,uuid,text) TO provision_client;
GRANT EXECUTE ON FUNCTION api.create_tenant_package(text,text,text[]) TO provision_client;
GRANT EXECUTE ON FUNCTION api.set_tenant_status(uuid,boolean,bigint,text) TO provision_client;
GRANT EXECUTE ON FUNCTION api.set_self_login_tenant(text) TO provision_client;
GRANT EXECUTE ON FUNCTION api.change_tenant_name(uuid,text,text,text,bigint,text) TO provision_client;
GRANT EXECUTE ON FUNCTION api.rename_tenant(uuid,text,text,bigint,text) TO provision_client;
GRANT EXECUTE ON FUNCTION api.set_tenant_package(uuid,uuid,bigint,text) TO provision_client;
GRANT EXECUTE ON FUNCTION api.update_tenant_package(uuid,bigint,text,text[],text) TO provision_client;
GRANT EXECUTE ON FUNCTION api.delete_tenant_package(uuid,bigint,text) TO provision_client;
GRANT EXECUTE ON FUNCTION api.auth_login_principal(text,text,boolean) TO provision_client;
GRANT EXECUTE ON FUNCTION api.auth_session_scope(text,bigint) TO provision_client;
-- 夹具只做参数换序，登录语义以迁移创建的 api.auth_login_principal 为唯一事实源。
CREATE FUNCTION pg_temp.login(p_tenant text,p_username text,p_platform boolean)
RETURNS TABLE(id text,epoch bigint) LANGUAGE sql STABLE
AS $$ SELECT * FROM api.auth_login_principal(p_username,p_tenant,p_platform) $$;
-- 表所有者直接验证保护；不依赖菜单或运行角色没有 DELETE 权限。
DO $$
DECLARE sys uuid; pkg uuid;
BEGIN
    SELECT id,package_id INTO STRICT sys,pkg FROM data.tenants WHERE is_system;
    INSERT INTO data.tenants(code,name,package_id) VALUES ('immutable-id','无关联记录的租户',pkg);
    BEGIN UPDATE data.tenants SET id=gen_random_uuid() WHERE code='immutable-id';
        RAISE EXCEPTION '无子记录时修改了租户内部标识'; EXCEPTION WHEN check_violation THEN NULL; END;
    INSERT INTO data.iam_users(id,username,tenant_id,created_at,updated_at) VALUES ('system-clerk','SystemClerk',sys,0,0);
    IF EXISTS (SELECT FROM pg_temp.login(NULL,'systemclerk',true)) OR NOT EXISTS (SELECT FROM pg_temp.login(NULL,'systemclerk',false)) THEN
        RAISE EXCEPTION '系统租户员工登录边界错误'; END IF;
    BEGIN
        UPDATE data.iam_roles SET status=false WHERE id='role-super-admin';
        IF EXISTS (SELECT FROM pg_temp.login(NULL,'admin',true)) THEN RAISE EXCEPTION '角色停用后仍可进入平台'; END IF;
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION '允许移除最后一名超管';
    EXCEPTION WHEN check_violation THEN NULL; END;
    IF NOT EXISTS (SELECT FROM pg_temp.login(NULL,'admin',true)) THEN RAISE EXCEPTION '失败的撤权未回滚'; END IF;
    UPDATE data.tenants SET code='PlatformOps' WHERE id=sys;
    IF NOT EXISTS (SELECT FROM data.tenants WHERE id=sys AND is_system AND enabled AND code='PlatformOps' AND session_epoch=2) THEN
        RAISE EXCEPTION '系统租户改码改变了身份或没有撤销会话'; END IF;
    BEGIN DELETE FROM data.tenants WHERE id=sys; RAISE EXCEPTION '删除系统租户成功'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN UPDATE data.tenants SET enabled=false WHERE id=sys; RAISE EXCEPTION '停用系统租户成功'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN UPDATE data.tenants SET is_system=false WHERE id=sys; RAISE EXCEPTION '清除系统标识成功'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN UPDATE data.tenants SET is_system=true WHERE code='default'; RAISE EXCEPTION '普通租户取得系统标识'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN INSERT INTO data.tenants(code,name,package_id,is_system) VALUES ('another','第二个系统租户',pkg,true);
        RAISE EXCEPTION '多个系统租户'; EXCEPTION WHEN unique_violation THEN NULL; END;
    BEGIN UPDATE data.tenants SET package_id=gen_random_uuid() WHERE id=sys; RAISE EXCEPTION '系统租户成功换包'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END; $$;
SET LOCAL ROLE provision_client;
SELECT set_config('adms.platform_scope','true',true);
DO $$
DECLARE p uuid := (SELECT id FROM data.tenant_packages WHERE code='default'); a record; b record; selected uuid; limited record;
BEGIN
    BEGIN
        PERFORM api.provision_tenant('test-a','甲',p,'test-a-admin'); RAISE EXCEPTION '匿名开通成功';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    IF EXISTS (SELECT FROM data.reserved_tenant_codes) THEN RAISE EXCEPTION '运行角色可枚举历史代码'; END IF;
    PERFORM api.provision_tenant('MiXeD-9','混合代码',p,'mixed_admin');
    selected := api.create_tenant_package('audit-only','公告和脚本只读',ARRAY['feature.dashboard.view','feature.idcl.scripts.view']);
    SELECT * INTO STRICT limited FROM api.provision_tenant('test-limited','有限租户',selected,'test-limited-admin');
    IF NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=limited.principal_id AND api_code='GET:/api/v1/notices') OR
        EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=limited.principal_id AND api_code='POST:/api/v1/notices') THEN
        RAISE EXCEPTION '新套餐未按选择的功能限制开通的租户'; END IF;
    BEGIN
        PERFORM api.create_tenant_package('qa-invalid','不允许的功能',ARRAY['feature.system.settings.manage']);
        RAISE EXCEPTION '授予了未开放的功能';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    IF EXISTS (SELECT FROM data.tenant_packages WHERE code='qa-invalid') THEN RAISE EXCEPTION '非法功能留下套餐'; END IF;
    BEGIN
        PERFORM api.create_tenant_package('audit-only','重复代码','{}'); RAISE EXCEPTION '允许了重复套餐';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    SELECT * INTO STRICT a FROM api.provision_tenant('test-a','甲',p,'test-a-admin');
    SELECT * INTO STRICT b FROM api.provision_tenant('test-b','乙',p,'test-b-admin');
    IF (SELECT id FROM pg_temp.login(NULL,'mixed_admin',false)) IS DISTINCT FROM (SELECT id FROM pg_temp.login('mIxED-9','mixed_admin',false))
        OR NOT EXISTS (SELECT FROM pg_temp.login('MIXED-9','mixed_admin',false)) OR EXISTS (SELECT FROM pg_temp.login('test-b','mixed_admin',false))
        OR EXISTS (SELECT FROM pg_temp.login(NULL,'admin',false)) OR EXISTS (SELECT FROM pg_temp.login(NULL,'mixed_admin',true))
        OR NOT EXISTS (SELECT FROM pg_temp.login(NULL,'admin',true)) THEN RAISE EXCEPTION '省略代码或显式入口的登录定位错误'; END IF;
    IF NOT EXISTS (SELECT FROM api.auth_session_scope('user-bootstrap-admin',2) WHERE tenant_id IS NULL)
       OR EXISTS (SELECT FROM api.auth_session_scope('user-bootstrap-admin',1))
       OR NOT EXISTS (SELECT FROM api.auth_session_scope(a.principal_id,1) WHERE tenant_id=a.tenant_id)
       OR EXISTS (SELECT FROM api.auth_session_scope(a.principal_id,0))
       OR EXISTS (SELECT FROM api.auth_session_scope('missing-principal',1)) THEN
        RAISE EXCEPTION '有效平台、有效客户及无效会话的查询结果未正确区分'; END IF;
    IF a.tenant_id=b.tenant_id OR a.principal_id=b.principal_id OR data.session_tenant() IS NOT NULL THEN
        RAISE EXCEPTION '新账号或上下文未隔离'; END IF;
    IF (SELECT count(*) FROM data.iam_users WHERE id IN (a.principal_id,b.principal_id) AND username IN ('test-a-admin','test-b-admin') AND NOT bootstrap_admin)<>2
        OR NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=a.principal_id AND api_code='GET:/api/v1/notices') THEN
        RAISE EXCEPTION '账号或套餐授权初始化失败'; END IF;
    BEGIN
        PERFORM api.provision_tenant('test-a','重复',p,'other'); RAISE EXCEPTION '重复开通成功';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    BEGIN
        PERFORM api.provision_tenant('test-invalid','无套餐',gen_random_uuid(),'other'); RAISE EXCEPTION '无套餐开通成功';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    IF EXISTS (SELECT FROM data.tenants WHERE code='test-invalid') THEN RAISE EXCEPTION '失败请求留下租户'; END IF;
    BEGIN
        PERFORM api.provision_tenant('duplicate-login','重复管理员',p,'TEST-A-ADMIN'); RAISE EXCEPTION '接受跨租户重名管理员';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    IF EXISTS (SELECT FROM data.tenants WHERE code='duplicate-login') THEN RAISE EXCEPTION '用户名冲突仍创建了租户'; END IF;
    PERFORM api.set_tenant_status(a.tenant_id,false,1,'租户维护');
    IF NOT EXISTS (SELECT FROM data.tenants WHERE id=a.tenant_id AND NOT enabled AND session_epoch=2)
       OR NOT EXISTS (SELECT FROM data.tenants WHERE id=b.tenant_id AND enabled AND session_epoch=1) THEN
        RAISE EXCEPTION '停用没有独立推进会话代次'; END IF;
    BEGIN
        PERFORM api.set_tenant_status(a.tenant_id,true,1,'过期页面');
        RAISE EXCEPTION '接受了旧代次' USING ERRCODE='XX000';
    EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    PERFORM api.set_tenant_status(a.tenant_id,true,2,'维护完毕');
    IF NOT EXISTS (SELECT FROM data.tenants WHERE id=a.tenant_id AND enabled AND session_epoch=2) THEN
        RAISE EXCEPTION '重新启用恢复了旧代次'; END IF;
    BEGIN
        PERFORM api.set_tenant_package(a.tenant_id,gen_random_uuid(),2,'未知套餐');
        RAISE EXCEPTION '允许了未知套餐';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    PERFORM api.set_tenant_package(a.tenant_id,selected,2,'改为只读');
    IF NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=a.principal_id AND api_code='GET:/api/v1/idcl/scripts')
       OR EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=a.principal_id AND api_code IN (
           'POST:/api/v1/idcl/scripts','POST:/api/v1/idcl/scripts/test','DELETE:/api/v1/idcl/scripts/{id}'))
       OR NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=b.principal_id AND api_code='POST:/api/v1/idcl/scripts') THEN
        RAISE EXCEPTION '套餐收缩后脚本必须可读但不能保存、删除或试运行，另一租户仍可保存'; END IF;
    IF EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=a.principal_id AND api_code='POST:/api/v1/notices')
       OR NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=b.principal_id AND api_code='POST:/api/v1/notices')
       OR NOT EXISTS (SELECT FROM data.tenants WHERE id=a.tenant_id AND session_epoch=3) THEN
        RAISE EXCEPTION '套餐降级未按租户撤销权限和会话'; END IF;
    BEGIN
        PERFORM api.set_tenant_package(a.tenant_id,p,2,'过期页面');
        RAISE EXCEPTION '过期页面能覆盖套餐' USING ERRCODE='XX000';
    EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    PERFORM api.update_tenant_package(selected,1,'只改名称',ARRAY['feature.idcl.scripts.view','feature.dashboard.view'],'重命名');
    IF (SELECT session_epoch FROM data.tenants WHERE id=a.tenant_id)<>3 THEN RAISE EXCEPTION '仅改名撤销了会话'; END IF;
    BEGIN
        PERFORM api.update_tenant_package(selected,1,'旧侧栏','{}','过期');
        RAISE EXCEPTION '接受了陈旧的套餐配置' USING ERRCODE='XX000';
    EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    BEGIN
        PERFORM api.update_tenant_package(p,1,'不能更改默认套餐','{}','修改上限');
        RAISE EXCEPTION '默认套餐允许改写';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN
        PERFORM api.update_tenant_package(selected,2,'不能提升上限',ARRAY['feature.system.settings.manage'],'非法功能');
        RAISE EXCEPTION '接受了超出上限的功能';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    PERFORM api.update_tenant_package(selected,2,'只保留公告',ARRAY['feature.dashboard.view'],'撤销脚本');
    IF (SELECT session_epoch FROM data.tenants WHERE id=a.tenant_id)<>4 OR
       (SELECT session_epoch FROM data.tenants WHERE id=limited.tenant_id)<>2 OR
       (SELECT session_epoch FROM data.tenants WHERE id=b.tenant_id)<>1 OR
       EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=a.principal_id AND api_code='GET:/api/v1/idcl/scripts') THEN
        RAISE EXCEPTION '修改套餐没有按实际绑定撤销会话和权限'; END IF;
    PERFORM api.set_tenant_package(limited.tenant_id,p,2,'扩大套餐');
    IF EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=limited.principal_id AND api_code='POST:/api/v1/notices') THEN
        RAISE EXCEPTION '套餐扩大自动提升了角色授权'; END IF;
    PERFORM set_config('adms.tenant_id',b.tenant_id::text,true);
    PERFORM set_config('adms.actor_id',b.principal_id,true);
    IF (SELECT current_package_name FROM data.self_account_profile) IS DISTINCT FROM (SELECT name FROM data.tenant_packages WHERE id=p)
        THEN RAISE EXCEPTION '个人资料没有反映乙租户的实际套餐'; END IF;
    PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
    IF EXISTS (SELECT FROM data.self_account_profile) THEN RAISE EXCEPTION '错误客户上下文能读取账号套餐'; END IF;
    PERFORM set_config('adms.actor_id',a.principal_id,true);
    IF (SELECT current_package_name FROM data.self_account_profile) IS DISTINCT FROM '只保留公告'
        THEN RAISE EXCEPTION '甲租户用户读到了错误套餐或旧名称'; END IF;
    PERFORM set_config('adms.tenant_id',b.tenant_id::text,true);
    PERFORM set_config('adms.actor_id',b.principal_id,true);
    IF NOT api.set_self_login_tenant('test-B') THEN RAISE EXCEPTION '无法固定本租户'; END IF;
    PERFORM set_config('adms.tenant_id','',true);
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    IF api.change_tenant_name(b.tenant_id,'test-b','乙','  华东客户  ',1,'公司名称校正') <> '华东客户'
        THEN RAISE EXCEPTION '未返回已保存的名称'; END IF;
    IF NOT EXISTS (SELECT FROM data.tenants WHERE id=b.tenant_id AND name='华东客户' AND code='test-b' AND session_epoch=1) THEN
        RAISE EXCEPTION '修改公司名称影响了登录代码或会话代次'; END IF;
    BEGIN PERFORM api.change_tenant_name(b.tenant_id,'test-b','乙','覆盖陈旧名称',1,'并发'); RAISE EXCEPTION '覆盖了并发修改' USING ERRCODE='XX000'; EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    PERFORM api.rename_tenant(b.tenant_id,'test-b','ClientB',1,'工商名称变更');
    PERFORM set_config('adms.tenant_id',b.tenant_id::text,true);
    PERFORM set_config('adms.actor_id',b.principal_id,true);
    IF (SELECT default_tenant_code FROM data.self_account_profile) IS DISTINCT FROM 'ClientB'
       OR NOT EXISTS(SELECT FROM pg_temp.login(NULL,'test-b-admin',false) WHERE epoch=2 AND id=b.principal_id) THEN
       RAISE EXCEPTION '改码后个人偏好或省略租户的登录指向错误'; END IF;
    PERFORM set_config('adms.tenant_id','',true);
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    BEGIN PERFORM api.rename_tenant(b.tenant_id,'test-b','OtherB',2,'原代码错误'); RAISE EXCEPTION '错误的原代码确认生效' USING ERRCODE='XX000'; EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    BEGIN PERFORM api.rename_tenant(b.tenant_id,'ClientB','OtherB',1,'版本过期'); RAISE EXCEPTION '接受过期变更' USING ERRCODE='XX000'; EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    BEGIN PERFORM api.rename_tenant(b.tenant_id,'ClientB','test-a',2,'代码冲突'); RAISE EXCEPTION '接受重复代码'; EXCEPTION WHEN unique_violation THEN NULL; END;
    IF NOT EXISTS (SELECT FROM pg_temp.login('clientb','test-b-admin',false) WHERE epoch=2) OR EXISTS (SELECT FROM pg_temp.login('test-b','test-b-admin',false)) THEN RAISE EXCEPTION '改码后登录定位或代次不正确'; END IF;
    PERFORM set_config('adms.actor_id',a.principal_id,true);
    PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
    BEGIN PERFORM api.change_tenant_name(b.tenant_id,'ClientB','华东客户','跨租户',2,'越权'); RAISE EXCEPTION '客户修改他人公司名称'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.rename_tenant(a.tenant_id,'test-a','OtherA',1,'客户自行改码'); RAISE EXCEPTION '客户自行批准了改码'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    IF NOT EXISTS (SELECT FROM data.iam_user_role_bindings binding JOIN data.iam_roles r ON (r.tenant_id,r.id)=(binding.tenant_id,binding.role_id)
        WHERE binding.tenant_id=a.tenant_id AND binding.user_id=a.principal_id AND r.system_builtin AND NOT (r.assignable OR r.editable OR r.deletable)) THEN
        RAISE EXCEPTION '开通的管理员角色没有受到保护'; END IF;
    BEGIN
        PERFORM api.set_tenant_status(b.tenant_id,false,1,'越权'); RAISE EXCEPTION '租户可变更他人的状态';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN
        PERFORM api.set_tenant_package(b.tenant_id,selected,1,'越权'); RAISE EXCEPTION '租户可变更套餐';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN
        PERFORM api.update_tenant_package(selected,3,'越权','{}','改自己的套餐'); RAISE EXCEPTION '租户可改套餐定义';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    IF EXISTS(SELECT FROM data.device_groups WHERE name='DEFAULT') THEN RAISE EXCEPTION '新租户创建了无部门的默认分组'; END IF;
    BEGIN
        PERFORM api.create_tenant_package('from-tenant','越权','{}'); RAISE EXCEPTION '租户管理员创建了平台套餐';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN
        PERFORM api.provision_tenant('tenant-created','越权',p,'tenant-created-admin'); RAISE EXCEPTION '租户管理员开通成功';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
DO $$ BEGIN
    IF (SELECT count(*) FROM audit.audit_event WHERE action='tenant.name.changed' AND actor_id='user-bootstrap-admin'
        AND detail @> '{"oldName":"乙","newName":"华东客户","reason":"公司名称校正"}'::jsonb)<>1 THEN RAISE EXCEPTION '公司名称审计不完整'; END IF;
    IF (SELECT count(*) FROM audit.audit_event WHERE action='tenant.code.changed' AND actor_id='user-bootstrap-admin' AND detail @> '{"oldCode":"test-b","newCode":"ClientB"}'::jsonb)<>1 THEN RAISE EXCEPTION '改码审计不完整'; END IF;
    IF (SELECT count(*) FROM audit.audit_event WHERE action='package.updated' AND actor_id='user-bootstrap-admin')<>2 THEN RAISE EXCEPTION '套餐编辑审计异常'; END IF;
    IF (SELECT count(*) FROM audit.audit_event WHERE action='tenant.package.changed' AND actor_id='user-bootstrap-admin'
        AND aggregate_id=(SELECT id::text FROM data.tenants WHERE code='test-a'))<>1 THEN RAISE EXCEPTION '套餐变更审计异常'; END IF;
    IF (SELECT count(*) FROM audit.audit_event WHERE action='tenant.status.changed' AND actor_id='user-bootstrap-admin'
        AND aggregate_id=(SELECT id::text FROM data.tenants WHERE code='test-a'))<>2 THEN RAISE EXCEPTION '启停审计缺失或误记冲突请求'; END IF;
    IF (SELECT count(*) FROM audit.audit_event WHERE action='package.created' AND actor_id='user-bootstrap-admin'
        AND aggregate_id=(SELECT id::text FROM data.tenant_packages WHERE code='audit-only'))<>1 THEN RAISE EXCEPTION '套餐创建审计不完整'; END IF;
    IF (SELECT count(*) FROM audit.audit_event WHERE action='tenant.created' AND actor_id='user-bootstrap-admin'
        AND aggregate_id IN (SELECT id::text FROM data.tenants WHERE code IN ('test-a','ClientB')))<>2 THEN
        RAISE EXCEPTION '平台开通审计不完整'; END IF;
END $$;
DO $$
DECLARE realm uuid; epoch bigint; pkg uuid;
BEGIN
    SELECT id,session_epoch,package_id INTO STRICT realm,epoch,pkg FROM data.tenants WHERE code='MiXeD-9';
    BEGIN
        UPDATE data.tenants SET id=gen_random_uuid() WHERE id=realm;
        RAISE EXCEPTION '允许修改租户 UUID';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        INSERT INTO data.tenants(code,name,package_id) VALUES ('mixed-9','大小写冲突',pkg);
        RAISE EXCEPTION '允许复用现行代码';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    UPDATE data.tenants SET code='MIXED-9' WHERE id=realm;
    UPDATE data.tenants SET code='New-9' WHERE id=realm;
    IF NOT EXISTS (SELECT FROM data.tenants WHERE id=realm AND code='New-9' AND session_epoch=epoch+2) THEN
        RAISE EXCEPTION '改码未保留主体或未逐次推进会话代次'; END IF;
    BEGIN
        INSERT INTO data.tenants(code,name,package_id) VALUES ('mixed-9','占用旧码',pkg);
        RAISE EXCEPTION '新租户可占用历史代码';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    BEGIN
        UPDATE data.tenants SET code='Undo-9' WHERE id=realm;
        RAISE EXCEPTION '撤销改码事务' USING ERRCODE='P0999';
    EXCEPTION WHEN SQLSTATE 'P0999' THEN NULL; END;
    IF EXISTS (SELECT FROM data.reserved_tenant_codes WHERE code_key='undo-9') THEN
        RAISE EXCEPTION '已回滚的改码占用历史代码'; END IF;
END $$;
SET LOCAL ROLE provision_client;
SELECT set_config('adms.platform_scope','true',true);
DO $$
DECLARE target uuid; used uuid; tenant record;
BEGIN
    PERFORM set_config('adms.tenant_id','',true);
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    target := api.create_tenant_package('retire-unused','未用套餐',ARRAY['feature.dashboard.view']);
    used := api.create_tenant_package('retire-bound','在用套餐','{}');
    SELECT * INTO STRICT tenant FROM api.provision_tenant('retire-client','停用客户',used,'retire-client-admin');
    PERFORM api.set_tenant_status(tenant.tenant_id,false,1,'测试停用');
    BEGIN PERFORM api.delete_tenant_package(used,1,'已停用但仍绑定'); RAISE EXCEPTION '删除了停用租户的套餐';
        EXCEPTION WHEN foreign_key_violation THEN NULL; END;
    BEGIN PERFORM api.delete_tenant_package((SELECT id FROM data.tenant_packages WHERE code='default'),1,'内置'); RAISE EXCEPTION '删除了默认套餐';
        EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.delete_tenant_package(target,2,'过期'); RAISE EXCEPTION '版本不一致仍删除' USING ERRCODE='P0999';
        EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    PERFORM set_config('adms.actor_id',tenant.principal_id,true);
    BEGIN PERFORM api.delete_tenant_package(target,1,'无授权'); RAISE EXCEPTION '客户用户删除了套餐';
        EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    PERFORM api.delete_tenant_package(target,1,'淘汰未用模板');
    IF EXISTS(SELECT FROM data.tenant_packages WHERE id=target) OR EXISTS(SELECT FROM data.tenant_package_features WHERE package_id=target) THEN
        RAISE EXCEPTION '套餐删除不完整'; END IF;
END $$;
RESET ROLE;
DO $$ BEGIN
    IF (SELECT count(*) FROM audit.audit_event WHERE action='package.deleted')<>1 OR NOT EXISTS(
        SELECT FROM audit.audit_event WHERE action='package.deleted' AND actor_id='user-bootstrap-admin'
        AND detail @> '{"code":"retire-unused","reason":"淘汰未用模板","revision":1}'::jsonb) THEN RAISE EXCEPTION '套餐删除审计异常'; END IF;
END $$;
SET LOCAL ROLE provision_client;
DO $$
DECLARE a record; pack uuid; selected uuid;
BEGIN
 PERFORM set_config('adms.platform_scope','true',true);
 PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
 SELECT id INTO STRICT pack FROM data.tenant_packages WHERE code='default';
 SELECT * INTO STRICT a FROM api.provision_tenant('scope-reduced','授权甲',pack,'scope-reduced-admin');
 selected:=api.create_tenant_package('reader','脚本只读',ARRAY['feature.idcl.scripts.view','feature.usage-management.role-management.view']);
 PERFORM api.set_tenant_package(a.tenant_id,selected,1,'改为只读');
 PERFORM set_config('adms.platform_scope','false',true);
 PERFORM set_config('adms.actor_id',a.principal_id,true);
 PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
 IF NOT EXISTS (SELECT FROM data.visible_role_directory WHERE code='admin' AND can_read_detail) THEN RAISE EXCEPTION '套餐降级后所有者无法查看自己的角色'; END IF;
 IF EXISTS (SELECT FROM data.user_creation_roles c JOIN data.iam_roles r USING(tenant_id,id)
     WHERE r.tenant_role_key='tenant.owner') THEN RAISE EXCEPTION '所有者角色可被委派'; END IF;
END $$;
RESET ROLE;
ROLLBACK;
