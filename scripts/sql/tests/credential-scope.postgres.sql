BEGIN;
INSERT INTO data.tenants(code,name,package_id) SELECT 'credential-qa','凭据范围',package_id FROM data.tenants WHERE code='default';
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='credential-qa'),true);
INSERT INTO data.iam_user_groups(id,name,code,parent_id,path,depth,created_at,updated_at) VALUES
    ('c-root','根','root',NULL,'/root',0,0,0),('c-home','本部','home','c-root','/root/home',1,0,0),
    ('c-leaf','下级','leaf','c-home','/root/home/leaf',2,0,0),('c-peer','旁支','peer','c-root','/root/peer',1,0,0);
INSERT INTO data.iam_users(id,username,created_at,updated_at) SELECT 'c-'||code,'凭据'||code,0,0
    FROM unnest(ARRAY['owner','admin','auditor','manager','member','peer']) code;
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES
    ('c-owner','c-root',0),('c-admin','c-root',0),('c-auditor','c-root',0),('c-manager','c-home',0),
    ('c-member','c-leaf',0),('c-peer','c-peer',0);
INSERT INTO data.iam_roles(id,name,code,group_id,system_builtin,created_at,updated_at)
    SELECT 'cr-'||k,k,code,'c-root',true,0,0 FROM (VALUES ('owner','tenant.owner'),('admin','tenant.admin'),
        ('auditor','tenant.auditor'),('member','tenant.member'),('manager','dept.manager')) r(k,code);
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at)
    SELECT 'c-'||k,'cr-'||k,m.group_id,0 FROM unnest(ARRAY['owner','admin','auditor','member','manager']) k
    JOIN data.iam_user_group_members m ON m.user_id='c-'||k;
-- 同时给普通成员错误委派凭据功能，职责上限仍必须拦截。
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
    SELECT r.id,c.feature_key,0 FROM data.iam_roles r CROSS JOIN data.iam_feature_catalog c
    WHERE r.tenant_id=data.session_tenant() AND r.id LIKE 'cr-%'
      AND c.feature_key LIKE 'feature.my-assets.credential-management.%'
      AND (r.code<>'tenant.auditor' OR c.feature_key='feature.my-assets.credential-management.view');
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
    SELECT DISTINCT g.role_id,l.api_code,0 FROM data.iam_role_feature_grants g JOIN data.iam_feature_api_links l USING(feature_key)
    WHERE g.role_id LIKE 'cr-%';
DO $$ DECLARE member text; BEGIN
    FOREACH member IN ARRAY ARRAY['manager','member','peer'] LOOP
        PERFORM set_config('adms.actor_id','c-'||member,true);
        INSERT INTO data.device_credentials(id,category,protocol,auth_type,type,name,username,created_at,updated_at)
            VALUES('cc-'||member,'device-auth','ssh','password','password',member,member,0,0);
    END LOOP;
END $$;
CREATE ROLE credential_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA api,data TO credential_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO credential_runtime;
REVOKE ALL ON data.device_credentials,data.device_method_bindings FROM credential_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO credential_runtime;
SET LOCAL ROLE credential_runtime;
DO $$ DECLARE member text; BEGIN
    FOREACH member IN ARRAY ARRAY['owner','admin','auditor'] LOOP
        PERFORM set_config('adms.actor_id','c-'||member,true);
        IF (SELECT count(*) FROM data.credential_metadata)<>3 OR EXISTS (
            SELECT FROM data.credential_metadata WHERE can_manage IS DISTINCT FROM (member<>'auditor')) THEN
            RAISE EXCEPTION '内置角色凭据范围错误 %',member; END IF;
    END LOOP;
    IF api.delete_device_credential('cc-member') OR EXISTS(SELECT FROM data.credential_metadata WHERE can_bind) THEN
        RAISE EXCEPTION '审计员可删除或绑定凭据'; END IF;
    PERFORM set_config('adms.actor_id','c-manager',true);
    IF (SELECT array_agg(id::text ORDER BY id) FROM data.credential_metadata) IS DISTINCT FROM ARRAY['cc-manager','cc-member'] THEN
        RAISE EXCEPTION '主管未按实际绑定部门的子树隔离凭据'; END IF;
    PERFORM set_config('adms.actor_id','c-member',true);
    IF EXISTS(SELECT FROM data.credential_metadata) OR api.delete_device_credential('cc-member') THEN
        RAISE EXCEPTION '普通成员能够枚举或删除凭据'; END IF;
    BEGIN
        PERFORM api.create_device_credential('cc-forbidden','device-auth','ssh','password','新凭据',NULL,'成员',NULL,NULL,0);
        RAISE EXCEPTION '普通成员可新建独立凭据';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM encrypted_password FROM data.device_credentials;
        RAISE EXCEPTION '运行账户可直接查询凭据密文'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
UPDATE data.iam_users SET default_scope='DEPT_SUBTREE' WHERE id='c-manager';
SELECT set_config('adms.actor_id','c-manager',true);
SET LOCAL ROLE credential_runtime;
DO $$ BEGIN
    IF (SELECT array_agg(id::text ORDER BY id) FROM data.credential_metadata) IS DISTINCT FROM ARRAY['cc-manager','cc-member']
       OR api.delete_device_credential('cc-peer') THEN RAISE EXCEPTION '主管子树凭据范围不正确'; END IF;
END $$;
ROLLBACK;
