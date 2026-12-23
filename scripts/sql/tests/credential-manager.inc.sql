-- 为夹具操作者授予凭据维护所需的最小角色和功能，不扩大设备读写范围。
CREATE OR REPLACE FUNCTION pg_temp.credential_manager(member_id text) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE realm uuid:=data.session_tenant(); department text:=data.asset_user_department(realm,member_id); role_key text;
BEGIN
    SELECT id INTO role_key FROM data.iam_roles WHERE tenant_id=realm AND tenant_role_key='dept.manager';
    IF role_key IS NULL THEN
        role_key:=gen_random_uuid()::text;
        INSERT INTO data.iam_roles(id,name,code,group_id,system_builtin,created_at,updated_at)
            VALUES(role_key,'凭据测试主管','dept.manager',department,true,0,0);
    ELSE
        -- 默认租户已有完整主管授权，回滚型夹具只保留本用例需要的凭据权限。
        DELETE FROM data.iam_role_effective_api_grants WHERE role_id=role_key;
        DELETE FROM data.iam_role_feature_grants WHERE role_id=role_key;
    END IF;
    INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at)
        VALUES(member_id,role_key,department,0) ON CONFLICT DO NOTHING;
    INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
        SELECT role_key,f.feature_key,0 FROM data.iam_feature_catalog f
        WHERE f.feature_key LIKE 'feature.my-assets.credential-management.%' OR f.feature_key='asset.credential.use'
        ON CONFLICT DO NOTHING;
    INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
        SELECT role_key,l.api_code,0 FROM data.iam_feature_api_links l
        WHERE l.feature_key LIKE 'feature.my-assets.credential-management.%' ON CONFLICT DO NOTHING;
END $$;
