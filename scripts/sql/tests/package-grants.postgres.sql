-- 仅供 CI 临时 PostgreSQL；复用应用读取的视图，所有测试写入在末尾回滚。
BEGIN;
SET LOCAL search_path = data, pg_catalog;
DO $$
DECLARE
    empty_package uuid;
    tenant_a uuid;
    tenant_b uuid;
    read_devices constant text := 'GET:/api/v1/my-assets/devices';
    browse_feature constant text := 'feature.my-assets.device-management.view';
    realm uuid;
    suffix text;
BEGIN
    INSERT INTO tenant_packages(code,name) VALUES ('qa-empty','空套餐') RETURNING id INTO empty_package;
    SELECT id INTO STRICT tenant_a FROM tenants WHERE code = 'default';
    INSERT INTO tenants(code,name,package_id) VALUES ('qa-b','租户乙',empty_package) RETURNING id INTO tenant_b;
    FOREACH realm IN ARRAY ARRAY[tenant_a,tenant_b] LOOP
        suffix := CASE WHEN realm = tenant_a THEN 'a' ELSE 'b' END;
        PERFORM set_config('adms.tenant_id',realm::text,true);
        INSERT INTO iam_users(id,username,created_at,updated_at) VALUES ('qa-u-'||suffix,'成员'||suffix,0,0);
        INSERT INTO iam_user_groups(id,code,name,path,depth,created_at,updated_at)
        VALUES ('qa-g-'||suffix,'qa-root','部门','/qa',0,0,0);
        INSERT INTO iam_roles(id,name,code,group_id,created_at,updated_at)
        VALUES ('qa-r-'||suffix,'只读','qa-reader','qa-g-'||suffix,0,0);
        INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at)
        VALUES ('qa-u-'||suffix,'qa-r-'||suffix,'qa-g-'||suffix,0);
        INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES ('qa-r-'||suffix,browse_feature,0);
        INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES ('qa-r-'||suffix,read_devices,0);
    END LOOP;
    IF NOT EXISTS (SELECT FROM principal_effective_apis WHERE user_id='qa-u-a' AND api_code=read_devices)
       OR EXISTS (SELECT FROM principal_effective_apis WHERE user_id='qa-u-b')
       OR EXISTS (SELECT FROM principal_role_features WHERE user_id='qa-u-b') THEN
        RAISE EXCEPTION '同名主体必须分别按自己的套餐和角色授权';
    END IF;
    PERFORM set_config('adms.tenant_id',tenant_a::text,true);
    INSERT INTO iam_roles(id,name,code,group_id,created_at,updated_at) VALUES ('qa-r-split','另一角色','qa-split','qa-g-a',0,0);
    INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES ('qa-u-a','qa-r-split','qa-g-a',0);
    UPDATE iam_role_effective_api_grants SET role_id='qa-r-split' WHERE role_id='qa-r-a';
    IF EXISTS (SELECT FROM principal_effective_apis WHERE user_id='qa-u-a') THEN
        RAISE EXCEPTION '不能用一个角色的功能补齐另一个角色的接口权限';
    END IF;
    UPDATE iam_role_effective_api_grants SET role_id='qa-r-a' WHERE role_id='qa-r-split';
    UPDATE tenants SET enabled=false WHERE id=tenant_a;
    IF EXISTS (SELECT FROM principal_effective_apis WHERE user_id='qa-u-a') THEN RAISE EXCEPTION '停用租户仍可操作'; END IF;
    UPDATE tenants SET enabled=true,package_id=empty_package WHERE id=tenant_a;
    IF EXISTS (SELECT FROM principal_role_features WHERE user_id='qa-u-a') OR EXISTS (SELECT FROM principal_effective_apis WHERE user_id='qa-u-a') THEN
        RAISE EXCEPTION '撤销套餐未同步收回菜单和 API';
    END IF;
    BEGIN
        INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES ('qa-u-a','qa-r-b','qa-g-a',0);
        RAISE EXCEPTION '跨租户角色绑定未拒绝';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
END;
$$;
ROLLBACK;
