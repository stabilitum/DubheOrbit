-- 在系统租户内授予客户名册的只读角色；部门与预设角色一起上锁以序列化首次创建。
CREATE FUNCTION api.provision_directory_operator(p_department text,p_username text,p_scope integer,p_reason text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid; rid text; uid text:=gen_random_uuid()::text; role_code text; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=current_setting('adms.actor_id',true)) THEN RAISE insufficient_privilege; END IF;
    IF p_scope IS NULL OR p_scope NOT IN (2,4) OR p_department IS NULL OR length(p_department) NOT BETWEEN 1 AND 64 OR p_username IS NULL OR octet_length(btrim(p_username)) NOT BETWEEN 1 AND 128 OR p_username ~ '[[:cntrl:]]' OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    SELECT t.id INTO STRICT realm FROM data.tenants t JOIN data.tenant_package_features pf ON pf.package_id=t.package_id AND pf.feature_key='feature.system.customer-operations.view' WHERE t.enabled AND t.is_system FOR SHARE OF t,pf;
    PERFORM FROM data.iam_user_groups WHERE tenant_id=realm AND id=p_department AND status AND allow_member_bind AND NOT hidden AND NOT system_builtin FOR UPDATE;
    IF NOT FOUND THEN RAISE no_data_found; END IF;
    role_code:='operator-directory-'||p_scope||'-'||p_department;
    SELECT id INTO rid FROM data.iam_roles WHERE tenant_id=realm AND code=role_code AND group_id=p_department AND data_scope=p_scope AND system_builtin AND status AND NOT (editable OR deletable OR assignable) FOR SHARE;
    IF NOT FOUND THEN
        rid:=gen_random_uuid()::text;
        INSERT INTO data.iam_roles(tenant_id,id,name,code,group_id,data_scope,system_builtin,editable,deletable,assignable,created_at,updated_at)
        VALUES(realm,rid,CASE p_scope WHEN 2 THEN '部门客户名册' ELSE '本人客户名册' END,role_code,p_department,p_scope,true,false,false,false,ts,ts);
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES(rid,'feature.system.customer-operations.view',ts);
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(rid,'GET:/api/v1/tenant/customers',ts);
    ELSIF (SELECT array_agg(feature_key::text) FROM data.iam_role_feature_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY['feature.system.customer-operations.view']
       OR (SELECT array_agg(api_code::text) FROM data.iam_role_effective_api_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY['GET:/api/v1/tenant/customers']
       OR EXISTS (SELECT FROM data.iam_role_api_overrides WHERE role_id=rid) THEN
        RAISE insufficient_privilege;
    END IF;
    INSERT INTO data.iam_users(tenant_id,id,username,created_at,updated_at) VALUES(realm,uid,btrim(p_username),ts,ts);
    INSERT INTO data.iam_user_group_members(tenant_id,user_id,group_id,primary_group,created_at) VALUES(realm,uid,p_department,true,ts);
    INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at) VALUES(realm,uid,rid,p_department,ts);
    PERFORM audit.append_command_audit('operator.directory.account.created','user',uid,jsonb_build_object('departmentId',p_department,'targetTenantId',realm,'roleId',rid,'scope',p_scope,'reason',btrim(p_reason)),ts);
    RETURN uid;
END $$;
REVOKE ALL ON FUNCTION api.provision_directory_operator(text,text,integer,text) FROM PUBLIC;
