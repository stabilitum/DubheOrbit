-- 同一次开通只创建一个主体；提案和套餐仍分别绑定各自部门角色并独立审计。
CREATE FUNCTION api.provision_proposal_supervisor(p_department text,p_username text,p_reason text,p_include_package boolean) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE uid text; rid text; realm uuid; role_code text:='operator-propose-'||p_department; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
    feature constant text:='feature.system.customer-operations.propose-code'; endpoint constant text:='POST:/api/v1/tenant/customers/{id}/code-requests';
BEGIN
    IF p_include_package IS NULL THEN RAISE invalid_parameter_value; END IF;
    IF p_include_package THEN
        uid:=api.provision_package_supervisor(p_department,p_username,p_reason);
    ELSE
        uid:=api.provision_transfer_supervisor(p_department,p_username,p_reason);
    END IF;
    SELECT t.id INTO STRICT realm FROM data.tenants t JOIN data.tenant_package_features pf ON pf.package_id=t.package_id AND pf.feature_key=feature WHERE t.is_system AND t.enabled FOR SHARE OF t,pf;
    SELECT id INTO rid FROM data.iam_roles WHERE tenant_id=realm AND code=role_code AND group_id=p_department AND data_scope=2 AND system_builtin AND status AND NOT(editable OR deletable OR assignable) FOR SHARE;
    IF NOT FOUND THEN
        rid:=gen_random_uuid()::text;
        INSERT INTO data.iam_roles(tenant_id,id,name,code,group_id,data_scope,system_builtin,editable,deletable,assignable,created_at,updated_at) VALUES(realm,rid,'部门客户改码提案',role_code,p_department,2,true,false,false,false,ts,ts);
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES(rid,feature,ts);
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(rid,endpoint,ts);
    ELSIF (SELECT array_agg(feature_key::text) FROM data.iam_role_feature_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY[feature]
       OR (SELECT array_agg(api_code::text) FROM data.iam_role_effective_api_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY[endpoint]
       OR EXISTS (SELECT FROM data.iam_role_api_overrides WHERE role_id=rid) THEN RAISE insufficient_privilege;
    END IF;
    INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at) VALUES(realm,uid,rid,p_department,ts);
    PERFORM audit.append_command_audit('operator.proposal.authorized','user',uid,jsonb_build_object('departmentId',p_department,'roleId',rid,'reason',btrim(p_reason)),ts);
    RETURN uid;
END $$;
REVOKE ALL ON FUNCTION api.provision_proposal_supervisor(text,text,text,boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.provision_proposal_supervisor(p_department text,p_username text,p_reason text) RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT api.provision_proposal_supervisor(p_department,p_username,p_reason,false);
$$;
