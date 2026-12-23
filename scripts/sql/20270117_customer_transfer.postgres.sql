-- 将客户转给运营员工不授予任何客户内部权限。主管不能从本人、全量或自定义范围借用另一角色的动作。
CREATE FUNCTION data.customer_transfer_departments() RETURNS TABLE(role_id text,department_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    WITH RECURSIVE tree(rid,did) AS (
        SELECT r.id,g.id FROM data.tenants t
        JOIN data.iam_user_role_bindings b ON b.tenant_id=t.id AND b.user_id=nullif(current_setting('adms.actor_id',true),'')
        JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id) AND r.data_scope=2
        JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id) AND g.status AND NOT g.hidden
        JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
        JOIN data.principal_role_features f ON (f.tenant_id,f.user_id,f.role_id)=(b.tenant_id,b.user_id,b.role_id)
        JOIN data.iam_feature_api_links l ON l.feature_key=f.feature_key
        JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(r.id,l.api_code)
        WHERE t.id=data.session_tenant() AND t.enabled AND t.is_system AND f.feature_key='feature.system.customer-operations.transfer'
          AND l.api_code='POST:/api/v1/tenant/customers/{id}/transfer'
        UNION SELECT p.rid,g.id FROM tree p JOIN data.iam_user_groups g ON g.parent_id=p.did AND g.tenant_id=data.session_tenant() AND g.status AND NOT g.hidden
    ) SELECT rid::text,did::text FROM tree;
$$;
REVOKE ALL ON FUNCTION data.customer_transfer_departments() FROM PUBLIC;

CREATE FUNCTION api.transfer_customer_asset(p_code text,p_revision bigint,p_recipient text,p_reason text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true); customer uuid; canonical_code text;
    prior data.customer_asset_assignments%ROWTYPE; employee text; department text;
BEGIN
    IF p_code IS NULL OR octet_length(p_code) NOT BETWEEN 1 AND 64 OR p_revision IS NULL OR p_revision<1 OR p_recipient IS NULL OR octet_length(p_recipient) NOT BETWEEN 1 AND 128 OR p_recipient ~ '[[:cntrl:]]'
      OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    SELECT t.id,t.code INTO customer,canonical_code FROM data.tenants t JOIN data.customer_asset_assignments a ON a.customer_id=t.id AND a.operator_tenant=realm
        WHERE data.has_jurisdiction(t.id,actor,'manage') AND NOT t.is_system AND lower(t.code COLLATE "C")=lower(p_code COLLATE "C") AND EXISTS (SELECT FROM data.customer_transfer_departments() s WHERE s.department_id=a.department_id) FOR UPDATE OF t;
    IF customer IS NULL THEN RAISE insufficient_privilege; END IF;
    SELECT * INTO STRICT prior FROM data.customer_asset_assignments WHERE customer_id=customer AND operator_tenant=realm FOR UPDATE;
    -- 拿到与平台分配相同的客户锁后，重新检查原部门和接收人的主部门属于同一角色。
    WITH scopes AS MATERIALIZED (SELECT * FROM data.customer_transfer_departments())
    SELECT u.id,m.group_id INTO employee,department FROM data.iam_users u JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id)=(u.tenant_id,u.id) AND m.primary_group
      WHERE u.tenant_id=realm AND u.status AND NOT u.bootstrap_admin AND u.id<>actor AND lower(u.username COLLATE "C")=lower(p_recipient COLLATE "C")
      AND EXISTS (SELECT FROM data.principal_role_features f JOIN data.iam_role_effective_api_grants e ON e.role_id=f.role_id
                  JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,e.api_code)
                  JOIN data.iam_roles r ON (r.id,r.tenant_id)=(f.role_id,f.tenant_id)
                  WHERE f.tenant_id=realm AND f.user_id=u.id AND r.group_id=m.group_id AND f.feature_key='feature.system.customer-operations.view' AND e.api_code='GET:/api/v1/tenant/customers')
      AND EXISTS (SELECT FROM scopes src JOIN scopes dst USING(role_id) WHERE src.department_id=prior.department_id AND dst.department_id=m.group_id) FOR SHARE OF u,m;
    IF employee IS NULL THEN RAISE insufficient_privilege; END IF;
    IF prior.revision<>p_revision THEN RAISE EXCEPTION '客户归属已变更'; END IF;
    IF (prior.department_id,prior.employee_id) IS NOT DISTINCT FROM (department,employee) THEN RAISE invalid_parameter_value; END IF;
    UPDATE data.customer_asset_assignments SET department_id=department,employee_id=employee,revision=revision+1 WHERE customer_id=customer;
    PERFORM audit.append_command_audit('customer.asset.transfer','tenant',customer::text,jsonb_build_object('targetTenantId',customer,'targetTenantCode',canonical_code,'reason',btrim(p_reason),'revision',p_revision+1,
        'before',jsonb_build_object('departmentId',prior.department_id,'employeeId',prior.employee_id),'after',jsonb_build_object('departmentId',department,'employeeId',employee)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN p_revision+1;
END $$;
REVOKE ALL ON FUNCTION api.transfer_customer_asset(text,bigint,text,text) FROM PUBLIC;

-- 主管另持一个只含转交动作的部门角色，既有跟进角色和同部门员工的权限不变。
CREATE FUNCTION api.provision_transfer_supervisor(p_department text,p_username text,p_reason text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE uid text; rid text; realm uuid; role_code text:='operator-transfer-'||p_department; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
    feature constant text:='feature.system.customer-operations.transfer'; endpoint constant text:='POST:/api/v1/tenant/customers/{id}/transfer';
BEGIN
    uid:=api.provision_customer_operator(p_department,p_username,2,p_reason,true);
    SELECT t.id INTO STRICT realm FROM data.tenants t JOIN data.tenant_package_features pf ON pf.package_id=t.package_id AND pf.feature_key=feature WHERE t.is_system AND t.enabled FOR SHARE OF t,pf;
    SELECT id INTO rid FROM data.iam_roles WHERE tenant_id=realm AND code=role_code AND group_id=p_department AND data_scope=2 AND system_builtin AND status AND NOT(editable OR deletable OR assignable) FOR SHARE;
    IF NOT FOUND THEN
        rid:=gen_random_uuid()::text;
        INSERT INTO data.iam_roles(tenant_id,id,name,code,group_id,data_scope,system_builtin,editable,deletable,assignable,created_at,updated_at) VALUES(realm,rid,'部门客户转交',role_code,p_department,2,true,false,false,false,ts,ts);
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES(rid,feature,ts);
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(rid,endpoint,ts);
    ELSIF (SELECT array_agg(feature_key::text) FROM data.iam_role_feature_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY[feature]
       OR (SELECT array_agg(api_code::text) FROM data.iam_role_effective_api_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY[endpoint]
       OR EXISTS (SELECT FROM data.iam_role_api_overrides WHERE role_id=rid) THEN RAISE insufficient_privilege;
    END IF;
    INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at) VALUES(realm,uid,rid,p_department,ts);
    PERFORM audit.append_command_audit('operator.transfer.authorized','user',uid,jsonb_build_object('departmentId',p_department,'roleId',rid,'reason',btrim(p_reason)),ts);
    RETURN uid;
END $$;
REVOKE ALL ON FUNCTION api.provision_transfer_supervisor(text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.operator_customer_directory(p_query text,p_enabled boolean,p_limit integer,p_offset bigint)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    WITH page AS MATERIALIZED (
        SELECT data.operator_customer_page('feature.system.customer-operations.view','GET:/api/v1/tenant/customers',NULL,p_query,p_enabled,p_limit,p_offset) AS payload
    ), transferable AS MATERIALIZED (SELECT DISTINCT department_id FROM data.customer_transfer_departments())
    SELECT jsonb_set(payload,'{list}',coalesce((
        SELECT jsonb_agg(item || jsonb_build_object('canTransfer',EXISTS (SELECT FROM transferable x WHERE x.department_id=a.department_id),'activeAccountCount',(
            SELECT count(*) FROM data.iam_users u WHERE u.tenant_id=c.id AND u.status
        )) ORDER BY position)
        FROM jsonb_array_elements(payload->'list') WITH ORDINALITY AS rows(item,position)
        JOIN data.tenants c ON c.code=item->>'code' JOIN data.customer_asset_assignments a ON a.customer_id=c.id AND a.operator_tenant=data.session_tenant()
    ),'[]'::jsonb)) FROM page;
$$;
