CREATE FUNCTION data.lock_customer_action_role(realm uuid, actor text, customer uuid, expected_revision bigint, original_role text, feature text, endpoint text) RETURNS text
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE department text; parent text; rid text; visited text[]:='{}';
BEGIN
    SELECT a.department_id INTO department FROM data.customer_asset_assignments a
      WHERE data.has_jurisdiction(customer,actor,'manage') AND a.customer_id=customer AND a.operator_tenant=realm AND a.revision=expected_revision FOR SHARE;
    WHILE department IS NOT NULL AND NOT department=ANY(visited) LOOP
        SELECT g.parent_id INTO parent FROM data.iam_user_groups g WHERE g.tenant_id=realm AND g.id=department AND g.status AND NOT g.hidden FOR SHARE;
        IF NOT FOUND THEN RETURN NULL; END IF;
        SELECT r.id INTO rid FROM data.tenants t JOIN data.iam_users u ON u.tenant_id=t.id AND u.status
          JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id)=(u.tenant_id,u.id)
          JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id) AND r.status AND r.data_scope=2
          JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
          JOIN data.iam_role_feature_grants f ON f.role_id=r.id AND f.feature_key=feature
          JOIN data.tenant_package_features pf ON (pf.package_id,pf.feature_key)=(t.package_id,f.feature_key)
          JOIN data.iam_feature_api_links l ON l.feature_key=f.feature_key AND l.api_code=endpoint
          JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(r.id,l.api_code)
          WHERE t.id=realm AND t.is_system AND t.enabled AND u.id=actor AND b.group_id=department AND (original_role IS NULL OR r.id=original_role)
          ORDER BY r.id LIMIT 1 FOR SHARE OF t,u,b,r,m,f,pf,l,e;
        IF FOUND THEN RETURN rid; END IF;
        visited:=array_append(visited,department); department:=parent;
    END LOOP;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.lock_customer_action_role(uuid,text,uuid,bigint,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION data.lock_customer_code_proposer(realm uuid, actor text, customer uuid, expected_revision bigint, original_role text) RETURNS text LANGUAGE sql SET search_path=pg_catalog AS $$
    SELECT data.lock_customer_action_role(realm,actor,customer,expected_revision,original_role,'feature.system.customer-operations.propose-code','POST:/api/v1/tenant/customers/{id}/code-requests');
$$;
REVOKE ALL ON FUNCTION data.lock_customer_code_proposer(uuid,text,uuid,bigint,text) FROM PUBLIC;

CREATE FUNCTION api.provision_package_supervisor(p_department text,p_username text,p_reason text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE uid text; rid text; realm uuid; role_code text:='operator-package-'||p_department; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
    feature constant text:='feature.system.customer-operations.package'; endpoint constant text:='POST:/api/v1/tenant/customers/{id}/package';
BEGIN
    uid:=api.provision_transfer_supervisor(p_department,p_username,p_reason);
    SELECT t.id INTO STRICT realm FROM data.tenants t JOIN data.tenant_package_features pf ON pf.package_id=t.package_id AND pf.feature_key=feature WHERE t.is_system AND t.enabled FOR SHARE OF t,pf;
    SELECT id INTO rid FROM data.iam_roles WHERE tenant_id=realm AND code=role_code AND group_id=p_department AND data_scope=2 AND system_builtin AND status AND NOT(editable OR deletable OR assignable) FOR SHARE;
    IF NOT FOUND THEN
        rid:=gen_random_uuid()::text;
        INSERT INTO data.iam_roles(tenant_id,id,name,code,group_id,data_scope,system_builtin,editable,deletable,assignable,created_at,updated_at) VALUES(realm,rid,'部门客户套餐切换',role_code,p_department,2,true,false,false,false,ts,ts);
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES(rid,feature,ts);
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(rid,endpoint,ts),(rid,'GET:/api/v1/tenant/customers/{id}/package',ts);
    ELSIF (SELECT array_agg(feature_key::text) FROM data.iam_role_feature_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY[feature]
       OR (SELECT array_agg(api_code::text ORDER BY api_code) FROM data.iam_role_effective_api_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY['GET:/api/v1/tenant/customers/{id}/package',endpoint]
       OR EXISTS (SELECT FROM data.iam_role_api_overrides WHERE role_id=rid) THEN RAISE insufficient_privilege;
    END IF;
    INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at) VALUES(realm,uid,rid,p_department,ts);
    PERFORM audit.append_command_audit('operator.package.authorized','user',uid,jsonb_build_object('departmentId',p_department,'roleId',rid,'reason',btrim(p_reason)),ts);
    RETURN uid;
END $$;
REVOKE ALL ON FUNCTION api.provision_package_supervisor(text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.operator_customer_directory(p_query text,p_enabled boolean,p_limit integer,p_offset bigint)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    WITH page AS MATERIALIZED (
        SELECT data.operator_customer_page('feature.system.customer-operations.view','GET:/api/v1/tenant/customers',NULL,p_query,p_enabled,p_limit,p_offset) AS payload
    ), transferable AS MATERIALIZED (SELECT DISTINCT department_id FROM data.customer_transfer_departments()),
    changing AS MATERIALIZED (SELECT DISTINCT department_id FROM data.operator_action_departments('feature.system.customer-operations.package','POST:/api/v1/tenant/customers/{id}/package')),
    proposals AS MATERIALIZED (SELECT DISTINCT department_id FROM data.operator_action_departments('feature.system.customer-operations.propose-code','POST:/api/v1/tenant/customers/{id}/code-requests'))
    SELECT jsonb_set(payload,'{list}',coalesce((
        SELECT jsonb_agg(item || jsonb_build_object('canChangePackage',c.enabled AND EXISTS (SELECT FROM changing p WHERE p.department_id=a.department_id),'sessionEpoch',c.session_epoch::text,'canProposeCode',c.enabled AND EXISTS (SELECT FROM proposals p WHERE p.department_id=a.department_id),'canTransfer',EXISTS (SELECT FROM transferable x WHERE x.department_id=a.department_id),'activeAccountCount',(
            SELECT count(*) FROM data.iam_users u WHERE u.tenant_id=c.id AND u.status
        )) ORDER BY position)
        FROM jsonb_array_elements(payload->'list') WITH ORDINALITY AS rows(item,position)
        JOIN data.tenants c ON c.code=item->>'code' JOIN data.customer_asset_assignments a ON a.customer_id=c.id AND a.operator_tenant=data.session_tenant()
    ),'[]'::jsonb)) FROM page;
$$;

CREATE FUNCTION api.customer_package_options(p_code text,p_query text,p_limit integer,p_offset bigint) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE current_package uuid; result jsonb;
BEGIN
    IF p_query IS NULL OR length(p_query)>128 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset<0 THEN RAISE invalid_parameter_value; END IF;
    SELECT c.package_id INTO current_package FROM data.tenants c JOIN data.customer_asset_assignments a ON a.customer_id=c.id AND a.operator_tenant=data.session_tenant()
        WHERE data.has_jurisdiction(c.id,current_setting('adms.actor_id',true),'manage') AND lower(c.code COLLATE "C")=lower(p_code COLLATE "C") AND c.enabled AND NOT c.is_system AND EXISTS (SELECT FROM data.operator_action_departments('feature.system.customer-operations.package','GET:/api/v1/tenant/customers/{id}/package') s WHERE s.department_id=a.department_id);
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    WITH choices AS MATERIALIZED (SELECT id,code,name FROM data.tenant_packages WHERE id<>current_package AND (strpos(lower(name),lower(p_query))>0 OR strpos(lower(code),lower(p_query))>0)),
        page AS (SELECT * FROM choices ORDER BY code LIMIT p_limit OFFSET p_offset)
    SELECT jsonb_build_object('list',coalesce((SELECT jsonb_agg(to_jsonb(page) ORDER BY code) FROM page),'[]'::jsonb),'total',(SELECT count(*) FROM choices)) INTO result;
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.customer_package_options(text,text,integer,bigint) FROM PUBLIC;

CREATE FUNCTION api.change_customer_package(p_code text,p_revision bigint,p_epoch bigint,p_package uuid,p_reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE; realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true); rid text;
BEGIN
    IF p_package IS NULL OR p_revision IS NULL OR p_revision<1 OR p_epoch IS NULL OR p_epoch<1 OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    -- 与平台套餐编辑采用相同锁顺序，但不授予平台函数或客户内部身份。
    PERFORM FROM data.tenant_packages WHERE id=p_package FOR SHARE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    SELECT c.* INTO t FROM data.tenants c JOIN data.customer_asset_assignments a ON a.customer_id=c.id AND a.operator_tenant=realm
      WHERE data.has_jurisdiction(c.id,current_setting('adms.actor_id',true),'manage') AND lower(c.code COLLATE "C")=lower(p_code COLLATE "C") AND c.enabled AND NOT c.is_system AND EXISTS (SELECT FROM data.operator_action_departments('feature.system.customer-operations.package','POST:/api/v1/tenant/customers/{id}/package') s WHERE s.department_id=a.department_id) FOR UPDATE OF c;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    rid:=data.lock_customer_action_role(realm,actor,t.id,p_revision,NULL,'feature.system.customer-operations.package','POST:/api/v1/tenant/customers/{id}/package');
    IF rid IS NULL THEN RAISE insufficient_privilege; END IF;
    IF t.session_epoch<>p_epoch OR t.package_id=p_package THEN RAISE EXCEPTION 'stale package'; END IF;
    UPDATE data.tenants SET package_id=p_package WHERE id=t.id;
    PERFORM audit.append_command_audit('tenant.package.changed','tenant',t.id::text,jsonb_build_object('targetTenantCode',t.code,'operatorTenantId',realm,'operatorId',actor,'roleId',rid,'assignmentRevision',p_revision,'oldPackageId',t.package_id,'newPackageId',p_package,'reason',btrim(p_reason)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
END $$;
REVOKE ALL ON FUNCTION api.change_customer_package(text,bigint,bigint,uuid,text) FROM PUBLIC;
