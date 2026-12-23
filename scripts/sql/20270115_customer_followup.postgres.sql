-- 客户归属属于运营域。只返回运营目录字段，不授予租户内业务访问权。
CREATE FUNCTION data.operator_customer_page(p_feature text,p_api text,p_code text,p_query text,p_enabled boolean,p_limit integer,p_offset bigint)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),''); result jsonb;
BEGIN
    IF p_query IS NULL OR length(p_query)>128 OR p_query ~ '[[:cntrl:]]' OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 99999900 THEN RAISE invalid_parameter_value; END IF;
    IF NOT EXISTS (SELECT FROM data.tenants WHERE id=realm AND is_system AND enabled) THEN RAISE insufficient_privilege; END IF;
    WITH RECURSIVE bindings AS MATERIALIZED (
        SELECT DISTINCT r.id,r.data_scope,b.group_id FROM data.iam_user_role_bindings b
        JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id)
        JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
        JOIN data.principal_role_features f ON (f.tenant_id,f.user_id,f.role_id)=(b.tenant_id,b.user_id,b.role_id)
        JOIN data.iam_feature_api_links l ON l.feature_key=f.feature_key
        JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(r.id,l.api_code)
        WHERE b.tenant_id=realm AND b.user_id=actor AND f.feature_key=p_feature
          AND l.api_code=p_api
    ), tree(id,expand) AS (
        SELECT g.id,b.data_scope IN (1,2) FROM bindings b JOIN data.iam_user_groups g ON g.tenant_id=realm AND g.status AND NOT g.hidden
        WHERE (b.data_scope=1 AND g.parent_id IS NULL) OR (b.data_scope IN (2,3) AND g.id=b.group_id)
           OR (b.data_scope=5 AND EXISTS (SELECT FROM data.role_selected_departments d WHERE (d.tenant_id,d.role_id,d.group_id)=(realm,b.id,g.id)))
        UNION SELECT g.id,true FROM tree parent JOIN data.iam_user_groups g ON g.tenant_id=realm AND g.parent_id=parent.id
        WHERE parent.expand AND g.status AND NOT g.hidden
    ), matching AS MATERIALIZED (
        SELECT a.revision::text AS "assignmentRevision",c.code,c.name,c.enabled,p.name AS "packageName" FROM data.customer_asset_assignments a
        JOIN data.tenants c ON c.id=a.customer_id AND NOT c.is_system JOIN data.tenant_packages p ON p.id=c.package_id
        JOIN data.iam_user_groups d ON (d.tenant_id,d.id)=(realm,a.department_id) AND d.status AND NOT d.hidden
        WHERE a.operator_tenant=realm AND data.has_jurisdiction(c.id,actor,'manage') AND (EXISTS (SELECT FROM tree WHERE id=a.department_id) OR
          (a.employee_id=actor AND EXISTS (SELECT FROM bindings b WHERE b.data_scope=4 AND b.group_id=a.department_id)))
          AND (p_code IS NULL OR lower(c.code COLLATE "C")=lower(p_code COLLATE "C")) AND (p_enabled IS NULL OR c.enabled=p_enabled) AND (strpos(lower(c.name),lower(p_query))>0 OR strpos(lower(c.code COLLATE "C"),lower(p_query COLLATE "C"))>0)
    ), page AS (SELECT * FROM matching ORDER BY code LIMIT p_limit OFFSET p_offset)
    SELECT CASE WHEN EXISTS (SELECT FROM bindings) THEN jsonb_build_object('total',(SELECT count(*) FROM matching),'list',coalesce((SELECT jsonb_agg(to_jsonb(page) ORDER BY code) FROM page),'[]'::jsonb)) END INTO result;
    IF result IS NULL THEN RAISE insufficient_privilege; END IF;
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION data.operator_customer_page(text,text,text,text,boolean,integer,bigint) FROM PUBLIC;
CREATE OR REPLACE FUNCTION api.operator_customer_directory(p_query text,p_enabled boolean,p_limit integer,p_offset bigint)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT data.operator_customer_page('feature.system.customer-operations.view','GET:/api/v1/tenant/customers',NULL,p_query,p_enabled,p_limit,p_offset);
$$;

CREATE TABLE data.customer_followups (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    customer_id uuid NOT NULL REFERENCES data.tenants(id),
    operator_tenant uuid NOT NULL REFERENCES data.tenants(id),
    assignment_revision bigint NOT NULL CHECK (assignment_revision>0),
    actor_id text NOT NULL,
    actor_name text NOT NULL,
    note text NOT NULL CHECK (length(note) BETWEEN 1 AND 2000),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX customer_followups_page ON data.customer_followups(operator_tenant,customer_id,id DESC);
ALTER TABLE data.customer_followups ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.customer_followups FORCE ROW LEVEL SECURITY;
CREATE POLICY followups_owner ON data.customer_followups TO CURRENT_USER USING (true) WITH CHECK (true);

CREATE FUNCTION api.customer_followups(p_code text,p_before bigint) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); result jsonb;
BEGIN
    IF p_code IS NULL OR p_code !~ '^[A-Za-z][A-Za-z0-9_-]{0,47}$' OR p_before<=0 THEN RAISE invalid_parameter_value; END IF;
    IF data.operator_customer_page('feature.system.customer-operations.followup','GET:/api/v1/tenant/customers/{id}/followups',p_code,'',NULL,1,0)->>'total'<>'1' THEN RAISE insufficient_privilege; END IF;
    WITH page AS (SELECT f.id,f.actor_name AS author,f.created_at AS "createdAt",f.note FROM data.customer_followups f
        JOIN data.tenants c ON c.id=f.customer_id AND lower(c.code COLLATE "C")=lower(p_code COLLATE "C") WHERE f.operator_tenant=realm AND (p_before IS NULL OR f.id<p_before) ORDER BY f.id DESC LIMIT 21),
        visible AS (SELECT * FROM page ORDER BY id DESC LIMIT 20)
    SELECT jsonb_build_object('list',coalesce((SELECT jsonb_agg((to_jsonb(v)||jsonb_build_object('id',v.id::text)) ORDER BY v.id DESC) FROM visible v),'[]'::jsonb),
        'next',CASE WHEN (SELECT count(*) FROM page)>20 THEN (SELECT min(id)::text FROM visible) END) INTO result;
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.customer_followups(text,bigint) FROM PUBLIC;

CREATE FUNCTION api.add_customer_followup(p_code text,p_revision bigint,p_note text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true); customer uuid; rev text; entry bigint;
BEGIN
    IF p_code IS NULL OR p_code !~ '^[A-Za-z][A-Za-z0-9_-]{0,47}$' OR p_revision IS NULL OR p_revision<1 OR p_note IS NULL OR length(btrim(p_note)) NOT BETWEEN 1 AND 2000 OR translate(p_note,E'\n\r\t','') ~ '[[:cntrl:]]' OR p_note !~ '[^[:space:]]' THEN RAISE invalid_parameter_value; END IF;
    IF data.operator_customer_page('feature.system.customer-operations.followup','POST:/api/v1/tenant/customers/{id}/followups',p_code,'',NULL,1,0)->>'total'<>'1' THEN RAISE insufficient_privilege; END IF;
    -- 与分配、撤回和改码使用同一个客户行锁。等待期间可能已转交，拿锁后再按当前归属检查。
    SELECT id INTO customer FROM data.tenants WHERE lower(code COLLATE "C")=lower(p_code COLLATE "C") FOR SHARE;
    SELECT data.operator_customer_page('feature.system.customer-operations.followup','POST:/api/v1/tenant/customers/{id}/followups',p_code,'',NULL,1,0)#>>'{list,0,assignmentRevision}' INTO rev;
    IF customer IS NULL OR rev IS NULL THEN RAISE insufficient_privilege; END IF;
    IF rev::bigint<>p_revision THEN RAISE EXCEPTION '客户归属已变更'; END IF;
    INSERT INTO data.customer_followups(customer_id,operator_tenant,assignment_revision,actor_id,actor_name,note)
        SELECT customer,realm,p_revision,u.id,u.username,btrim(p_note) FROM data.iam_users u WHERE u.tenant_id=realm AND u.id=actor AND u.status RETURNING id INTO STRICT entry;
    PERFORM audit.append_command_audit('customer.followup.add','tenant',customer::text,jsonb_build_object('followupId',entry::text,'targetTenantCode',p_code,'assignmentRevision',rev),(extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN entry::text;
END $$;
REVOKE ALL ON FUNCTION api.add_customer_followup(text,bigint,text) FROM PUBLIC;

CREATE FUNCTION api.provision_customer_operator(p_department text,p_username text,p_scope integer,p_reason text,p_followup boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid; rid text; uid text:=gen_random_uuid()::text; role_code text; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
    features text[]:=ARRAY['feature.system.customer-operations.view']; apis text[]:=ARRAY['GET:/api/v1/tenant/customers'];
BEGIN
    IF p_followup IS NULL THEN RAISE invalid_parameter_value; END IF;
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=current_setting('adms.actor_id',true)) THEN RAISE insufficient_privilege; END IF;
    IF p_scope IS NULL OR p_scope NOT IN (2,4) OR p_department IS NULL OR length(p_department) NOT BETWEEN 1 AND 64 OR p_username IS NULL OR octet_length(btrim(p_username)) NOT BETWEEN 1 AND 128 OR p_username ~ '[[:cntrl:]]' OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    SELECT t.id INTO STRICT realm FROM data.tenants t JOIN data.tenant_package_features pf ON pf.package_id=t.package_id AND pf.feature_key='feature.system.customer-operations.view' WHERE t.enabled AND t.is_system FOR SHARE OF t,pf;
    PERFORM FROM data.iam_user_groups WHERE tenant_id=realm AND id=p_department AND status AND allow_member_bind AND NOT hidden AND NOT system_builtin FOR UPDATE;
    IF NOT FOUND THEN RAISE no_data_found; END IF;
    IF p_followup THEN
        PERFORM FROM data.tenants t JOIN data.tenant_package_features pf ON t.package_id=pf.package_id WHERE t.id=realm AND pf.feature_key='feature.system.customer-operations.followup' FOR SHARE OF pf;
        IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
        features:=ARRAY['feature.system.customer-operations.followup','feature.system.customer-operations.view'];
        apis:=ARRAY['GET:/api/v1/tenant/customers','GET:/api/v1/tenant/customers/{id}/followups','POST:/api/v1/tenant/customers/{id}/followups'];
    END IF;
    role_code:=(CASE WHEN p_followup THEN 'operator-followup-' ELSE 'operator-directory-' END)||p_scope||'-'||p_department;
    SELECT id INTO rid FROM data.iam_roles WHERE tenant_id=realm AND code=role_code AND group_id=p_department AND data_scope=p_scope AND system_builtin AND status AND NOT (editable OR deletable OR assignable) FOR SHARE;
    IF NOT FOUND THEN
        rid:=gen_random_uuid()::text;
        INSERT INTO data.iam_roles(tenant_id,id,name,code,group_id,data_scope,system_builtin,editable,deletable,assignable,created_at,updated_at)
        VALUES(realm,rid,CASE p_scope WHEN 2 THEN '部门客户名册' ELSE '本人客户名册' END || CASE WHEN p_followup THEN '与跟进' ELSE '' END,role_code,p_department,p_scope,true,false,false,false,ts,ts);
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) SELECT rid,f,ts FROM unnest(features) f;
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) SELECT rid,a,ts FROM unnest(apis) a;
    ELSIF (SELECT array_agg(feature_key::text ORDER BY feature_key COLLATE "C") FROM data.iam_role_feature_grants WHERE role_id=rid) IS DISTINCT FROM features
       OR (SELECT array_agg(api_code::text ORDER BY api_code COLLATE "C") FROM data.iam_role_effective_api_grants WHERE role_id=rid) IS DISTINCT FROM apis
       OR EXISTS (SELECT FROM data.iam_role_api_overrides WHERE role_id=rid) THEN
        RAISE insufficient_privilege;
    END IF;
    INSERT INTO data.iam_users(tenant_id,id,username,created_at,updated_at) VALUES(realm,uid,btrim(p_username),ts,ts);
    INSERT INTO data.iam_user_group_members(tenant_id,user_id,group_id,primary_group,created_at) VALUES(realm,uid,p_department,true,ts);
    INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at) VALUES(realm,uid,rid,p_department,ts);
    PERFORM audit.append_command_audit('operator.directory.account.created','user',uid,jsonb_build_object('departmentId',p_department,'targetTenantId',realm,'roleId',rid,'scope',p_scope,'followup',p_followup,'reason',btrim(p_reason)),ts);
    RETURN uid;
END $$;
REVOKE ALL ON FUNCTION api.provision_customer_operator(text,text,integer,text,boolean) FROM PUBLIC;
CREATE OR REPLACE FUNCTION api.provision_directory_operator(p_department text,p_username text,p_scope integer,p_reason text)
RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT api.provision_customer_operator(p_department,p_username,p_scope,p_reason,false);
$$;
