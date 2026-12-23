-- 客户归属属于运营域。只返回运营目录字段，不授予租户内业务访问权。
CREATE FUNCTION api.operator_customer_directory(p_query text,p_enabled boolean,p_limit integer,p_offset bigint)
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
        WHERE b.tenant_id=realm AND b.user_id=actor AND f.feature_key='feature.system.customer-operations.view'
          AND l.api_code='GET:/api/v1/tenant/customers'
    ), tree(id,expand) AS (
        SELECT g.id,b.data_scope IN (1,2) FROM bindings b JOIN data.iam_user_groups g ON g.tenant_id=realm AND g.status AND NOT g.hidden
        WHERE (b.data_scope=1 AND g.parent_id IS NULL) OR (b.data_scope IN (2,3) AND g.id=b.group_id)
           OR (b.data_scope=5 AND EXISTS (SELECT FROM data.role_selected_departments d WHERE (d.tenant_id,d.role_id,d.group_id)=(realm,b.id,g.id)))
        UNION SELECT g.id,true FROM tree parent JOIN data.iam_user_groups g ON g.tenant_id=realm AND g.parent_id=parent.id
        WHERE parent.expand AND g.status AND NOT g.hidden
    ), matching AS MATERIALIZED (
        SELECT c.code,c.name,c.enabled,p.name AS "packageName" FROM data.customer_asset_assignments a
        JOIN data.tenants c ON c.id=a.customer_id AND NOT c.is_system JOIN data.tenant_packages p ON p.id=c.package_id
        JOIN data.iam_user_groups d ON (d.tenant_id,d.id)=(realm,a.department_id) AND d.status AND NOT d.hidden
        WHERE a.operator_tenant=realm AND (EXISTS (SELECT FROM tree WHERE id=a.department_id) OR
          (a.employee_id=actor AND EXISTS (SELECT FROM bindings b WHERE b.data_scope=4 AND b.group_id=a.department_id)))
          AND (p_enabled IS NULL OR c.enabled=p_enabled) AND (strpos(lower(c.name),lower(p_query))>0 OR strpos(lower(c.code COLLATE "C"),lower(p_query COLLATE "C"))>0)
    ), page AS (SELECT * FROM matching ORDER BY code LIMIT p_limit OFFSET p_offset)
    SELECT CASE WHEN EXISTS (SELECT FROM bindings) THEN jsonb_build_object('total',(SELECT count(*) FROM matching),'list',coalesce((SELECT jsonb_agg(to_jsonb(page) ORDER BY code) FROM page),'[]'::jsonb)) END INTO result;
    IF result IS NULL THEN RAISE insufficient_privilege; END IF;
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.operator_customer_directory(text,boolean,integer,bigint) FROM PUBLIC;
