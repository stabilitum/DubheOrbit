-- 审批时使用原申请人的有效写权限；查询目录独立校验读权限。
CREATE FUNCTION data.lock_code_request_grant(realm uuid,actor text,endpoint text) RETURNS boolean
LANGUAGE sql SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM data.iam_users u
        JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled AND NOT t.is_system
        JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id)=(u.tenant_id,u.id)
        JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id)
        JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id)
        JOIN data.iam_user_group_members m ON (m.tenant_id,m.group_id,m.user_id)=(b.tenant_id,b.group_id,b.user_id)
        JOIN data.iam_role_feature_grants f ON f.role_id=r.id AND f.feature_key='feature.system.tenant-code.request'
        JOIN data.tenant_package_features pf ON (pf.package_id,pf.feature_key)=(t.package_id,f.feature_key)
        JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,endpoint)
        JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(r.id,l.api_code)
        WHERE u.tenant_id=realm AND u.id=actor AND u.status AND g.status AND r.status AND r.system_builtin AND r.code='admin'
        AND NOT (r.assignable OR r.editable OR r.deletable) FOR SHARE OF u,t,b,r,g,m,f,pf,l,e);
$$;
REVOKE ALL ON FUNCTION data.lock_code_request_grant(uuid,text,text) FROM PUBLIC;

-- 已登记的申请及审批函数通过此入口复核提交资格，不使用审批人自己的提交权限。
CREATE OR REPLACE FUNCTION data.lock_code_request_admin(realm uuid,actor text) RETURNS boolean
LANGUAGE sql SET search_path=pg_catalog AS $$
    SELECT data.lock_code_request_grant(realm,actor,'POST:/api/v1/tenant/code-requests');
$$;

CREATE OR REPLACE FUNCTION api.tenant_code_requests(p_limit integer,p_offset integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true); items jsonb; n bigint;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000000 THEN RAISE invalid_parameter_value; END IF;
    IF realm IS NULL THEN
        IF NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor) THEN RAISE insufficient_privilege; END IF;
    ELSIF NOT data.lock_code_request_grant(realm,actor,'GET:/api/v1/tenant/code-requests') THEN RAISE insufficient_privilege; END IF;
    SELECT count(*) INTO n FROM data.tenant_code_requests WHERE realm IS NULL OR tenant_id=realm;
    SELECT coalesce(jsonb_agg(v ORDER BY created_at DESC,id),'[]') INTO items FROM
        (SELECT q.created_at,q.id,jsonb_build_object('id',q.id,'oldCode',q.old_code,'newCode',q.new_code,
            'reason',q.reason,'applicant',u.username,'mine',q.applicant=actor,'createdAt',q.created_at,'expiresAt',q.expires_at,
            'state',CASE WHEN q.state='pending' AND q.expires_at<=clock_timestamp() THEN 'expired'
                WHEN q.state='pending' AND q.epoch<>t.session_epoch THEN 'stale' ELSE q.state END,
            'resolution',q.resolution) v FROM data.tenant_code_requests q JOIN data.tenants t ON t.id=q.tenant_id
            LEFT JOIN data.iam_users u ON (u.tenant_id,u.id)=(q.tenant_id,q.applicant)
            WHERE realm IS NULL OR q.tenant_id=realm ORDER BY q.created_at DESC,q.id LIMIT p_limit OFFSET p_offset) page;
    RETURN jsonb_build_object('list',items,'total',n);
END; $$;
