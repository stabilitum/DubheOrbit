-- 授权读取与执行器应答在同一事务内：撤销分配、套餐或角色与此次访问排定先后顺序。
CREATE FUNCTION api.lock_assigned_device_monitoring(p_id text,p_write boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE feature constant text := 'feature.my-assets.device-management.manage';
  endpoint text := (CASE WHEN p_write THEN 'PUT' ELSE 'GET' END)||':/api/v1/my-assets/devices/{id}/monitoring';
BEGIN
  PERFORM FROM data.devices d JOIN data.user_resources a ON (a.tenant_id,a.device_id)=(d.tenant_id,d.id)
    JOIN data.iam_users u ON (u.tenant_id,u.id)=(a.tenant_id,a.user_id) AND u.status
    JOIN data.iam_user_role_bindings b ON b.user_id=u.id AND b.tenant_id=u.tenant_id
    JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id) AND r.status
    JOIN data.iam_user_groups dept ON (dept.tenant_id,dept.id)=(b.tenant_id,b.group_id) AND dept.status
    JOIN data.iam_role_feature_grants g ON g.role_id=r.id AND g.feature_key=feature
    JOIN data.iam_role_effective_api_grants e ON e.role_id=r.id AND e.api_code=endpoint
    JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(g.feature_key,e.api_code)
    JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
    JOIN data.tenant_package_features f ON f.package_id=t.package_id AND f.feature_key=g.feature_key
    WHERE d.id=p_id AND d.tenant_id=data.session_tenant() AND u.id=nullif(current_setting('adms.actor_id',true),'')
    ORDER BY r.id,dept.id LIMIT 1 FOR SHARE OF d,a,u,b,r,dept,g,e,l,t,f;
  RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION api.lock_assigned_device_monitoring(text,boolean) FROM PUBLIC;
