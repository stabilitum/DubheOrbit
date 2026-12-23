-- 可读范围只能来自仍能调用日志列表的同一角色。个人角色不能补全被撤权的管理员角色。
CREATE OR REPLACE FUNCTION api.audit_reader_is_admin() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path=pg_catalog AS $$
  SELECT bool_or(r.system_builtin AND r.code IN ('admin','tenant.owner','tenant.auditor'))
  FROM data.principal_role_features f
  JOIN data.iam_role_effective_api_grants e ON e.role_id=f.role_id AND e.api_code='GET:/api/v1/system/audit-logs'
  JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,e.api_code)
  JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
  JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id,b.role_id)=(f.tenant_id,f.user_id,r.id)
  JOIN data.iam_user_groups d ON (d.tenant_id,d.id)=(b.tenant_id,b.group_id) AND d.status AND NOT d.hidden
  JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
  JOIN data.tenants t ON t.id=f.tenant_id AND t.enabled
  WHERE f.tenant_id=data.session_tenant() AND f.user_id=nullif(current_setting('adms.actor_id',true),'')
    AND f.feature_key='feature.system.audit-log.view'
$$;
REVOKE ALL ON FUNCTION api.audit_reader_is_admin() FROM PUBLIC;
