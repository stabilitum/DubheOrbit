-- 在同一个请求事务快照中检查套餐、角色、接口以及设备授权。无指定设备的规则需要内置租户管理员。
WITH grants AS (
    SELECT r.tenant_role_key IN ('tenant.owner','tenant.admin') AS tenant_admin
    FROM data.principal_role_features f
    JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
    JOIN data.iam_role_effective_api_grants a ON a.role_id=f.role_id
    JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,a.api_code)
    JOIN data.principal_effective_apis e ON (e.user_id,e.api_code)=(f.user_id,a.api_code)
    WHERE f.tenant_id=data.session_tenant() AND f.user_id=nullif(current_setting('adms.actor_id',true),'')
      AND f.feature_key=CASE WHEN $2 IN ('POST:/api/v1/snmp/triggers','DELETE:/api/v1/snmp/triggers/{id}')
                         THEN 'feature.alert-panel.trigger-rules.manage' ELSE 'feature.alert-panel.trigger-rules.view' END AND a.api_code=$2
), candidates AS (
    SELECT d.id,d.name FROM data.devices d
    WHERE d.tenant_id=data.session_tenant() AND ($1::text[] IS NULL OR d.id=ANY($1))
      AND ($3::text IS NULL OR strpos(lower(d.name),lower($3))>0)
      AND EXISTS(SELECT FROM grants)
      AND EXISTS(SELECT FROM data.current_device_scope s WHERE (s.tenant_id,s.device_id)=(d.tenant_id,d.id)
                 AND s.action=CASE WHEN $2 IN ('POST:/api/v1/snmp/triggers','DELETE:/api/v1/snmp/triggers/{id}')
                                   THEN 'manage' ELSE 'read' END)
    ORDER BY d.name,d.id LIMIT CASE WHEN $1::text[] IS NULL THEN 50 END
)
SELECT coalesce((SELECT jsonb_object_agg(id,name) FROM candidates),'{}'::jsonb),
       EXISTS(SELECT FROM grants WHERE tenant_admin)
