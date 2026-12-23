-- 试连由资产接口授权；工作台必须额外匹配当前主体可用的方法。同一快照取端点和设备选定的账户。
SELECT d.ip,d.address,m.port,m.options::text AS options,account.username,account.encrypted_password
FROM data.devices d JOIN data.device_methods m ON (m.tenant_id,m.device_id)=(d.tenant_id,d.id)
LEFT JOIN data.device_method_accounts a ON (a.tenant_id,a.device_id,a.protocol)=(d.tenant_id,d.id,m.protocol)
LEFT JOIN LATERAL api.connection_credential(d.id,m.protocol,a.credential_id,CASE WHEN $3 THEN 'test-database' ELSE 'database' END)
  account ON account.auth_type='password' AND account.encrypted_password IS NOT NULL
WHERE d.tenant_id=data.session_tenant() AND d.id=$1 AND m.protocol=$2 AND
  (account.username IS NOT NULL OR (d.credential_id IS NULL AND NOT EXISTS (
    SELECT FROM data.device_accounts attached WHERE (attached.tenant_id,attached.device_id)=(d.tenant_id,d.id)))) AND CASE WHEN $3 THEN
  EXISTS (SELECT FROM data.current_device_scope s WHERE (s.tenant_id,s.device_id)=(d.tenant_id,d.id) AND s.action='connect') AND
  EXISTS (SELECT FROM data.principal_effective_apis a WHERE a.user_id=nullif(current_setting('adms.actor_id',true),'')
    AND a.api_code='POST:/api/v1/my-assets/devices/test-database')
ELSE EXISTS (SELECT FROM data.database_workspace_methods w
  WHERE (w.tenant_id,w.id,w.protocol)=(d.tenant_id,d.id,m.protocol)) END
