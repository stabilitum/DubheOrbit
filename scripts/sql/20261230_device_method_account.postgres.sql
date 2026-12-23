-- 只投影凭据 ID；调用方仍需验证设备和操作权限。同一协议不能在显式账号不可用时改用另一身份。
CREATE VIEW data.device_method_accounts WITH (security_invoker=true) AS
(SELECT DISTINCT ON (d.tenant_id,d.id,c.protocol)
    d.tenant_id,d.id AS device_id,c.protocol,c.id AS credential_id
FROM data.devices d
JOIN data.device_accounts a ON (a.tenant_id,a.device_id)=(d.tenant_id,d.id)
JOIN data.device_credentials c ON (c.tenant_id,c.id)=(a.tenant_id,a.credential_id)
WHERE d.tenant_id=data.session_tenant()
  AND (d.protocol IS DISTINCT FROM c.protocol OR d.credential_id IS NULL OR d.credential_id=c.id)
ORDER BY d.tenant_id,d.id,c.protocol,a.position,c.id
)
UNION ALL
SELECT d.tenant_id,d.id,c.protocol,c.id FROM data.devices d
JOIN data.device_credentials c ON (c.tenant_id,c.id,c.protocol)=(d.tenant_id,d.credential_id,d.protocol)
WHERE d.tenant_id=data.session_tenant() AND NOT EXISTS (
    SELECT FROM data.device_accounts a WHERE (a.tenant_id,a.device_id)=(d.tenant_id,d.id)
);
