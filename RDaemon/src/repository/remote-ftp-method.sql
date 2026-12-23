-- 取凭据时再次确认当前会话协议、文件权限、设备归属与 FTP 端点，避免使用已撤销的绑定。
SELECT d.ip,d.address,m.port,c.username,c.encrypted_password
FROM data.remote_ftp_methods m
JOIN data.devices d ON (d.tenant_id,d.id)=(m.tenant_id,m.id)
JOIN data.device_method_accounts a ON (a.tenant_id,a.device_id,a.protocol)=(m.tenant_id,m.id,'ftp')
CROSS JOIN LATERAL api.connection_credential(m.id,'ftp',a.credential_id,m.protocol) c
WHERE m.id=$1 AND m.protocol=$2 AND c.auth_type='password' AND c.encrypted_password IS NOT NULL
