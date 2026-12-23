-- 仅用于从空库安装。会话归属来自可信事务，不能由请求体指定。
ALTER TABLE data.remote_sessions
  ADD tenant_id uuid NOT NULL DEFAULT data.session_tenant() REFERENCES data.tenants(id),
  ADD FOREIGN KEY (tenant_id,user_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE,
  ADD FOREIGN KEY (tenant_id,device_id) REFERENCES data.devices(tenant_id,id) ON DELETE CASCADE;
CREATE INDEX remote_session_realm_expiry ON data.remote_sessions(tenant_id,expires_at)
  WHERE state IN ('CLOSED','FAILED','EXPIRED');
ALTER TABLE data.remote_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.remote_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY remote_session_realm ON data.remote_sessions USING (tenant_id=data.session_tenant());

-- 开通、兑换和活动连接复验均使用同一授权投影；端口只取设备实际登记值。
CREATE VIEW data.remote_connect_methods WITH (security_invoker=true,security_barrier=true) AS
SELECT DISTINCT m.tenant_id,m.id,m.protocol,coalesce(dm.port,d.ssh_port) AS port,m.position
FROM data.remote_role_methods m JOIN data.devices d ON (d.tenant_id,d.id)=(m.tenant_id,m.id)
LEFT JOIN data.device_methods dm ON (dm.tenant_id,dm.device_id,dm.protocol)=(m.tenant_id,m.id,m.protocol)
WHERE m.protocol IN ('rdp','ssh','vnc','telnet') AND m.can_connect;

-- 浏览面板和取凭据走同一入口，不允许借另一角色的文件权限使用当前连接。
CREATE VIEW data.remote_ftp_methods WITH (security_invoker=true,security_barrier=true) AS
SELECT DISTINCT m.tenant_id,m.id,m.protocol,ftp.port FROM data.remote_role_methods m
JOIN data.device_methods ftp ON (ftp.tenant_id,ftp.device_id)=(m.tenant_id,m.id) AND ftp.protocol='ftp'
WHERE m.protocol IN ('ssh','vnc','telnet') AND m.can_connect AND m.can_files;
