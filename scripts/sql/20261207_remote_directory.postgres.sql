-- 只投影可展示的远程资产。设备分配、设备类别和连接协议分别授权，不能相互替代。
CREATE VIEW data.remote_role_methods WITH (security_invoker=true,security_barrier=true) AS
WITH actor_features AS MATERIALIZED (
  SELECT DISTINCT f.role_id,f.feature_key FROM data.principal_role_features f
  WHERE f.tenant_id=data.session_tenant() AND f.user_id=nullif(current_setting('adms.actor_id',true),'')
), role_apis AS MATERIALIZED (
  SELECT DISTINCT f.role_id,l.api_code FROM actor_features f JOIN data.iam_feature_api_links l USING(feature_key)
  JOIN data.iam_role_effective_api_grants a ON (a.role_id,a.api_code)=(f.role_id,l.api_code)
  WHERE l.api_code LIKE '%:/api/v1/remote/%'
), assigned AS (
  SELECT d.tenant_id,d.id,d.name,d.group_name,d.protocol, CASE
    WHEN d.platform_name IS NULL AND d.type IN ('server','router','switch','camera','sensor','gateway','terminal','other') THEN d.type
    WHEN p.name='Gateway' AND p.defaults->>'systemType'='linux' THEN 'gateway'
    WHEN p.defaults->>'systemType' IN ('windows','linux','unix') THEN 'server'
    WHEN p.defaults->>'systemType'='other' THEN 'other'
  END AS asset_class, p.defaults->>'systemType' AS system_type
  FROM data.user_resources g JOIN data.devices d ON (d.tenant_id,d.id)=(g.tenant_id,g.device_id)
  LEFT JOIN data.device_platforms p ON (p.tenant_id,p.name)=(d.tenant_id,d.platform_name)
  WHERE g.tenant_id=data.session_tenant() AND g.user_id=nullif(current_setting('adms.actor_id',true),'')
)
SELECT d.tenant_id,d.id,d.name,d.group_name,m.protocol,m.position,category.role_id,
  EXISTS (SELECT FROM role_apis a WHERE a.role_id=category.role_id AND a.api_code='POST:/api/v1/remote/sessions') AS can_connect,
  EXISTS (SELECT FROM role_apis a WHERE a.role_id=category.role_id AND a.api_code='POST:/api/v1/remote/sessions/{sessionId}/files') AS can_files,
  NOT EXISTS (SELECT FROM (VALUES ('POST:/api/v1/remote/database-tabs'),('POST:/api/v1/remote/database-tabs/{tab}')) req(code)
    WHERE NOT EXISTS (SELECT FROM role_apis a WHERE a.role_id=category.role_id AND a.api_code=req.code)) AS can_database
FROM assigned d
JOIN LATERAL (
  SELECT dm.protocol,dm.position FROM data.device_methods dm WHERE (dm.tenant_id,dm.device_id)=(d.tenant_id,d.id)
  UNION ALL SELECT d.protocol,0 WHERE NOT EXISTS (
    SELECT FROM data.device_methods dm WHERE (dm.tenant_id,dm.device_id)=(d.tenant_id,d.id))
) m ON true
JOIN actor_features category ON category.feature_key='feature.remote-connection.device-type.'||
    CASE WHEN d.system_type LIKE 'db:%' AND m.protocol LIKE 'db:%' THEN 'server' ELSE d.asset_class END
JOIN actor_features proto ON proto.role_id=category.role_id AND proto.feature_key='feature.remote-connection.protocol.'||
    CASE WHEN m.protocol LIKE 'db:%' THEN 'database' ELSE m.protocol END
JOIN role_apis directory ON directory.role_id=category.role_id AND directory.api_code='GET:/api/v1/remote/directory';

-- 多个完整授权角色可能指向同一协议；对外投影只返回一次，不泄露授权角色。
CREATE VIEW data.assigned_remote_methods WITH (security_invoker=true,security_barrier=true) AS
SELECT DISTINCT tenant_id,id,name,group_name,protocol,position FROM data.remote_role_methods;

CREATE VIEW data.remote_directory_methods WITH (security_invoker=true,security_barrier=true) AS
SELECT * FROM data.assigned_remote_methods WHERE protocol IN ('rdp','ssh','vnc','telnet');

CREATE VIEW data.database_workspace_methods WITH (security_invoker=true,security_barrier=true) AS
SELECT DISTINCT m.tenant_id,m.id,m.name,m.group_name,m.protocol,m.position FROM data.remote_role_methods m
JOIN data.device_methods dm ON (dm.tenant_id,dm.device_id,dm.protocol)=(m.tenant_id,m.id,m.protocol)
WHERE m.protocol LIKE 'db:%' AND m.can_connect AND m.can_database;
