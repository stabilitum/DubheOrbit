-- 仅在已获准的设备和协议内选账户。旧设备没有账户表条目时，可沿用同协议的主凭据。
-- 仅聚合有连接权的角色，同一角色须兼具文件权限。避免重复展开整个授权视图。
WITH permitted AS (
    SELECT tenant_id,id,protocol,bool_or(can_files) AND protocol IN ('ssh','rdp') AS embedded_files
    FROM data.remote_role_methods
    WHERE id=$1 AND protocol=$2 AND protocol IN ('ssh','rdp','telnet','vnc') AND can_connect
    GROUP BY tenant_id,id,protocol
)
SELECT coalesce(dm.port,d.ssh_port) AS port, account.credential_id::text AS credential_id, m.embedded_files
FROM permitted m
JOIN data.devices d ON (d.tenant_id,d.id)=(m.tenant_id,m.id)
LEFT JOIN data.device_methods dm ON (dm.tenant_id,dm.device_id,dm.protocol)=(m.tenant_id,m.id,m.protocol)
LEFT JOIN data.device_method_accounts account
    ON (account.tenant_id,account.device_id,account.protocol)=(m.tenant_id,m.id,m.protocol)
WHERE (
    account.credential_id IS NOT NULL OR (
        d.credential_id IS NULL AND NOT EXISTS (
            SELECT FROM data.device_accounts a WHERE (a.tenant_id,a.device_id)=(m.tenant_id,m.id)
        )
    )
)
