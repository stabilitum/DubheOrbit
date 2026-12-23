INSERT INTO data.device_platform_catalog (name, defaults)
SELECT name, jsonb_build_object('systemType', system_type, 'protocol', preferred, 'groupName', 'DEFAULT', 'rdpValidateCertificate', true,
  'layout', jsonb_build_object('methods', methods, 'accounts', '[]'::jsonb))
FROM (VALUES
    ('AIX','unix','ssh','[{"protocol":"telnet","port":23},{"protocol":"vnc","port":5900},{"protocol":"rdp","port":3389},{"protocol":"ssh","port":22}]'::jsonb),
    ('BSD','unix','ssh','[{"protocol":"telnet","port":23},{"protocol":"vnc","port":5900},{"protocol":"rdp","port":3389},{"protocol":"ssh","port":22}]'::jsonb),
    ('Gateway','linux','ssh','[{"protocol":"telnet","port":23},{"protocol":"vnc","port":5900},{"protocol":"rdp","port":3389},{"protocol":"sftp","port":22},{"protocol":"ssh","port":22}]'::jsonb),
    ('Linux','linux','ssh','[{"protocol":"telnet","port":23},{"protocol":"vnc","port":5900},{"protocol":"rdp","port":3389},{"protocol":"sftp","port":22},{"protocol":"ssh","port":22}]'::jsonb),
    ('RemoteAppHost','windows','rdp','[{"protocol":"ssh","port":22},{"protocol":"rdp","port":3389},{"protocol":"winrm","port":5985}]'::jsonb),
    ('Unix','unix','ssh','[{"protocol":"telnet","port":23},{"protocol":"vnc","port":5900},{"protocol":"rdp","port":3389},{"protocol":"ssh","port":22}]'::jsonb),
    ('VirtualAppHost','linux','ssh','[{"protocol":"ssh","port":22}]'::jsonb),
    ('Windows','windows','rdp','[{"protocol":"ssh","port":22},{"protocol":"vnc","port":5900},{"protocol":"rdp","port":3389},{"protocol":"winrm","port":5985}]'::jsonb),
    ('Windows-RDP','windows','rdp','[{"protocol":"ssh","port":22},{"protocol":"vnc","port":5900},{"protocol":"rdp","port":3389},{"protocol":"winrm","port":5985}]'::jsonb),
    ('Windows-TLS','windows','rdp','[{"protocol":"ssh","port":22},{"protocol":"vnc","port":5900},{"protocol":"rdp","port":3389},{"protocol":"winrm","port":5985}]'::jsonb),
    ('macOS','unix','ssh','[{"protocol":"telnet","port":23},{"protocol":"vnc","port":5900},{"protocol":"rdp","port":3389},{"protocol":"ssh","port":22}]'::jsonb),
    ('Other','other','ssh','[{"protocol":"sftp","port":22},{"protocol":"telnet","port":23},{"protocol":"vnc","port":5900},{"protocol":"rdp","port":3389},{"protocol":"ssh","port":22}]'::jsonb),
    ('Windows2016','windows','rdp','[{"protocol":"ssh","port":22},{"protocol":"sftp","port":22},{"protocol":"vnc","port":5900},{"protocol":"winrm","port":5985},{"protocol":"rdp","port":3389}]'::jsonb)
) AS preset(name, system_type, preferred, methods)
ON CONFLICT (name) DO UPDATE SET defaults=EXCLUDED.defaults;

-- 文件型数据库不创建网络设备预设。以下为发布包中可登记的网络连接目录。
INSERT INTO data.device_platform_catalog(name, defaults)
SELECT name,jsonb_build_object('systemType',system_type,'protocol',protocol,'groupName','DEFAULT',
  'rdpValidateCertificate',true,'layout',jsonb_build_object('accounts','[]'::jsonb,
  'methods',jsonb_build_array(jsonb_build_object('protocol',protocol,'port',port))))
FROM (VALUES
  ('Cisco','cisco','ssh',22),
  ('H3C','h3c','ssh',22),
  ('Huawei','huawei','ssh',22),
  ('MySQL','db:mysql','db:mysql',3306),
  ('PostgreSQL','db:postgres','db:postgres',5432),
  ('Redis','db:redis','db:redis',6379),
  ('MongoDB','db:mongodb','db:mongodb',27017),
  ('SQL Server','db:sqlserver','db:sqlserver',1433),
  ('Oracle','db:oracle','db:oracle',1521),
  ('MariaDB','db:mariadb','db:mariadb',3306),
  ('Snowflake','db:snowflake','db:snowflake',443)
) v(name,system_type,protocol,port) ON CONFLICT (name) DO UPDATE SET defaults=EXCLUDED.defaults;

-- 为已存在的租户补齐新发布的目录项，不覆盖自定义设置或从其他租户复制账户。
DO $$ DECLARE realm uuid; previous text := current_setting('adms.tenant_id',true);
BEGIN
 FOR realm IN SELECT id FROM data.tenants ORDER BY id LOOP
  PERFORM set_config('adms.tenant_id',realm::text,true);
  INSERT INTO data.device_platforms(tenant_id,name,defaults) SELECT realm,name,defaults FROM data.device_platform_catalog
    ON CONFLICT(tenant_id,name) DO NOTHING;
 END LOOP;
 PERFORM set_config('adms.tenant_id',coalesce(previous,''),true);
END $$;
