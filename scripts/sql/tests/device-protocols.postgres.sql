-- 在临时库中检验实际部署用的 seed，不保留设备、凭据或平台变动。
BEGIN;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
\ir asset-creator.inc.sql
\ir ../seed.device-platforms.postgres.sql
DO $$
DECLARE realm uuid := current_setting('adms.tenant_id')::uuid;
BEGIN
  IF (SELECT count(*) FROM data.device_platforms WHERE tenant_id=realm AND name IN ('AIX','BSD','Gateway','Linux','RemoteAppHost','Unix',
      'VirtualAppHost','Windows','Windows-RDP','Windows-TLS','macOS','Other','Windows2016')) <> 13
      OR NOT EXISTS (SELECT FROM data.device_platforms WHERE tenant_id=realm AND name='Linux' AND defaults #> '{layout,methods}' @> '[{"protocol":"sftp","port":22}]')
      OR NOT EXISTS (SELECT FROM data.device_platforms WHERE tenant_id=realm AND name='Windows2016' AND defaults #> '{layout,methods}' @> '[{"protocol":"winrm","port":5985}]') THEN
    RAISE EXCEPTION '平台预设或连接端口缺失';
  END IF;
END $$;
UPDATE data.device_platforms SET defaults=jsonb_set(defaults,'{description}','"自定义"')
WHERE tenant_id=current_setting('adms.tenant_id')::uuid AND name='Windows';
\ir ../seed.device-platforms.postgres.sql
DO $$ BEGIN
  IF (SELECT defaults->>'description' FROM data.device_platforms
      WHERE tenant_id=current_setting('adms.tenant_id')::uuid AND name='Windows') IS DISTINCT FROM '自定义' THEN
    RAISE EXCEPTION '重复导入覆盖了管理员设置';
  END IF;
END $$;
SELECT api.create_device_credential('cred-smb-test','device-auth','smb','password','共享凭据',NULL,'user','encrypted-test',NULL,1000::BIGINT);
SELECT api.create_device('dev-smb-test','独立 SMB 设备','Windows','offline','192.0.2.62',445,NULL,'cred-smb-test','credential','smb',TRUE,NULL,NULL,NULL,'192.0.2.62',NULL,NULL,NULL,1000::BIGINT);
SELECT api.set_device_layout('dev-smb-test','Windows','{"methods":[{"protocol":"smb","port":445}],"accounts":["cred-smb-test"]}');
DO $$ BEGIN
  IF api.device_layout('dev-smb-test') IS DISTINCT FROM '{"methods":[{"protocol":"smb","port":445}],"accounts":["cred-smb-test"]}'::jsonb THEN
    RAISE EXCEPTION '独立 SMB 设备读回的协议或凭据不一致';
  END IF;
END $$;
DO $$ BEGIN
  IF (SELECT defaults->>'systemType' FROM data.device_platforms
      WHERE tenant_id=current_setting('adms.tenant_id')::uuid AND name='Windows-RDP') IS DISTINCT FROM 'windows'
      OR (SELECT defaults->>'systemType' FROM data.device_platforms
      WHERE tenant_id=current_setting('adms.tenant_id')::uuid AND name='BSD') IS DISTINCT FROM 'unix' THEN
    RAISE EXCEPTION '系统类型未按平台清单绑定';
  END IF;
  BEGIN
    PERFORM api.set_device_layout('dev-smb-test','Windows','{"systemType":"linux","methods":[{"protocol":"smb","port":445}],"accounts":[]}');
    RAISE EXCEPTION '错误的跨系统选型被接受';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
END $$;
-- 选型是展示名称。内置 SQL Server 和租户自定义中文名都必须可经过设备写接口。
SELECT api.create_device('dev-platform-label','选型测试','SQL Server','offline',NULL,2049,NULL,NULL,'none','nfs',TRUE,NULL,NULL,NULL,'192.0.2.64',NULL,NULL,NULL,1000);
DO $$ DECLARE invalid_name text; BEGIN
  IF NOT api.update_device('dev-platform-label','选型测试','研发 文件服务',NULL,2049,NULL,NULL,'none','nfs',TRUE,NULL,NULL,NULL,'192.0.2.64',NULL,NULL,NULL,1001)
     OR NOT EXISTS (SELECT FROM data.devices WHERE id='dev-platform-label') THEN
    RAISE EXCEPTION '不能使用中文选型编辑设备';
  END IF;
  IF (SELECT type FROM data.devices WHERE id='dev-platform-label') IS DISTINCT FROM '研发 文件服务' THEN RAISE EXCEPTION '选型名称未保存'; END IF;
  FOREACH invalid_name IN ARRAY ARRAY[NULL::text,'',repeat('界',22),' 含前导空格',E'含\n换行','<错误>'] LOOP
    BEGIN
      PERFORM api.update_device('dev-platform-label','选型测试',invalid_name,NULL,2049,NULL,NULL,'none','nfs',TRUE,NULL,NULL,NULL,'192.0.2.64',NULL,NULL,NULL,1002);
      RAISE EXCEPTION '接受了无效选型';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
  END LOOP;
END $$;
ROLLBACK;
