-- 已登记连接方式不随工作台开关或驱动卸载而删除。
CREATE TABLE data.device_protocol_catalog (protocol text PRIMARY KEY);
INSERT INTO data.device_protocol_catalog(protocol) VALUES
 ('ssh'),
 ('rdp'),
 ('vnc'),
 ('telnet'),
 ('ftp'),
 ('sftp'),
 ('smb'),
 ('nfs'),
 ('winrm'),
 ('db:mysql'),
 ('db:postgres'),
 ('db:redis'),
 ('db:mongodb'),
 ('db:sqlserver'),
 ('db:oracle'),
 ('db:mariadb'),
 ('db:snowflake');
ALTER TABLE data.device_methods DROP CONSTRAINT device_methods_protocol_check,
 ADD CONSTRAINT device_methods_protocol_fk FOREIGN KEY(protocol) REFERENCES data.device_protocol_catalog(protocol);

ALTER TABLE data.device_methods ADD COLUMN options jsonb NOT NULL DEFAULT '{}' CHECK(jsonb_typeof(options)='object' AND octet_length(options::text)<=2048);
CREATE OR REPLACE FUNCTION api.device_layout(p_id text) RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('methods',COALESCE((SELECT jsonb_agg(jsonb_build_object('protocol',protocol,'port',port) || CASE WHEN options = '{}'::jsonb THEN '{}'::jsonb ELSE jsonb_build_object('options',options) END ORDER BY position) FROM data.device_methods WHERE device_id=p_id),'[]'), 'accounts',COALESCE((SELECT jsonb_agg(credential_id ORDER BY position) FROM data.device_accounts WHERE device_id=p_id),'[]'));
$$;
CREATE OR REPLACE FUNCTION api.set_device_layout(p_id text,p_platform text,p_layout jsonb) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NOT EXISTS (SELECT FROM data.devices WHERE id=p_id AND tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid FOR UPDATE) THEN
   RAISE EXCEPTION '设备不可用' USING ERRCODE='23514';
 END IF;
 IF p_layout ? 'systemType' THEN
   PERFORM 1 FROM data.device_platforms WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND name=p_platform AND defaults->>'systemType'=p_layout->>'systemType' FOR SHARE;
   IF NOT FOUND THEN RAISE EXCEPTION '系统类型与连接选型不匹配' USING ERRCODE='23514'; END IF;
 END IF;
 UPDATE data.devices SET platform_name=p_platform WHERE id=p_id;
 DELETE FROM data.device_methods WHERE device_id=p_id;
 INSERT INTO data.device_methods(device_id,protocol,port,position,options) SELECT p_id,v->>'protocol',(v->>'port')::int,i,COALESCE(v->'options','{}'::jsonb) FROM jsonb_array_elements(p_layout->'methods') WITH ORDINALITY a(v,i);
 IF EXISTS (SELECT FROM jsonb_array_elements_text(p_layout->'accounts') a(id)
   LEFT JOIN data.device_credentials c ON c.id=a.id WHERE NOT EXISTS
   (SELECT FROM data.device_methods m WHERE m.device_id=p_id AND m.protocol=c.protocol)) THEN
   RAISE EXCEPTION '凭据协议与连接方式不匹配' USING ERRCODE='23514';
 END IF;
 DELETE FROM data.device_accounts WHERE device_id=p_id;
 INSERT INTO data.device_accounts(device_id,credential_id,position) SELECT p_id,v,i FROM jsonb_array_elements_text(p_layout->'accounts') WITH ORDINALITY a(v,i);
END; $$;
