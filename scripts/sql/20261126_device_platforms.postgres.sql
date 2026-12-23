-- 目录只存随包发布的公共连接参数；凭据和监控密钥只能写入租户副本。
CREATE TABLE data.device_platform_catalog (
 name text PRIMARY KEY,
 defaults jsonb NOT NULL CHECK (jsonb_typeof(defaults)='object' AND defaults ?& ARRAY['systemType','protocol','groupName','rdpValidateCertificate','layout']
   AND defaults - ARRAY['systemType','protocol','groupName','rdpValidateCertificate','layout']='{}'
   AND jsonb_typeof(defaults->'layout')='object' AND (defaults->'layout') ?& ARRAY['methods','accounts']
   AND jsonb_typeof(defaults #> '{layout,methods}')='array' AND defaults #> '{layout,accounts}'='[]'::jsonb AND (defaults->'layout') - ARRAY['methods','accounts']='{}'::jsonb)
);
CREATE TABLE data.device_platforms (
 tenant_id uuid NOT NULL DEFAULT nullif(current_setting('adms.tenant_id',true),'')::uuid REFERENCES data.tenants(id),
 name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 64 AND name=btrim(name)),
 defaults jsonb NOT NULL CHECK(jsonb_typeof(defaults)='object'), secrets jsonb NOT NULL DEFAULT '{}',
 PRIMARY KEY(tenant_id,name)
);
ALTER TABLE data.device_platforms ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.device_platforms FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_realm ON data.device_platforms USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
CREATE FUNCTION data.initialize_tenant_platforms() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $$
DECLARE prior_realm text := coalesce(current_setting('adms.tenant_id',true),'');
BEGIN
 PERFORM set_config('adms.tenant_id',NEW.id::text,true);
 INSERT INTO data.device_platforms(tenant_id,name,defaults) SELECT NEW.id,name,defaults FROM data.device_platform_catalog;
 PERFORM set_config('adms.tenant_id',prior_realm,true);
 RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION data.initialize_tenant_platforms() FROM PUBLIC;
CREATE TRIGGER tenant_default_platforms AFTER INSERT ON data.tenants FOR EACH ROW EXECUTE FUNCTION data.initialize_tenant_platforms();
ALTER TABLE data.devices ADD COLUMN platform_name text,
 ADD FOREIGN KEY(tenant_id,platform_name) REFERENCES data.device_platforms(tenant_id,name) ON DELETE RESTRICT;
CREATE INDEX IF NOT EXISTS devices_platform_name_idx ON data.devices(platform_name);
CREATE TABLE IF NOT EXISTS data.device_methods (
 device_id text REFERENCES data.devices(id) ON DELETE CASCADE, protocol text CHECK(protocol IN ('ssh','rdp','vnc','telnet')), port int NOT NULL CHECK(port BETWEEN 1 AND 65535), position int NOT NULL, PRIMARY KEY(device_id,protocol)
);
CREATE TABLE IF NOT EXISTS data.device_accounts (
 device_id text REFERENCES data.devices(id) ON DELETE CASCADE, credential_id text REFERENCES data.device_credentials(id) ON DELETE RESTRICT, position int NOT NULL, PRIMARY KEY(device_id,credential_id)
);
CREATE INDEX IF NOT EXISTS device_accounts_credential_idx ON data.device_accounts(credential_id);
CREATE TABLE IF NOT EXISTS data.platform_accounts (
 tenant_id uuid NOT NULL DEFAULT nullif(current_setting('adms.tenant_id',true),'')::uuid,
 platform text NOT NULL, FOREIGN KEY(tenant_id,platform) REFERENCES data.device_platforms(tenant_id,name) ON DELETE CASCADE,
 credential_id text REFERENCES data.device_credentials(id) ON DELETE RESTRICT, PRIMARY KEY(tenant_id,platform,credential_id)
);
ALTER TABLE data.platform_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.platform_accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_account_realm ON data.platform_accounts USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
CREATE INDEX IF NOT EXISTS platform_accounts_credential_idx ON data.platform_accounts(credential_id);
CREATE OR REPLACE FUNCTION api.device_layout(p_id text) RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('methods',COALESCE((SELECT jsonb_agg(jsonb_build_object('protocol',protocol,'port',port) ORDER BY position) FROM data.device_methods WHERE device_id=p_id),'[]'), 'accounts',COALESCE((SELECT jsonb_agg(credential_id ORDER BY position) FROM data.device_accounts WHERE device_id=p_id),'[]'));
$$;
CREATE OR REPLACE FUNCTION api.set_device_layout(p_id text,p_platform text,p_layout jsonb) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 UPDATE data.devices SET platform_name=p_platform WHERE id=p_id;
 DELETE FROM data.device_methods WHERE device_id=p_id;
 INSERT INTO data.device_methods SELECT p_id,v->>'protocol',(v->>'port')::int,i FROM jsonb_array_elements(p_layout->'methods') WITH ORDINALITY a(v,i);
 IF EXISTS (SELECT FROM jsonb_array_elements_text(p_layout->'accounts') a(id)
   LEFT JOIN data.device_credentials c ON c.id=a.id WHERE NOT EXISTS
   (SELECT FROM data.device_methods m WHERE m.device_id=p_id AND m.protocol=c.protocol)) THEN
   RAISE EXCEPTION '凭据协议与连接方式不匹配' USING ERRCODE='23514';
 END IF;
 DELETE FROM data.device_accounts WHERE device_id=p_id;
 INSERT INTO data.device_accounts SELECT p_id,v,i FROM jsonb_array_elements_text(p_layout->'accounts') WITH ORDINALITY a(v,i);
END; $$;
CREATE OR REPLACE FUNCTION api.write_device_platform(p_name text,p_defaults jsonb,p_secrets jsonb,p_action text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid := nullif(current_setting('adms.tenant_id',true),'')::uuid;
 active_keys text[] := CASE
   WHEN p_defaults #>> '{monitoring,version}' IN ('v1','v2c') THEN ARRAY['community']
   WHEN p_defaults #>> '{monitoring,version}'='v3' THEN CASE btrim(p_defaults #>> '{monitoring,securityLevel}')
     WHEN 'authPriv' THEN ARRAY['authPassphrase','privPassphrase']
     WHEN 'authNoPriv' THEN ARRAY['authPassphrase'] ELSE ARRAY[]::text[] END
   ELSE ARRAY[]::text[] END;
BEGIN
 IF realm IS NULL THEN RETURN false; END IF;
 -- 空白密钥仅保留仍适用的密文；取消预设或降低安全级别后不能在下一次配置中复活旧值。
 IF p_action='create' THEN INSERT INTO data.device_platforms(tenant_id,name,defaults,secrets)
   SELECT realm,p_name,p_defaults,coalesce(jsonb_object_agg(key,value),'{}'::jsonb)
   FROM jsonb_each(p_secrets) WHERE key=ANY(active_keys) ON CONFLICT DO NOTHING;
 ELSIF p_action='update' THEN UPDATE data.device_platforms p SET defaults=p_defaults,
   secrets=(SELECT coalesce(jsonb_object_agg(key,value),'{}'::jsonb) FROM jsonb_each(p.secrets||p_secrets) WHERE key=ANY(active_keys))
   WHERE p.tenant_id=realm AND p.name=p_name;
 ELSIF p_action='describe' THEN UPDATE data.device_platforms SET defaults=jsonb_set(defaults,'{description}',p_defaults->'description') WHERE tenant_id=realm AND name=p_name;
 ELSIF p_action='delete' AND p_name NOT IN ('Windows','Linux') THEN DELETE FROM data.device_platforms WHERE tenant_id=realm AND name=p_name;
 ELSE RETURN false; END IF;
 IF NOT FOUND THEN RETURN false; END IF;
 IF p_action IN ('create','update') THEN
   DELETE FROM data.platform_accounts WHERE tenant_id=realm AND platform=p_name;
   INSERT INTO data.platform_accounts(tenant_id,platform,credential_id) SELECT realm,p_name,id FROM jsonb_array_elements_text(p_defaults #> '{layout,accounts}') a(id);
 END IF;
 RETURN true;
END; $$;
REVOKE ALL ON FUNCTION api.set_device_layout(text,text,jsonb),api.write_device_platform(text,jsonb,jsonb,text) FROM PUBLIC;
