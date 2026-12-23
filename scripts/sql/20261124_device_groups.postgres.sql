-- 仅用于干净安装：租户代码、名称和平台身份都不能充当资产归属。
CREATE TABLE IF NOT EXISTS data.device_groups (
  tenant_id uuid NOT NULL DEFAULT nullif(current_setting('adms.tenant_id',true),'')::uuid REFERENCES data.tenants(id),
  name text NOT NULL CHECK (name = btrim(name) AND octet_length(name) BETWEEN 1 AND 128 AND name !~ '[[:cntrl:]]'),
  PRIMARY KEY (tenant_id,name)
);
ALTER TABLE data.devices ADD COLUMN IF NOT EXISTS tenant_id uuid NOT NULL
  DEFAULT nullif(current_setting('adms.tenant_id',true),'')::uuid REFERENCES data.tenants(id);
ALTER TABLE data.devices ADD COLUMN IF NOT EXISTS group_name text NOT NULL DEFAULT 'DEFAULT';
ALTER TABLE data.devices ADD CONSTRAINT devices_tenant_group_fk FOREIGN KEY (tenant_id,group_name)
  REFERENCES data.device_groups(tenant_id,name) ON UPDATE CASCADE ON DELETE RESTRICT;
ALTER TABLE data.devices DROP CONSTRAINT uk_devices_name;
ALTER TABLE data.devices ADD CONSTRAINT uk_devices_name UNIQUE (tenant_id,name);
CREATE INDEX devices_group_name_idx ON data.devices(tenant_id,group_name);
ALTER TABLE data.devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.devices FORCE ROW LEVEL SECURITY;
CREATE POLICY devices_realm ON data.devices USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
ALTER TABLE data.device_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.device_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY device_groups_realm ON data.device_groups USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);

-- 函数退出时恢复调用者原有上下文，包括开通过程发生异常时。
CREATE FUNCTION data.initialize_tenant_group() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $$
DECLARE prior_realm text := coalesce(current_setting('adms.tenant_id',true),'');
BEGIN
  PERFORM set_config('adms.tenant_id',NEW.id::text,true);
  INSERT INTO data.device_groups(tenant_id,name) VALUES (NEW.id,'DEFAULT');
  PERFORM set_config('adms.tenant_id',prior_realm,true);
  RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION data.initialize_tenant_group() FROM PUBLIC;
CREATE TRIGGER tenant_default_group AFTER INSERT ON data.tenants FOR EACH ROW EXECUTE FUNCTION data.initialize_tenant_group();
CREATE OR REPLACE FUNCTION api.assign_device_group(p_id text,p_group text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 UPDATE data.devices SET group_name=p_group WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND id=p_id;
$$;
CREATE OR REPLACE FUNCTION api.manage_device_group(p_action text,p_name text,p_target text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF p_name='DEFAULT' OR starts_with(p_name,'DEFAULT.') OR p_target='DEFAULT' OR starts_with(p_target,'DEFAULT.') THEN RETURN false;
 ELSIF p_action='create' THEN INSERT INTO data.device_groups(name) VALUES(p_name);
 ELSIF p_action='rename' THEN UPDATE data.device_groups SET name=p_target WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND name=p_name;
 ELSIF p_action='delete' THEN DELETE FROM data.device_groups WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND name=p_name;
 ELSE RETURN false; END IF;
 RETURN FOUND;
END; $$;
INSERT INTO data.nodes(id,name,type,status,host,port,location) VALUES ('node-local','本地节点','physical','online','localhost',784,'default') ON CONFLICT (id) DO NOTHING;
REVOKE ALL ON FUNCTION api.manage_device_group(text,text,text),api.assign_device_group(text,text) FROM PUBLIC;

ALTER TABLE data.device_groups
  ADD COLUMN IF NOT EXISTS cidrs text[] NOT NULL DEFAULT '{}' CHECK (cardinality(cidrs) <= 40),
  ADD COLUMN IF NOT EXISTS auto_assign boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS description text NOT NULL DEFAULT '';

CREATE OR REPLACE FUNCTION api.manage_device_group_v2(
  p_action text, p_name text, p_target text, p_cidrs text[], p_auto_assign boolean, p_description text,
  p_add text[], p_remove text[]
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data, audit AS $$
BEGIN
  IF (p_name='DEFAULT' OR starts_with(p_name,'DEFAULT.')) AND (p_action <> 'update' OR COALESCE(p_target,p_name) <> p_name) THEN
    RETURN false;
  ELSIF p_target IS DISTINCT FROM p_name AND (p_target='DEFAULT' OR starts_with(p_target,'DEFAULT.')) THEN
    RETURN false;
  ELSIF p_action = 'create' THEN
    INSERT INTO data.device_groups(name, cidrs, auto_assign, description)
    VALUES (p_name, COALESCE(p_cidrs, '{}'), COALESCE(p_auto_assign, false), COALESCE(p_description, ''));
  ELSIF p_action = 'rename' THEN
    UPDATE data.device_groups SET name = p_target WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND name = p_name;
  ELSIF p_action = 'update' THEN
    UPDATE data.device_groups
       SET name = COALESCE(NULLIF(p_target, ''), name),
           cidrs = ARRAY(SELECT DISTINCT net FROM unnest(COALESCE(p_cidrs, cidrs) || COALESCE(p_add, '{}')) net
                          WHERE NOT (net = ANY(COALESCE(p_remove, '{}'))) ORDER BY net),
           auto_assign = COALESCE(p_auto_assign, auto_assign),
           description = COALESCE(p_description, description)
     WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND name = p_name;
  ELSIF p_action = 'delete' THEN
    DELETE FROM data.device_groups WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND name = p_name;
  ELSE
    RETURN false;
  END IF;
  RETURN FOUND;
END; $$;

REVOKE ALL ON FUNCTION api.manage_device_group_v2(text,text,text,text[],boolean,text,text[],text[]) FROM PUBLIC;
