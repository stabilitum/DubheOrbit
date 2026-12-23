-- 设备行与布局分别推进版本，探测上报不触发布局失效。
ALTER TABLE data.devices ADD object_uuid uuid NOT NULL UNIQUE DEFAULT gen_random_uuid();
CREATE TRIGGER immutable_uuid BEFORE UPDATE OF object_uuid ON data.devices
    FOR EACH ROW EXECUTE FUNCTION data.guard_object_uuid();

CREATE TABLE data.device_layout_versions (
    tenant_id uuid NOT NULL,
    device_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    PRIMARY KEY (tenant_id,device_id),
    FOREIGN KEY (tenant_id,device_id) REFERENCES data.devices(tenant_id,id) ON DELETE CASCADE
);
ALTER TABLE data.device_layout_versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY layout_realm ON data.device_layout_versions FOR SELECT USING (tenant_id=data.session_tenant());

CREATE FUNCTION data.advance_device_layout() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    old_tenant uuid;
    old_device text;
    new_tenant uuid;
    new_device text;
BEGIN
    IF TG_OP='UPDATE' AND OLD IS NOT DISTINCT FROM NEW THEN RETURN NULL; END IF;
    IF TG_OP<>'INSERT' THEN old_tenant:=OLD.tenant_id; old_device:=OLD.device_id; END IF;
    IF TG_OP<>'DELETE' THEN new_tenant:=NEW.tenant_id; new_device:=NEW.device_id; END IF;
    -- 级联删除时父行已不可见，避免重新插入版本行。
    INSERT INTO data.device_layout_versions(tenant_id,device_id,revision)
        SELECT tenant_id,id,1 FROM data.devices
        WHERE (tenant_id,id) IN ((old_tenant,old_device),(new_tenant,new_device))
        ORDER BY tenant_id,id
        ON CONFLICT(tenant_id,device_id) DO UPDATE SET revision=data.device_layout_versions.revision+1;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.advance_device_layout() FROM PUBLIC;
CREATE TRIGGER layout_methods AFTER INSERT OR UPDATE OR DELETE ON data.device_methods
    FOR EACH ROW EXECUTE FUNCTION data.advance_device_layout();
CREATE TRIGGER layout_accounts AFTER INSERT OR UPDATE OR DELETE ON data.device_accounts
    FOR EACH ROW EXECUTE FUNCTION data.advance_device_layout();
