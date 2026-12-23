-- 此迁移仅对干净安装库执行。空上下文不允许新增或读取资产关联。
ALTER TABLE data.device_credentials ADD COLUMN tenant_id uuid NOT NULL
  DEFAULT nullif(current_setting('adms.tenant_id',true),'')::uuid REFERENCES data.tenants(id),
  ADD UNIQUE (tenant_id,id);
ALTER TABLE data.devices ADD UNIQUE (tenant_id,id), DROP CONSTRAINT fk_devices_credential,
  ADD FOREIGN KEY (tenant_id,credential_id) REFERENCES data.device_credentials(tenant_id,id) ON DELETE RESTRICT;
ALTER TABLE data.device_methods ADD COLUMN tenant_id uuid NOT NULL
  DEFAULT nullif(current_setting('adms.tenant_id',true),'')::uuid REFERENCES data.tenants(id),
  DROP CONSTRAINT device_methods_device_id_fkey,
  ADD FOREIGN KEY (tenant_id,device_id) REFERENCES data.devices(tenant_id,id) ON DELETE CASCADE;
ALTER TABLE data.device_accounts ADD COLUMN tenant_id uuid NOT NULL
  DEFAULT nullif(current_setting('adms.tenant_id',true),'')::uuid REFERENCES data.tenants(id),
  DROP CONSTRAINT device_accounts_device_id_fkey, DROP CONSTRAINT device_accounts_credential_id_fkey,
  ADD FOREIGN KEY (tenant_id,device_id) REFERENCES data.devices(tenant_id,id) ON DELETE CASCADE,
  ADD FOREIGN KEY (tenant_id,credential_id) REFERENCES data.device_credentials(tenant_id,id) ON DELETE RESTRICT;
ALTER TABLE data.platform_accounts ADD FOREIGN KEY (tenant_id,credential_id)
  REFERENCES data.device_credentials(tenant_id,id) ON DELETE RESTRICT;
CREATE INDEX tenant_credentials_page ON data.device_credentials(tenant_id,(category='account-template'),updated_at DESC,name,id);
ALTER TABLE data.device_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.device_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY credential_realm ON data.device_credentials USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
ALTER TABLE data.device_methods ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.device_methods FORCE ROW LEVEL SECURITY;
CREATE POLICY method_realm ON data.device_methods USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
ALTER TABLE data.device_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.device_accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY account_realm ON data.device_accounts USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);

-- 节点勾选只记录选择器状态，设备访问必须有单独的设备授权。
ALTER TABLE data.user_resources ADD tenant_id uuid NOT NULL DEFAULT data.session_tenant(),
  ADD device_id varchar(64), ADD node_id varchar(64),
  ADD FOREIGN KEY (tenant_id,user_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE,
  ADD FOREIGN KEY (tenant_id,device_id) REFERENCES data.devices(tenant_id,id) ON DELETE CASCADE,
  ADD FOREIGN KEY (node_id) REFERENCES data.nodes(id) ON DELETE RESTRICT,
  ADD CHECK (num_nonnulls(device_id,node_id)=1 AND resource_id=coalesce(device_id,node_id));
ALTER TABLE data.user_resources ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.user_resources FORCE ROW LEVEL SECURITY;
CREATE POLICY resource_realm ON data.user_resources USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
CREATE VIEW data.readable_device_ids WITH (security_invoker=true, security_barrier=true) AS
SELECT g.tenant_id,g.device_id FROM data.user_resources g
WHERE g.tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND g.device_id IS NOT NULL
  AND g.user_id=nullif(current_setting('adms.actor_id',true),'')
  AND EXISTS (SELECT FROM data.principal_effective_apis a WHERE a.user_id=g.user_id AND a.api_code='GET:/api/v1/my-assets/devices');

-- 运行账户没有修改授权表的权限；锁住已分配项直到设备登记事务提交。
CREATE FUNCTION api.lock_assigned_device_node(p_node text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT EXISTS(SELECT 1 FROM data.user_resources
    WHERE tenant_id=data.session_tenant() AND user_id=current_setting('adms.actor_id',true)
      AND node_id=p_node FOR SHARE);
$$;
REVOKE ALL ON FUNCTION api.lock_assigned_device_node(text) FROM PUBLIC;
