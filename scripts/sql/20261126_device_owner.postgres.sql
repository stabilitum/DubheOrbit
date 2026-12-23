ALTER TABLE data.devices ADD COLUMN IF NOT EXISTS owner_id varchar(64);
ALTER TABLE data.devices ADD CONSTRAINT devices_tenant_owner_fk FOREIGN KEY (tenant_id,owner_id)
  REFERENCES data.iam_users(tenant_id,id) ON DELETE SET NULL (owner_id);
CREATE INDEX IF NOT EXISTS devices_owner_id_idx ON data.devices(owner_id) WHERE owner_id IS NOT NULL;

