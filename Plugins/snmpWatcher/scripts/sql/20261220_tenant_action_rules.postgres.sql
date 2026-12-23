-- 已有无归属的规则不能自动认领；仅干净部署或已完成归属核对的数据库可启用。
ALTER TABLE data.snmp_action_rule ADD COLUMN tenant_id uuid NOT NULL,
  DROP CONSTRAINT snmp_action_rule_pkey,
  ADD PRIMARY KEY (tenant_id, id);
ALTER TABLE data.snmp_action_rule ALTER COLUMN tenant_id SET DEFAULT
  nullif(current_setting('adms.tenant_id', true), '')::uuid;
ALTER TABLE data.snmp_action_rule ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.snmp_action_rule FORCE ROW LEVEL SECURITY;
CREATE POLICY action_rule_realm ON data.snmp_action_rule
  USING (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid);
CREATE INDEX action_rule_priority ON data.snmp_action_rule(tenant_id,priority,created_at DESC,id DESC);
