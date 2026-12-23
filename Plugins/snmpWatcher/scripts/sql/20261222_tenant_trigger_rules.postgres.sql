-- 无可信归属的历史规则不应默认为任何租户；部署合同从干净库启动。
ALTER TABLE data.snmp_trigger_rule ADD COLUMN tenant_id uuid NOT NULL,
  DROP CONSTRAINT snmp_trigger_rule_pkey, ADD PRIMARY KEY (tenant_id,id);
ALTER TABLE data.snmp_trigger_state ADD COLUMN tenant_id uuid NOT NULL, ADD COLUMN device_id varchar(64) NOT NULL,
  DROP CONSTRAINT snmp_trigger_state_pkey, ADD PRIMARY KEY (tenant_id,rule_id,device_id,item_id),
  ADD FOREIGN KEY (tenant_id,rule_id) REFERENCES data.snmp_trigger_rule(tenant_id,id) ON DELETE CASCADE;
ALTER TABLE data.snmp_trigger_rule ALTER tenant_id SET DEFAULT nullif(current_setting('adms.tenant_id',true),'')::uuid;
ALTER TABLE data.snmp_trigger_state ALTER tenant_id SET DEFAULT nullif(current_setting('adms.tenant_id',true),'')::uuid;
ALTER TABLE data.snmp_trigger_rule ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.snmp_trigger_rule FORCE ROW LEVEL SECURITY;
ALTER TABLE data.snmp_trigger_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.snmp_trigger_state FORCE ROW LEVEL SECURITY;
CREATE POLICY trigger_rule_realm ON data.snmp_trigger_rule USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
CREATE POLICY trigger_state_realm ON data.snmp_trigger_state USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
ALTER TABLE data.snmp_sample DROP CONSTRAINT uk_snmp_sample_item_checked,
  ADD UNIQUE(device_id,item_id,checked_at);
DROP FUNCTION IF EXISTS api.upsert_snmp_trigger_state(text,text,text,text,bigint,bigint,text);
