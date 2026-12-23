-- 不从收件地址或旧规则名猜测历史归属；非空旧队列须先由管理员处理。
ALTER TABLE data.snmp_action_dispatch ADD COLUMN tenant_id uuid NOT NULL;
ALTER TABLE data.snmp_action_dispatch ALTER COLUMN tenant_id SET DEFAULT
  nullif(current_setting('adms.tenant_id',true),'')::uuid;
DROP INDEX data.uk_snmp_action_dispatch_dedup;
CREATE UNIQUE INDEX uk_snmp_action_dispatch_dedup ON data.snmp_action_dispatch
  (tenant_id,alert_id,rule_id,action_kind,COALESCE(target,''));
CREATE INDEX snmp_dispatch_realm_due ON data.snmp_action_dispatch
  (tenant_id,COALESCE(next_attempt_at,created_at),id) WHERE status IN ('pending','delivering');
ALTER TABLE data.snmp_action_dispatch ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.snmp_action_dispatch FORCE ROW LEVEL SECURITY;
CREATE POLICY dispatch_realm ON data.snmp_action_dispatch
  USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);

-- 仅部署管理员维护，运行身份不可改写。一个目标仅使用明确登记的适配器。
CREATE TABLE data.snmp_notification_grants (
  tenant_id uuid NOT NULL, channel text NOT NULL CHECK (channel IN ('email','webhook','sms')),
  target varchar(512) NOT NULL CHECK (target<>''), profile varchar(64) NOT NULL CHECK (profile<>''),
  PRIMARY KEY(tenant_id,channel,target)
);
ALTER TABLE data.snmp_notification_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.snmp_notification_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_grant_realm ON data.snmp_notification_grants
  USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
