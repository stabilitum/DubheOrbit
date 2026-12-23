-- 首次部署从空库启动；旧设备没有可信租户，拒绝将历史监控数据认领给首个写入者。
DO $$ BEGIN
  IF EXISTS (SELECT FROM data.snmp_device_config) OR EXISTS (SELECT FROM data.snmp_monitor_item)
    OR EXISTS (SELECT FROM data.snmp_sample) OR EXISTS (SELECT FROM data.snmp_credential_lease)
  THEN RAISE EXCEPTION '监控历史无可信归属，需要从干净的 SNMP 库初始化'; END IF;
END $$;
CREATE TABLE data.snmp_device_origin (
  device_id varchar(64) PRIMARY KEY,
  tenant_id uuid NOT NULL
);
ALTER TABLE data.snmp_device_origin ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.snmp_device_origin FORCE ROW LEVEL SECURITY;
CREATE POLICY monitoring_realm ON data.snmp_device_origin
  USING (tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
