-- 临时运行角色只通过 API 修改 SNMP 数据，模拟设备删除重试与迟到的写入。
BEGIN;
SET LOCAL ROLE snmp_test_app;
SET LOCAL adms.tenant_id='00000000-0000-0000-0000-000000000001';
DO $$
DECLARE
  device TEXT := 'retire-test';
  revision TEXT := 'retire-test-revision';
BEGIN
  IF NOT api.upsert_snmp_credentials(device, 'v2c', 'test-ciphertext', NULL, NULL, 1) THEN
    RAISE EXCEPTION '未能准备测试设备';
  END IF;
  PERFORM api.issue_snmp_credential_lease('retire-lease', device, 'test-ref', revision, 1, 10);
  PERFORM api.publish_snmp_snapshot(revision, '{}'::jsonb, 1, NULL);
  PERFORM api.stage_snmp_worker_snapshot(revision,
    jsonb_build_object('snmpWatcher', jsonb_build_object('targets', jsonb_build_array(jsonb_build_object('deviceId', device)))));
  IF NOT api.delete_snmp_device_authority(device, 2) THEN
    RAISE EXCEPTION '首次删除未报告成功';
  END IF;
  IF api.delete_snmp_device_authority(device, 3) THEN
    RAISE EXCEPTION '重复删除应幂等';
  END IF;
  IF NOT EXISTS (SELECT FROM data.snmp_credential_lease WHERE lease_id = 'retire-lease' AND revoked_at = 2) THEN
    RAISE EXCEPTION '删除应撤销设备的既有租约';
  END IF;
  IF NOT EXISTS (SELECT FROM data.snmp_retired_device WHERE device_id = device AND retired_at = 2) THEN
    RAISE EXCEPTION '重试后未保留首次删除的墓碑';
  END IF;
  BEGIN
    PERFORM api.upsert_snmp_credentials(device, 'v2c', 'test-ciphertext', NULL, NULL, 4);
    RAISE EXCEPTION '迟到的配置保存不应重新创建设备';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  BEGIN
    PERFORM api.issue_snmp_credential_lease('late-lease', device, 'test-ref', revision, 4, 10);
    RAISE EXCEPTION '已删除设备不应再签发租约';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  BEGIN
    PERFORM api.activate_snmp_snapshot(revision);
    RAISE EXCEPTION '含已删除设备的工作快照不应激活';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  IF EXISTS (SELECT FROM data.snmp_device_config WHERE device_id = device)
     OR EXISTS (SELECT FROM data.snmp_config_snapshot s WHERE s.is_active AND s.revision = 'retire-test-revision') THEN
    RAISE EXCEPTION '删除后残留设备配置或活动快照';
  END IF;
END;
$$;
ROLLBACK;
