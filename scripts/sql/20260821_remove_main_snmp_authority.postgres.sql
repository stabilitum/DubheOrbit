-- D2-3：主库只保留 alerts 脱敏投影；SNMP 配置、采样、规则和通知状态归 adms_snmp。
-- 先删除旧 API，再删除其数据表，使已有开发实例和全量重建得到相同的权威边界。
DO $$
DECLARE
  function_signature TEXT;
BEGIN
  FOR function_signature IN
    SELECT procedure.oid::regprocedure::TEXT
    FROM pg_catalog.pg_proc AS procedure
    JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
    WHERE namespace.nspname = 'api'
      AND procedure.proname = ANY (ARRAY[
        'upsert_snmp_runner_config',
        'create_snmp_oid_library',
        'upsert_device_snmp_config',
        'replace_snmp_monitor_items',
        'insert_snmp_history',
        'delete_snmp_history_older_than',
        'upsert_snmp_trigger_rule',
        'delete_snmp_trigger_rule',
        'upsert_snmp_trigger_state',
        'upsert_snmp_action_rule',
        'delete_snmp_action_rule',
        'insert_snmp_action_dispatch',
        'promote_due_snmp_escalations',
        'claim_due_snmp_notifications',
        'mark_snmp_notification_sent',
        'mark_snmp_notification_failure',
        'replay_snmp_notification_dead_letter'
      ]::TEXT[])
  LOOP
    EXECUTE format('DROP FUNCTION %s', function_signature);
  END LOOP;
END;
$$;

DROP TABLE IF EXISTS data.snmp_action_dispatch;
DROP TABLE IF EXISTS data.snmp_action_rules;
DROP TABLE IF EXISTS data.snmp_trigger_state;
DROP TABLE IF EXISTS data.snmp_trigger_rules;
DROP TABLE IF EXISTS data.snmp_history;
DROP TABLE IF EXISTS data.snmp_monitor_items;
DROP TABLE IF EXISTS data.device_snmp_config;
DROP TABLE IF EXISTS data.snmp_oid_library;
DROP TABLE IF EXISTS data.snmp_runner_config;
