-- 仅临时 CI 数据库执行；受限角色仅 SELECT + EXECUTE，密码样例代表应用已加密的密文。
BEGIN;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
\ir asset-creator.inc.sql
CREATE ROLE device_test_runtime NOLOGIN;
GRANT USAGE ON SCHEMA data, api, audit TO device_test_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO device_test_runtime;
REVOKE ALL ON data.device_credentials,data.device_method_bindings FROM device_test_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO device_test_runtime;
SET LOCAL ROLE device_test_runtime;
SAVEPOINT device_save;
SELECT api.create_node('node-fk-test','引用约束测试','virtual','offline','255.255.255.255',784,NULL,NULL,FALSE,NULL);
SELECT api.create_device_credential(
  'cred-inline-test', 'device-auth', 'rdp', 'password', '测试设备凭据', NULL,
  'DOMAIN\operator', 'encrypted-test-payload', NULL, 1000::BIGINT
);
SELECT api.create_device(
  'dev-inline-test', '测试设备', 'server', 'offline', '192.0.2.62', 3389,
  'DOMAIN\operator', 'cred-inline-test', 'password', 'rdp', TRUE,
  NULL, NULL, NULL, '192.0.2.62', 'node-fk-test', NULL, NULL, 1000::BIGINT
);
SELECT api.set_device_probe_config('dev-inline-test', '{"tcp":true,"http":false,"httpPort":80,"https":false,"arp":false,"udp":false,"syn":false,"udpPort":33434}');
SELECT api.publish_device_probe('dev-inline-test', 999::BIGINT, 'online', 'tcp', 'tcp_connected', 1001::BIGINT);
DO $$ BEGIN
  IF (SELECT status FROM data.devices WHERE id = 'dev-inline-test') <> 'unknown' THEN
    RAISE EXCEPTION '旧设备版本不能发布探测结果';
  END IF;
END $$;
SELECT api.publish_device_probe('dev-inline-test', 1000::BIGINT, 'online', 'tcp', 'tcp_connected', 1002::BIGINT);
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM data.devices WHERE id = 'dev-inline-test' AND status = 'online'
    AND status_source = 'tcp' AND last_seen_at = 1002) THEN
    RAISE EXCEPTION '探测状态未发布';
  END IF;
  BEGIN
    PERFORM api.set_device_probe_config('dev-inline-test', '{"tcp":true,"http":false,"httpPort":0,"https":false}');
    RAISE EXCEPTION '非法端口未被拒绝';
  EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
END $$;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM data.devices d JOIN data.credential_metadata c ON c.id = d.credential_id
    WHERE d.id = 'dev-inline-test' AND c.owner_id = 'fixture-asset-owner'
  ) THEN
    RAISE EXCEPTION '设备未绑定持久化凭据';
  END IF;
END;
$$;
DO $$
BEGIN
  BEGIN
    PERFORM api.delete_node('node-fk-test');
    RAISE EXCEPTION '已绑定节点不应允许删除';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  BEGIN
    PERFORM api.delete_device_credential('cred-inline-test');
    RAISE EXCEPTION '已绑定凭据不应允许删除';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
END;
$$;
SAVEPOINT cleanup_save;
SELECT api.delete_device('dev-inline-test');
DO $$ BEGIN
  IF NOT EXISTS(SELECT FROM data.devices WHERE id='dev-inline-test' AND ownership_state='ARCHIVED')
    OR EXISTS(SELECT FROM data.device_cleanup_jobs WHERE device_id='dev-inline-test') THEN
    RAISE EXCEPTION '归档应保留设备和历史数据'; END IF;
END $$;
-- 已入队的维护任务仍按原租约结算。模拟历史作业的插入由夹具所有者执行。
RESET ROLE;
INSERT INTO data.device_cleanup_jobs(device_id) VALUES('dev-inline-test');
SET LOCAL ROLE device_test_runtime;
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM api.claim_device_cleanup_with_origin('00000000-0000-0000-0000-000000000001')
    WHERE device_id='dev-inline-test' AND tenant_id=current_setting('adms.tenant_id')::uuid) THEN
    RAISE EXCEPTION '退役任务未保留真实设备归属';
  END IF;
END $$;
SELECT api.finish_device_cleanup('00000000-0000-0000-0000-000000000002', ARRAY['dev-inline-test']);
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM data.device_cleanup_jobs WHERE device_id = 'dev-inline-test' AND lease_id IS NOT NULL) THEN
    RAISE EXCEPTION '无效租约不得清理任务';
  END IF;
END;
$$;
SELECT api.finish_device_cleanup('00000000-0000-0000-0000-000000000001', ARRAY['dev-inline-test']);
DO $$
BEGIN
  IF EXISTS (SELECT FROM data.device_cleanup_jobs WHERE device_id = 'dev-inline-test') THEN
    RAISE EXCEPTION '有效租约完成后应移除任务';
  END IF;
END;
$$;
ROLLBACK TO SAVEPOINT cleanup_save;
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM data.devices WHERE id = 'dev-inline-test' AND ownership_state='OWNED')
     OR EXISTS (SELECT FROM data.device_cleanup_jobs WHERE device_id = 'dev-inline-test') THEN
    RAISE EXCEPTION '未回滚设备归档或清理夹具';
  END IF;
END;
$$;
ROLLBACK TO SAVEPOINT device_save;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM data.credential_metadata WHERE id = 'cred-inline-test')
    OR EXISTS (SELECT 1 FROM data.devices WHERE id = 'dev-inline-test') THEN
    RAISE EXCEPTION '事务回滚后设备或凭据残留';
  END IF;
END;
$$;
ROLLBACK;
