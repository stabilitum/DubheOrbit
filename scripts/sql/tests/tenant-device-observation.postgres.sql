-- 仅在 CI 临时库测试：观测以租户、设备版本和采样时间为键，重复提交不重复发布。
BEGIN;
CREATE ROLE observation_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA api,data TO observation_app;
GRANT SELECT ON data.due_device_observation_targets,data.devices,data.tenants,data.tenant_package_features TO observation_app;
GRANT EXECUTE ON FUNCTION data.session_tenant(), api.record_device_observation(text,bigint,text,text,text,bigint),
  api.publish_device_probe(text,bigint,text,text,text,bigint) TO observation_app;
SELECT id AS package FROM data.tenant_packages WHERE code='default' \gset
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT tenant_id AS tenant_a,principal_id AS owner_a FROM api.provision_tenant('qa-probe-a','观测甲',:'package','qa-probe-a-admin') \gset
SELECT tenant_id AS tenant_b FROM api.provision_tenant('qa-probe-b','观测乙',:'package','qa-probe-b-admin') \gset
SELECT set_config('adms.tenant_id',:'tenant_a',true);
SELECT set_config('adms.actor_id',:'owner_a',true);
INSERT INTO data.devices(id,name,type,status,updated_at) VALUES ('probe-a','甲已登记','server','unknown',100);
SET LOCAL ROLE observation_app;
DO $$ BEGIN
  IF NOT EXISTS(SELECT FROM data.due_device_observation_targets WHERE id='probe-a' AND revision=100) THEN RAISE EXCEPTION '未读取本租户设备'; END IF;
  IF api.record_device_observation('probe-a',100,'online','tcp','tcp_connected',1000) IS DISTINCT FROM 'device.online' THEN
    RAISE EXCEPTION '未发布第一次上线'; END IF;
  IF api.record_device_observation('probe-a',100,'online','tcp','tcp_connected',1001) IS NOT NULL OR
     api.record_device_observation('probe-a',100,'offline','tcp','timeout',1001) IS NOT NULL OR
     api.record_device_observation('probe-a',100,'offline','tcp','timeout',999) IS NOT NULL OR
     api.record_device_observation('probe-a',99,'offline','tcp','timeout',1002) IS NOT NULL THEN
    RAISE EXCEPTION '重复或过期结果产生了事件'; END IF;
  IF NOT EXISTS(SELECT FROM data.devices WHERE id='probe-a' AND status='online' AND status_checked_at=1001 AND last_seen_at=1001) THEN
    RAISE EXCEPTION '较旧结果覆盖了新的观测'; END IF;
  IF api.record_device_observation('probe-a',100,'offline','tcp','timeout',1002) IS DISTINCT FROM 'device.offline' THEN
    RAISE EXCEPTION '未发布离线'; END IF;
END $$;
SELECT set_config('adms.tenant_id',:'tenant_b',true);
SELECT api.publish_device_probe('probe-a',100,'online','tcp','tcp_connected',1003);
DO $$ BEGIN
  IF EXISTS(SELECT FROM data.due_device_observation_targets WHERE id='probe-a') THEN RAISE EXCEPTION '跨租户读取待检查设备'; END IF;
  IF api.record_device_observation('probe-a',100,'online','tcp','tcp_connected',1004) IS NOT NULL THEN
    RAISE EXCEPTION '发布了其他租户的设备事件'; END IF;
END $$;
SELECT set_config('adms.tenant_id',:'tenant_a',true);
RESET ROLE;
UPDATE data.tenants SET enabled=false WHERE id=:'tenant_a';
SET LOCAL ROLE observation_app;
SELECT api.publish_device_probe('probe-a',100,'online','tcp','tcp_connected',1005);
RESET ROLE;
UPDATE data.tenants SET enabled=true WHERE id=:'tenant_a';
DELETE FROM data.tenant_package_features WHERE package_id=:'package' AND feature_key='feature.my-assets.device-management.view';
SET LOCAL ROLE observation_app;
DO $$ BEGIN
  IF api.record_device_observation('probe-a',100,'online','tcp','tcp_connected',1006) IS NOT NULL OR
     NOT EXISTS(SELECT FROM data.devices WHERE id='probe-a' AND status='offline' AND status_checked_at=1002 AND last_seen_at=1001) THEN
    RAISE EXCEPTION '跨租户、停用或撤权后的结果仍被写入'; END IF;
END $$;
ROLLBACK;
