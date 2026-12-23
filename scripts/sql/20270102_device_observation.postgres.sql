-- 系统探测的租户来自后台已登记设备；过期、撤权、重复观测不能产生上线或离线事件。
CREATE VIEW data.due_device_observation_targets WITH (security_invoker=true) AS
SELECT d.tenant_id,d.id,d.updated_at AS revision,COALESCE(d.address,d.ip,'') AS host,d.ssh_port,
  d.protocol,d.probe_config,d.status_checked_at FROM data.devices d
  JOIN data.tenants t ON t.id=d.tenant_id AND t.enabled
  JOIN data.tenant_package_features f ON f.package_id=t.package_id AND f.feature_key='feature.my-assets.device-management.view'
  WHERE d.tenant_id=data.session_tenant() AND d.ownership_state='OWNED';

CREATE FUNCTION api.record_device_observation(p_id text,p_revision bigint,p_status text,
  p_source text,p_reason text,p_at bigint) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid := data.session_tenant(); previous text;
BEGIN
  IF NOT audit.is_safe_token(p_id,64) OR p_revision IS NULL OR p_status IS NULL
    OR p_status NOT IN ('online','offline','warning','unknown') OR p_source IS NULL
    OR p_source NOT IN ('tcp','http','snmp','none','arp','udp','syn')
    OR NOT audit.is_safe_token(p_reason,64) OR p_at IS NULL OR p_at < 0
  THEN RAISE EXCEPTION 'invalid_probe_result' USING ERRCODE='22023'; END IF;
  PERFORM FROM data.tenants t JOIN data.tenant_package_features f ON t.package_id=f.package_id
    WHERE t.id=realm AND t.enabled AND f.feature_key='feature.my-assets.device-management.view'
    FOR SHARE OF t,f;
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT status INTO previous FROM data.devices
    WHERE tenant_id=realm AND id=p_id AND updated_at=p_revision AND ownership_state='OWNED'
      AND (status_checked_at IS NULL OR status_checked_at < p_at) FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  UPDATE data.devices SET status=p_status,status_source=p_source,status_reason=p_reason,status_checked_at=p_at,
    last_seen_at=CASE WHEN p_status='online' THEN p_at ELSE last_seen_at END WHERE tenant_id=realm AND id=p_id;
  IF previous IS DISTINCT FROM p_status AND p_status IN ('online','offline') THEN RETURN 'device.'||p_status; END IF;
  RETURN NULL;
END $$;
-- 既有调用入口与新入口共用相同的归属、授权与时序检查。
CREATE OR REPLACE FUNCTION api.publish_device_probe(p_id text,p_revision bigint,p_status text,
  p_source text,p_reason text,p_now bigint) RETURNS void LANGUAGE sql SECURITY INVOKER SET search_path=pg_catalog AS $$
  SELECT api.record_device_observation(p_id,p_revision,p_status,p_source,p_reason,p_now);
$$;
REVOKE ALL ON FUNCTION api.record_device_observation(text,bigint,text,text,text,bigint) FROM PUBLIC;
