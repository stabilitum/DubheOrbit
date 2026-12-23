-- 设备可达性探测状态与受管协议配置；未观测设备由读取侧统一显示未知。
ALTER TABLE data.devices
  ADD COLUMN IF NOT EXISTS probe_config TEXT NOT NULL DEFAULT '{"tcp":true,"http":false,"httpPort":80,"https":false,"arp":false,"udp":false,"syn":false,"udpPort":33434}',
  ADD COLUMN IF NOT EXISTS status_source VARCHAR(32) NOT NULL DEFAULT 'none',
  ADD COLUMN IF NOT EXISTS status_reason VARCHAR(64) NOT NULL DEFAULT 'not_probed',
  ADD COLUMN IF NOT EXISTS status_checked_at BIGINT NULL;

CREATE OR REPLACE FUNCTION api.set_device_probe_config(p_id TEXT, p_config TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data, audit AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) OR p_config IS NULL OR octet_length(p_config) > 512
    OR jsonb_typeof(p_config::jsonb) IS DISTINCT FROM 'object'
    OR jsonb_typeof(p_config::jsonb->'httpPort') IS DISTINCT FROM 'number'
    OR (p_config::jsonb->>'httpPort')::int NOT BETWEEN 1 AND 65535
    OR (p_config::jsonb->>'udpPort')::int NOT BETWEEN 1 AND 65535
    OR jsonb_typeof(p_config::jsonb->'udpPort') IS DISTINCT FROM 'number'
    OR jsonb_typeof(p_config::jsonb->'arp') IS DISTINCT FROM 'boolean'
    OR jsonb_typeof(p_config::jsonb->'udp') IS DISTINCT FROM 'boolean'
    OR jsonb_typeof(p_config::jsonb->'syn') IS DISTINCT FROM 'boolean'
    OR jsonb_typeof(p_config::jsonb->'tcp') IS DISTINCT FROM 'boolean'
    OR jsonb_typeof(p_config::jsonb->'http') IS DISTINCT FROM 'boolean'
    OR jsonb_typeof(p_config::jsonb->'https') IS DISTINCT FROM 'boolean'
    OR NOT (p_config::jsonb ?& ARRAY['tcp','http','httpPort','https','arp','udp','syn','udpPort'])
    OR (p_config::jsonb - ARRAY['tcp','http','httpPort','https','arp','udp','syn','udpPort']) <> '{}'::jsonb
  THEN RAISE EXCEPTION 'invalid_probe_config' USING ERRCODE = '22023'; END IF;
  UPDATE data.devices SET probe_config = p_config, status = 'unknown', status_source = 'none',
    status_reason = 'not_probed', status_checked_at = NULL WHERE id = p_id;
END $$;

CREATE OR REPLACE FUNCTION api.publish_device_probe(p_id TEXT, p_revision BIGINT, p_status TEXT,
  p_source TEXT, p_reason TEXT, p_now BIGINT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data, audit AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) OR p_revision IS NULL
    OR p_status IS NULL OR p_status NOT IN ('online','offline','warning','unknown')
    OR p_source IS NULL OR p_source NOT IN ('tcp','http','snmp','none','arp','udp','syn')
    OR NOT audit.is_safe_token(p_reason, 64) OR p_now IS NULL OR p_now < 0
  THEN RAISE EXCEPTION 'invalid_probe_result' USING ERRCODE = '22023'; END IF;
  UPDATE data.devices SET status = p_status, status_source = p_source, status_reason = p_reason,
    status_checked_at = p_now, last_seen_at = CASE WHEN p_status = 'online' THEN p_now ELSE last_seen_at END
  WHERE id = p_id AND updated_at = p_revision AND (status_checked_at IS NULL OR status_checked_at <= p_now);
END $$;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;
