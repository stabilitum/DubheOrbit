-- SNMP-Watcher/Executor 运行时数据库命令接口。函数只接收结构化、已边界校验的值；
-- 凭据函数只保存 Executor 加密后的密文，不接收明文。

DROP FUNCTION IF EXISTS api.set_snmp_trigger_rule_status(text,boolean,bigint);
CREATE OR REPLACE FUNCTION api.set_snmp_trigger_rule_status(p_id TEXT, p_enabled BOOLEAN, p_now BIGINT, p_revision BIGINT)
RETURNS data.snmp_trigger_rule LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data, audit AS $$
DECLARE v_rule data.snmp_trigger_rule;
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) OR p_enabled IS NULL OR p_now IS NULL OR p_now < 0 THEN
    RAISE EXCEPTION 'invalid_status_patch' USING ERRCODE = '22023';
  END IF;
  UPDATE data.snmp_trigger_rule SET enabled = p_enabled, updated_at = greatest(updated_at+1,p_now) WHERE tenant_id = nullif(current_setting('adms.tenant_id',true),'')::uuid AND id = p_id AND updated_at=p_revision RETURNING * INTO v_rule;
  RETURN v_rule;
END;
$$;

CREATE OR REPLACE FUNCTION api.set_snmp_action_rule_status(p_id TEXT, p_enabled BOOLEAN, p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data, audit AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) OR p_enabled IS NULL OR p_now IS NULL OR p_now < 0 THEN
    RAISE EXCEPTION 'invalid_status_patch' USING ERRCODE = '22023';
  END IF;
  UPDATE data.snmp_action_rule SET enabled = p_enabled, updated_at = p_now WHERE id = p_id
    AND tenant_id = nullif(current_setting('adms.tenant_id',true),'')::uuid;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION audit.is_valid_snmp_oid_map(
  p_value TEXT,
  p_expected_count INT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
DECLARE
  parsed JSONB;
  item_count INT;
BEGIN
  IF p_value IS NULL OR octet_length(p_value) NOT BETWEEN 1 AND 262144
    OR p_expected_count IS NOT NULL AND p_expected_count NOT BETWEEN 0 AND 1000
  THEN
    RETURN FALSE;
  END IF;
  BEGIN
    parsed := p_value::JSONB;
  EXCEPTION WHEN invalid_text_representation THEN
    RETURN FALSE;
  END;
  IF jsonb_typeof(parsed) <> 'object' THEN
    RETURN FALSE;
  END IF;
  SELECT count(*)::INT INTO item_count FROM jsonb_object_keys(parsed);
  IF item_count > 1000 OR p_expected_count IS NOT NULL AND item_count <> p_expected_count THEN
    RETURN FALSE;
  END IF;
  RETURN NOT EXISTS (
    SELECT 1
    FROM jsonb_each(parsed) AS entry(key, value)
    WHERE octet_length(entry.key) NOT BETWEEN 1 AND 128
      OR entry.key !~ '^[A-Za-z0-9._-]+$'
      OR jsonb_typeof(entry.value) <> 'string'
      OR octet_length(entry.value #>> '{}') NOT BETWEEN 1 AND 512
      OR (entry.value #>> '{}') !~ '^\.?[0-9]+(\.[0-9]+)*$'
  );
END;
$$;

CREATE OR REPLACE FUNCTION audit.is_valid_snmp_json_text(p_value TEXT, p_max_bytes INT)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
DECLARE parsed JSONB;
BEGIN
  IF p_value IS NULL OR p_max_bytes IS NULL OR p_max_bytes NOT BETWEEN 1 AND 1048576
    OR octet_length(p_value) NOT BETWEEN 1 AND p_max_bytes
    OR p_value ~ '[\x00-\x1f\x7f]'
  THEN
    RETURN FALSE;
  END IF;
  BEGIN
    parsed := p_value::JSONB;
  EXCEPTION WHEN invalid_text_representation THEN
    RETURN FALSE;
  END;
  RETURN parsed IS NOT NULL;
END;
$$;

CREATE OR REPLACE FUNCTION audit.is_valid_snmp_value_map(p_value TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
DECLARE
  parsed JSONB;
  item_count INT;
BEGIN
  IF p_value IS NULL OR octet_length(p_value) NOT BETWEEN 1 AND 511
    OR p_value ~ '[\x00-\x1f\x7f]'
  THEN
    RETURN FALSE;
  END IF;
  BEGIN
    parsed := p_value::JSONB;
  EXCEPTION WHEN invalid_text_representation THEN
    RETURN FALSE;
  END;
  IF jsonb_typeof(parsed) <> 'object' THEN
    RETURN FALSE;
  END IF;
  SELECT count(*)::INT INTO item_count FROM jsonb_object_keys(parsed);
  IF item_count > 64 THEN
    RETURN FALSE;
  END IF;
  RETURN NOT EXISTS (
    SELECT 1
    FROM jsonb_each(parsed) AS entry(key, value)
    WHERE octet_length(entry.key) NOT BETWEEN 1 AND 128
      OR entry.key ~ '[\x00-\x1f\x7f]'
      OR jsonb_typeof(entry.value) <> 'string'
      OR octet_length(entry.value #>> '{}') > 255
      OR (entry.value #>> '{}') ~ '[\x00-\x1f\x7f]'
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.upsert_snmp_runner_config(
  p_polling_enabled BOOLEAN, p_interval_seconds INT, p_timeout_ms INT,
  p_retries INT, p_trap_enabled BOOLEAN, p_trap_listen_host TEXT,
  p_trap_listen_port INT, p_max_samples INT, p_version TEXT,
  p_target_host TEXT, p_target_port INT, p_oids_json TEXT,
  p_updated_by_user_id TEXT, p_updated_by_username TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_polling_enabled IS NULL
    OR p_interval_seconds IS NULL OR p_interval_seconds NOT BETWEEN 5 AND 86400
    OR p_timeout_ms IS NULL OR p_timeout_ms NOT BETWEEN 100 AND 60000
    OR p_retries IS NULL OR p_retries NOT BETWEEN 0 AND 10
    OR p_trap_enabled IS NULL
    OR NOT audit.is_bounded_text(p_trap_listen_host, 255)
    OR p_trap_listen_port IS NULL OR p_trap_listen_port NOT BETWEEN 1 AND 65535
    OR p_max_samples IS NULL OR p_max_samples NOT BETWEEN 1 AND 1000000
    OR p_version IS NULL OR p_version NOT IN ('v1', 'v2c', 'v3')
    OR p_target_host IS NULL OR octet_length(p_target_host) > 255
    OR p_target_host ~ '[\x00-\x1f\x7f]'
    OR p_target_port IS NULL OR p_target_port NOT BETWEEN 1 AND 65535
    OR NOT audit.is_valid_snmp_oid_map(p_oids_json, NULL)
    OR NOT audit.is_safe_token(p_updated_by_user_id, 64)
    OR NOT audit.is_bounded_text(p_updated_by_username, 128)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_runner_config' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.snmp_runner_config (
    config_id, polling_enabled, interval_seconds, timeout_ms, retries, trap_enabled,
    trap_listen_host, trap_listen_port, max_samples, version, target_host, target_port,
    oids_json, updated_by_user_id, updated_by_username, updated_at
  ) VALUES (
    'default', p_polling_enabled, p_interval_seconds, p_timeout_ms, p_retries,
    p_trap_enabled, p_trap_listen_host, p_trap_listen_port, p_max_samples,
    p_version, p_target_host, p_target_port, p_oids_json, p_updated_by_user_id,
    p_updated_by_username, p_now
  )
  ON CONFLICT (config_id) DO UPDATE SET
    polling_enabled = EXCLUDED.polling_enabled,
    interval_seconds = EXCLUDED.interval_seconds,
    timeout_ms = EXCLUDED.timeout_ms,
    retries = EXCLUDED.retries,
    trap_enabled = EXCLUDED.trap_enabled,
    trap_listen_host = EXCLUDED.trap_listen_host,
    trap_listen_port = EXCLUDED.trap_listen_port,
    max_samples = EXCLUDED.max_samples,
    version = EXCLUDED.version,
    target_host = EXCLUDED.target_host,
    target_port = EXCLUDED.target_port,
    oids_json = EXCLUDED.oids_json,
    updated_by_user_id = EXCLUDED.updated_by_user_id,
    updated_by_username = EXCLUDED.updated_by_username,
    updated_at = EXCLUDED.updated_at;
  PERFORM audit.append_command_audit(
    'snmp.runner_config.upserted', 'snmp_runner_config', 'default',
    jsonb_build_object('polling_enabled', p_polling_enabled, 'trap_enabled', p_trap_enabled), p_now
  );
  -- PLAN-03 P4b 方案 A（A3）：同一变更**入队**，由 relay 复制到主库审计。
  -- 与上面的本地审计**同函数同事务**：要么都写、要么都不写，部分提交窗口由此消失。
  PERFORM api.enqueue_outbox_event(
    gen_random_uuid(), gen_random_uuid(),
    'snmp.runner_config.upserted', 1::SMALLINT,
    'snmp_runner_config', 'default',
    jsonb_build_object(
      'polling_enabled', p_polling_enabled,
      'trap_enabled', p_trap_enabled,
      'updated_by_user_id', p_updated_by_user_id
    ),
    p_now, p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.create_snmp_oid_library(
  p_id TEXT, p_name TEXT, p_description TEXT, p_source TEXT,
  p_oid_count INT, p_oids_json TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_name, 255)
    OR p_description IS NOT NULL AND (
      octet_length(p_description) > 1000
      OR p_description ~ '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f<>]'
    )
    OR NOT audit.is_bounded_text(p_source, 64)
    OR p_oid_count IS NULL OR p_oid_count NOT BETWEEN 0 AND 1000
    OR NOT audit.is_valid_snmp_oid_map(p_oids_json, p_oid_count)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_oid_library' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.snmp_oid_library (
    id, name, description, source, oid_count, oids_json, created_at, updated_at
  ) VALUES (p_id, p_name, p_description, p_source, p_oid_count, p_oids_json, p_now, p_now);
  PERFORM audit.append_command_audit(
    'snmp.oid_library.created', 'snmp_oid_library', p_id,
    jsonb_build_object('source', p_source, 'oid_count', p_oid_count), p_now
  );
  -- PLAN-03 P4b（A3）：与本地审计同事务入队，供 relay 复制到主库。
  PERFORM api.enqueue_outbox_event(
    gen_random_uuid(), gen_random_uuid(),
    'snmp.oid_library.created', 1::SMALLINT,
    'snmp_oid_library', p_id,
    jsonb_build_object('source', p_source, 'oid_count', p_oid_count),
    p_now, p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.create_snmp_oid_library_v2(
  p_id TEXT, p_name TEXT, p_description TEXT, p_source TEXT,
  p_oid_count INT, p_oids_json TEXT, p_metadata_json TEXT,
  p_metadata_version TEXT, p_source_format TEXT, p_source_fingerprint TEXT,
  p_warnings_json TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_metadata JSONB;
  v_warnings JSONB;
BEGIN
  BEGIN
    v_metadata := p_metadata_json::JSONB;
  EXCEPTION WHEN invalid_text_representation THEN
    RAISE EXCEPTION 'invalid_snmp_oid_library_metadata' USING ERRCODE = '22023';
  END;
  BEGIN
    v_warnings := p_warnings_json::JSONB;
  EXCEPTION WHEN invalid_text_representation THEN
    RAISE EXCEPTION 'invalid_snmp_oid_library_warnings' USING ERRCODE = '22023';
  END;
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_name, 255)
    OR p_description IS NOT NULL AND (
      octet_length(p_description) > 1000
      OR p_description ~ '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f<>]'
    )
    OR NOT audit.is_bounded_text(p_source, 64)
    OR p_oid_count IS NULL OR p_oid_count NOT BETWEEN 0 AND 1000
    OR NOT audit.is_valid_snmp_oid_map(p_oids_json, p_oid_count)
    OR jsonb_typeof(v_metadata) <> 'array'
    OR jsonb_array_length(v_metadata) > 1000
    OR pg_column_size(v_metadata) > 2097152
    OR jsonb_typeof(v_warnings) <> 'array'
    OR jsonb_array_length(v_warnings) > 1000
    OR pg_column_size(v_warnings) > 524288
    OR NOT audit.is_safe_token(p_metadata_version, 16)
    OR NOT audit.is_safe_token(p_source_format, 16)
    OR NOT audit.is_bounded_text(p_source_fingerprint, 128)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_oid_library' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.snmp_oid_library (
    id, name, description, source, oid_count, oids_json, metadata_json,
    metadata_version, source_format, source_fingerprint, warnings_json, created_at, updated_at
  ) VALUES (
    p_id, p_name, p_description, p_source, p_oid_count, p_oids_json, v_metadata,
    p_metadata_version, p_source_format, p_source_fingerprint, v_warnings, p_now, p_now
  );
  PERFORM audit.append_command_audit(
    'snmp.oid_library.created', 'snmp_oid_library', p_id,
    jsonb_build_object('source', p_source, 'oid_count', p_oid_count, 'metadata_version', p_metadata_version), p_now
  );
  PERFORM api.enqueue_outbox_event(
    gen_random_uuid(), gen_random_uuid(),
    'snmp.oid_library.created', 1::SMALLINT,
    'snmp_oid_library', p_id,
    jsonb_build_object('source', p_source, 'oid_count', p_oid_count),
    p_now, p_now
  );
END;
$$;

-- 每个事务在写设备数据前持有共享锁；删除获取同一设备的独占锁并永久登记。
CREATE OR REPLACE FUNCTION data.lock_active_snmp_device(p_device_id TEXT)
RETURNS VOID
LANGUAGE plpgsql
SET search_path = pg_catalog, data
AS $$
BEGIN
  PERFORM pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended('snmp-device:' || p_device_id, 0));
  IF EXISTS (SELECT FROM data.snmp_retired_device WHERE device_id = p_device_id) THEN
    RAISE EXCEPTION 'snmp_device_retired' USING ERRCODE = '23503';
  END IF;
END;
$$;

-- 租户来自已认证的 IPC 作业，设备号由主库生成且不可再分配。并发首写也只能有一个归属。
CREATE OR REPLACE FUNCTION api.bind_snmp_device_origin(p_device_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid := nullif(current_setting('adms.tenant_id',true),'')::uuid;
BEGIN
  IF realm IS NULL OR NOT audit.is_safe_token(p_device_id,64) THEN RAISE insufficient_privilege; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('snmp-device:' || p_device_id,0));
  INSERT INTO data.snmp_device_origin(device_id,tenant_id) VALUES(p_device_id,realm) ON CONFLICT DO NOTHING;
  IF NOT EXISTS (SELECT FROM data.snmp_device_origin WHERE device_id=p_device_id AND tenant_id=realm) THEN
    RAISE insufficient_privilege;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION api.upsert_snmp_device_config(
  p_device_id TEXT, p_device_name TEXT, p_host TEXT, p_enabled BOOLEAN,
  p_oid_library_id TEXT, p_version TEXT, p_port INT, p_security_level TEXT,
  p_security_name TEXT, p_auth_protocol TEXT, p_priv_protocol TEXT,
  p_context_name TEXT, p_bulk_enabled BOOLEAN, p_max_repetitions INT,
  p_poll_interval_seconds INT, p_timeout_ms INT, p_retry_count INT,
  p_trap_enabled BOOLEAN, p_alert_enabled BOOLEAN, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_device_id, 64)
    OR NOT audit.is_bounded_text(p_device_name, 255)
    OR NOT audit.is_bounded_text(p_host, 253)
    OR p_enabled IS NULL
    OR p_oid_library_id IS NOT NULL AND NOT audit.is_safe_token(p_oid_library_id, 64)
    OR p_version IS NULL OR p_version NOT IN ('v1', 'v2c', 'v3')
    OR p_port IS NULL OR p_port NOT BETWEEN 1 AND 65535
    OR p_security_level NOT IN ('noAuthNoPriv', 'authNoPriv', 'authPriv')
    OR p_security_name IS NOT NULL AND NOT audit.is_bounded_text(p_security_name, 255)
    OR p_auth_protocol IS NOT NULL AND NOT audit.is_safe_token(p_auth_protocol, 32)
    OR p_priv_protocol IS NOT NULL AND NOT audit.is_safe_token(p_priv_protocol, 32)
    OR p_context_name IS NOT NULL AND NOT audit.is_bounded_text(p_context_name, 255)
    OR p_bulk_enabled IS NULL
    OR p_max_repetitions IS NULL OR p_max_repetitions NOT BETWEEN 1 AND 1000
    OR p_poll_interval_seconds IS NULL OR p_poll_interval_seconds NOT BETWEEN 5 AND 86400
    OR p_timeout_ms IS NULL OR p_timeout_ms NOT BETWEEN 100 AND 60000
    OR p_retry_count IS NULL OR p_retry_count NOT BETWEEN 0 AND 10
    OR p_trap_enabled IS NULL OR p_alert_enabled IS NULL
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_device_config' USING ERRCODE = '22023';
  END IF;
  PERFORM data.lock_active_snmp_device(p_device_id);
  IF p_oid_library_id IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM data.snmp_oid_library WHERE id = p_oid_library_id)
  THEN
    RAISE EXCEPTION 'snmp_oid_library_not_found' USING ERRCODE = '23503';
  END IF;
  INSERT INTO data.snmp_device_config (
    device_id, device_name, host, enabled, oid_library_id, version, port,
    security_level, security_name, auth_protocol, priv_protocol, context_name,
    bulk_enabled, max_repetitions, poll_interval_seconds, timeout_ms, retry_count,
    trap_enabled, alert_enabled, created_at, updated_at
  ) VALUES (
    p_device_id, p_device_name, p_host, p_enabled, p_oid_library_id, p_version,
    p_port, p_security_level, p_security_name, p_auth_protocol, p_priv_protocol,
    p_context_name, p_bulk_enabled, p_max_repetitions, p_poll_interval_seconds,
    p_timeout_ms, p_retry_count, p_trap_enabled, p_alert_enabled, p_now, p_now
  ) ON CONFLICT (device_id) DO UPDATE SET
    device_name = EXCLUDED.device_name, host = EXCLUDED.host, enabled = EXCLUDED.enabled,
    oid_library_id = EXCLUDED.oid_library_id, version = EXCLUDED.version,
    port = EXCLUDED.port, security_level = EXCLUDED.security_level,
    security_name = EXCLUDED.security_name, auth_protocol = EXCLUDED.auth_protocol,
    priv_protocol = EXCLUDED.priv_protocol, context_name = EXCLUDED.context_name,
    bulk_enabled = EXCLUDED.bulk_enabled, max_repetitions = EXCLUDED.max_repetitions,
    poll_interval_seconds = EXCLUDED.poll_interval_seconds, timeout_ms = EXCLUDED.timeout_ms,
    retry_count = EXCLUDED.retry_count, trap_enabled = EXCLUDED.trap_enabled,
    alert_enabled = EXCLUDED.alert_enabled, updated_at = EXCLUDED.updated_at;
  PERFORM audit.append_command_audit(
    'snmp.device_config.upserted', 'device', p_device_id,
    jsonb_build_object('enabled', p_enabled, 'version', p_version), p_now
  );
  -- PLAN-03 P4b（A3）：与本地审计同事务入队。
  PERFORM api.enqueue_outbox_event(
    gen_random_uuid(), gen_random_uuid(),
    'snmp.device_config.upserted', 1::SMALLINT,
    'device', p_device_id,
    jsonb_build_object('enabled', p_enabled, 'version', p_version),
    p_now, p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.replace_snmp_monitor_items(
  p_device_id TEXT, p_ids TEXT[], p_names TEXT[], p_item_keys TEXT[], p_oids TEXT[],
  p_value_types TEXT[], p_delay_seconds INT[], p_timeout_ms INT[], p_enabled BOOLEAN[],
  p_preprocessing TEXT[], p_value_map_json TEXT[], p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE v_count INT := cardinality(p_ids);
BEGIN
  IF NOT audit.is_safe_token(p_device_id, 64)
    OR NOT audit.is_safe_token_array(p_ids, 512, 64)
    OR p_names IS NULL OR p_item_keys IS NULL OR p_oids IS NULL OR p_value_types IS NULL
    OR p_delay_seconds IS NULL OR p_timeout_ms IS NULL OR p_enabled IS NULL
    OR p_preprocessing IS NULL OR p_value_map_json IS NULL
    OR cardinality(p_names) <> v_count OR cardinality(p_item_keys) <> v_count
    OR cardinality(p_oids) <> v_count OR cardinality(p_value_types) <> v_count
    OR cardinality(p_delay_seconds) <> v_count OR cardinality(p_timeout_ms) <> v_count
    OR cardinality(p_enabled) <> v_count OR cardinality(p_preprocessing) <> v_count
    OR cardinality(p_value_map_json) <> v_count OR p_now IS NULL OR p_now < 0
    OR EXISTS (
      SELECT 1 FROM unnest(
        p_names, p_item_keys, p_oids, p_value_types, p_delay_seconds,
        p_timeout_ms, p_enabled, p_preprocessing, p_value_map_json
      ) AS item(name, item_key, oid, value_type, delay_seconds, timeout_ms, enabled, preprocessing, value_map_json)
      WHERE NOT audit.is_bounded_text(item.name, 255)
        OR NOT audit.is_bounded_text(item.item_key, 255)
        OR NOT audit.is_bounded_text(item.oid, 512)
        OR item.value_type NOT IN ('unsigned', 'numeric', 'float', 'text')
        OR item.delay_seconds IS NULL OR item.delay_seconds NOT BETWEEN 0 AND 86400
        OR item.timeout_ms IS NULL OR item.timeout_ms NOT BETWEEN 100 AND 60000
        OR item.enabled IS NULL
        OR item.preprocessing IS NOT NULL AND (
          octet_length(item.preprocessing) > 128
          OR item.preprocessing ~ '[\x00-\x1f\x7f]'
        )
        OR item.value_map_json IS NOT NULL
          AND NOT audit.is_valid_snmp_value_map(item.value_map_json)
    )
  THEN
    RAISE EXCEPTION 'invalid_snmp_monitor_items' USING ERRCODE = '22023';
  END IF;
  PERFORM data.lock_active_snmp_device(p_device_id);
  DELETE FROM data.snmp_monitor_item WHERE device_id = p_device_id;
  INSERT INTO data.snmp_monitor_item (
    id, device_id, name, item_key, snmp_oid, value_type, delay_seconds,
    timeout_ms, enabled, preprocessing, value_map_json, last_state,
    next_check_at, created_at, updated_at
  ) SELECT item.id, p_device_id, item.name, item.item_key, item.oid, item.value_type,
    item.delay_seconds, item.timeout_ms, item.enabled, item.preprocessing,
    item.value_map_json, 'unknown', 0, p_now, p_now
  FROM unnest(
    p_ids, p_names, p_item_keys, p_oids, p_value_types, p_delay_seconds,
    p_timeout_ms, p_enabled, p_preprocessing, p_value_map_json
  ) AS item(id, name, item_key, oid, value_type, delay_seconds, timeout_ms, enabled, preprocessing, value_map_json);
  PERFORM audit.append_command_audit(
    'snmp.monitor_items.replaced', 'device', p_device_id,
    jsonb_build_object('item_count', v_count, 'actorId', NULLIF(current_setting('adms.actor_id',TRUE),''), 'actorType', CASE WHEN NULLIF(current_setting('adms.actor_id',TRUE),'') IS NULL THEN 'system' ELSE 'user' END), p_now
  );
  -- PLAN-03 P4b（A3）：与本地审计同事务入队，供 relay 复制到主库。
  PERFORM api.enqueue_outbox_event(
    gen_random_uuid(), gen_random_uuid(),
    'snmp.monitor_items.replaced', 1::SMALLINT,
    'device', p_device_id,
    jsonb_build_object('item_count', v_count, 'actorId', NULLIF(current_setting('adms.actor_id',TRUE),''), 'actorType', CASE WHEN NULLIF(current_setting('adms.actor_id',TRUE),'') IS NULL THEN 'system' ELSE 'user' END),
    p_now, p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.publish_snmp_snapshot(
  p_revision TEXT,
  p_snapshot JSONB,
  p_created_at BIGINT,
  p_created_by TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_revision, 64)
    OR p_snapshot IS NULL
    OR jsonb_typeof(p_snapshot) <> 'object'
    OR pg_column_size(p_snapshot) > 1048576
    OR p_created_at IS NULL OR p_created_at < 0
    OR (p_created_by IS NOT NULL AND NOT audit.is_safe_token(p_created_by, 128))
  THEN
    RAISE EXCEPTION 'invalid_snmp_snapshot' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.snmp_config_snapshot (
    revision, snapshot_json, worker_snapshot_json, created_at, created_by, is_active
  ) VALUES (
    p_revision, p_snapshot, NULL, p_created_at, p_created_by, FALSE
  ) ON CONFLICT (revision) DO NOTHING;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.activate_snmp_snapshot(p_revision TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_worker_snapshot JSONB;
BEGIN
  IF NOT audit.is_safe_token(p_revision, 64) THEN
    RAISE EXCEPTION 'invalid_snmp_revision' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('snmp:retire-or-activate', 0));
  SELECT worker_snapshot_json
  INTO v_worker_snapshot
  FROM data.snmp_config_snapshot
  WHERE revision = p_revision AND worker_snapshot_json IS NOT NULL
  FOR UPDATE;
  IF v_worker_snapshot IS NULL THEN
    RETURN FALSE;
  END IF;
  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(v_worker_snapshot #> '{snmpWatcher,targets}') AS target
    JOIN data.snmp_retired_device r ON r.device_id = target->>'deviceId'
  ) THEN
    RAISE EXCEPTION 'snapshot_contains_retired_device' USING ERRCODE = '23503';
  END IF;

  -- 活动快照是设备和监控项的唯一运行时模型。凭据密文留在原设备行中，任何快照字段
  -- 都不能覆盖它们；未出现在新快照中的目标默认停用。
  UPDATE data.snmp_device_config SET enabled = FALSE, updated_at =
    (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT;
  INSERT INTO data.snmp_device_config (
    device_id, device_name, enabled, host, port, version, security_level,
    security_name, auth_protocol, priv_protocol, context_name, bulk_enabled,
    max_repetitions, poll_interval_seconds, timeout_ms, retry_count,
    trap_enabled, alert_enabled, created_at, updated_at
  )
  SELECT
    target->>'deviceId', target->>'deviceName', TRUE, target->>'host',
    COALESCE((target->>'port')::INT, 161), target->>'version',
    COALESCE(target->>'securityLevel', 'noAuthNoPriv'),
    NULLIF(target->>'securityName', ''), NULLIF(target->>'authProtocol', ''),
    NULLIF(target->>'privProtocol', ''), NULLIF(target->>'contextName', ''),
    COALESCE((target->>'bulkEnabled')::BOOLEAN, TRUE),
    COALESCE((target->>'maxRepetitions')::INT, 10),
    COALESCE((target->>'pollIntervalSeconds')::INT, 60),
    COALESCE((target->>'timeoutMs')::INT, 3000),
    COALESCE((target->>'retryCount')::INT, 1),
    COALESCE((target->>'trapEnabled')::BOOLEAN, TRUE),
    COALESCE((target->>'alertEnabled')::BOOLEAN, TRUE),
    (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT,
    (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT
  FROM jsonb_array_elements(
    COALESCE(v_worker_snapshot #> '{snmpWatcher,targets}', '[]'::JSONB)
  ) AS target
  ON CONFLICT (device_id) DO UPDATE SET
    device_name = EXCLUDED.device_name,
    enabled = EXCLUDED.enabled,
    host = EXCLUDED.host,
    port = EXCLUDED.port,
    version = EXCLUDED.version,
    security_level = EXCLUDED.security_level,
    security_name = EXCLUDED.security_name,
    auth_protocol = EXCLUDED.auth_protocol,
    priv_protocol = EXCLUDED.priv_protocol,
    context_name = EXCLUDED.context_name,
    bulk_enabled = EXCLUDED.bulk_enabled,
    max_repetitions = EXCLUDED.max_repetitions,
    poll_interval_seconds = EXCLUDED.poll_interval_seconds,
    timeout_ms = EXCLUDED.timeout_ms,
    retry_count = EXCLUDED.retry_count,
    trap_enabled = EXCLUDED.trap_enabled,
    alert_enabled = EXCLUDED.alert_enabled,
    updated_at = EXCLUDED.updated_at;

  DELETE FROM data.snmp_monitor_item;
  INSERT INTO data.snmp_monitor_item (
    id, device_id, name, item_key, snmp_oid, value_type, delay_seconds,
    timeout_ms, enabled, preprocessing, value_map_json, next_check_at,
    created_at, updated_at
  )
  SELECT
    item->>'itemId', target->>'deviceId', item->>'name', item->>'key',
    item->>'snmpOid', COALESCE(item->>'valueType', 'text'),
    COALESCE((item->>'delaySeconds')::INT, 60),
    COALESCE((item->>'timeoutMs')::INT, 3000), TRUE,
    NULLIF(item->>'preprocessing', ''), NULLIF(item->>'valueMapJson', ''), 0,
    (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT,
    (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT
  FROM jsonb_array_elements(
    COALESCE(v_worker_snapshot #> '{snmpWatcher,targets}', '[]'::JSONB)
  ) AS target
  CROSS JOIN LATERAL jsonb_array_elements(
    COALESCE(target->'authorityItems', target->'items', '[]'::JSONB)
  ) AS item;

  UPDATE data.snmp_config_snapshot
  SET is_active = FALSE
  WHERE is_active = TRUE AND revision <> p_revision;
  UPDATE data.snmp_config_snapshot
  SET is_active = TRUE
  WHERE revision = p_revision AND worker_snapshot_json IS NOT NULL;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.stage_snmp_worker_snapshot(
  p_revision TEXT,
  p_worker_snapshot JSONB
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_revision, 64)
    OR p_worker_snapshot IS NULL
    OR jsonb_typeof(p_worker_snapshot) <> 'object'
    OR pg_column_size(p_worker_snapshot) > 1048576
  THEN
    RAISE EXCEPTION 'invalid_snmp_worker_snapshot' USING ERRCODE = '22023';
  END IF;
  UPDATE data.snmp_config_snapshot
  SET worker_snapshot_json = p_worker_snapshot
  WHERE revision = p_revision;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.issue_snmp_credential_lease(
  p_lease_id TEXT,
  p_device_id TEXT,
  p_credential_ref TEXT,
  p_revision TEXT,
  p_issued_at BIGINT,
  p_expires_at BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_lease_id, 64)
    OR NOT audit.is_safe_token(p_device_id, 64)
    OR NOT audit.is_safe_token(p_credential_ref, 128)
    OR NOT audit.is_safe_token(p_revision, 64)
    OR p_issued_at IS NULL
    OR p_issued_at < 0
    OR p_expires_at IS NULL
    OR p_expires_at <= p_issued_at
    OR p_expires_at - p_issued_at > 900000
  THEN
    RAISE EXCEPTION 'invalid_snmp_lease' USING ERRCODE = '22023';
  END IF;
  PERFORM data.lock_active_snmp_device(p_device_id);
  INSERT INTO data.snmp_credential_lease (
    lease_id, device_id, credential_ref, revision, issued_at, renewed_at,
    expires_at, renewal_count
  ) VALUES (
    p_lease_id, p_device_id, p_credential_ref, p_revision, p_issued_at,
    p_issued_at, p_expires_at, 0
  );
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.renew_snmp_credential_lease(
  p_lease_id TEXT,
  p_revision TEXT,
  p_now BIGINT,
  p_expires_at BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_lease_id, 64)
    OR NOT audit.is_safe_token(p_revision, 64)
    OR p_now IS NULL
    OR p_now < 0
    OR p_expires_at IS NULL
    OR p_expires_at <= p_now
    OR p_expires_at - p_now > 900000
  THEN
    RAISE EXCEPTION 'invalid_snmp_lease' USING ERRCODE = '22023';
  END IF;
  UPDATE data.snmp_credential_lease
  SET renewed_at = p_now, expires_at = p_expires_at, renewal_count = renewal_count + 1
  WHERE lease_id = p_lease_id
    AND revoked_at IS NULL
    AND expires_at > p_now
    AND revision = p_revision;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.revoke_snmp_credential_lease(
  p_lease_id TEXT,
  p_revoked_at BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_lease_id, 64)
    OR p_revoked_at IS NULL
    OR p_revoked_at < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_lease' USING ERRCODE = '22023';
  END IF;
  UPDATE data.snmp_credential_lease
  SET revoked_at = p_revoked_at
  WHERE lease_id = p_lease_id AND revoked_at IS NULL;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.upsert_snmp_credentials(
  p_device_id TEXT,
  p_version TEXT,
  p_community_ciphertext TEXT,
  p_auth_ciphertext TEXT,
  p_priv_ciphertext TEXT,
  p_updated_at BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_device_id, 64)
    OR p_version IS NULL OR p_version NOT IN ('v1', 'v2c', 'v3')
    OR p_updated_at IS NULL
    OR p_updated_at < 0
    OR p_community_ciphertext IS NOT NULL AND octet_length(p_community_ciphertext) > 4096
    OR p_auth_ciphertext IS NOT NULL AND octet_length(p_auth_ciphertext) > 4096
    OR p_priv_ciphertext IS NOT NULL AND octet_length(p_priv_ciphertext) > 4096
  THEN
    RAISE EXCEPTION 'invalid_snmp_credentials' USING ERRCODE = '22023';
  END IF;
  PERFORM data.lock_active_snmp_device(p_device_id);
  IF p_version IN ('v1', 'v2c')
    AND p_community_ciphertext IS NULL
    AND NOT EXISTS (
      SELECT 1 FROM data.snmp_device_config
      WHERE device_id = p_device_id
        AND encrypted_community IS NOT NULL
        AND encrypted_community <> ''
    )
  THEN
    RETURN FALSE;
  END IF;
  INSERT INTO data.snmp_device_config (
    device_id, device_name, enabled, host, port, version, encrypted_community,
    encrypted_auth_passphrase, encrypted_priv_passphrase, created_at, updated_at
  ) VALUES (
    p_device_id, p_device_id, FALSE, 'pending.invalid', 161, p_version, p_community_ciphertext,
    p_auth_ciphertext, p_priv_ciphertext, p_updated_at, p_updated_at
  ) ON CONFLICT (device_id) DO UPDATE SET
    version = EXCLUDED.version,
    encrypted_community = COALESCE(EXCLUDED.encrypted_community, data.snmp_device_config.encrypted_community),
    encrypted_auth_passphrase = COALESCE(EXCLUDED.encrypted_auth_passphrase, data.snmp_device_config.encrypted_auth_passphrase),
    encrypted_priv_passphrase = COALESCE(EXCLUDED.encrypted_priv_passphrase, data.snmp_device_config.encrypted_priv_passphrase),
    updated_at = EXCLUDED.updated_at;
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_snmp_device_authority(
  p_device_id TEXT,
  p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_existed BOOLEAN;
BEGIN
  IF NOT audit.is_safe_token(p_device_id, 64)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_device_delete' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended('snmp-device:' || p_device_id, 0)
  );
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('snmp:retire-or-activate', 0));
  PERFORM api.bind_snmp_device_origin(p_device_id);
  INSERT INTO data.snmp_retired_device(device_id, retired_at) VALUES (p_device_id, p_now)
  ON CONFLICT (device_id) DO NOTHING;
  SELECT EXISTS (
    SELECT 1 FROM data.snmp_device_config WHERE device_id = p_device_id
    UNION ALL
    SELECT 1 FROM data.snmp_monitor_item WHERE device_id = p_device_id
    UNION ALL
    SELECT 1 FROM data.snmp_sample WHERE device_id = p_device_id
    UNION ALL
    SELECT 1 FROM data.snmp_credential_lease WHERE device_id = p_device_id AND revoked_at IS NULL
    UNION ALL
    SELECT 1 FROM data.snmp_trigger_rule WHERE device_id = p_device_id
  ) INTO v_existed;
  IF NOT v_existed THEN
    RETURN FALSE;
  END IF;

  UPDATE data.snmp_credential_lease
  SET revoked_at = p_now
  WHERE device_id = p_device_id AND revoked_at IS NULL;
  DELETE FROM data.snmp_trigger_state WHERE device_id=p_device_id;
  DELETE FROM data.snmp_trigger_rule
  WHERE device_id = p_device_id
    OR item_id IN (
      SELECT id FROM data.snmp_monitor_item WHERE device_id = p_device_id
    );
  DELETE FROM data.snmp_sample WHERE device_id = p_device_id;
  DELETE FROM data.snmp_monitor_item WHERE device_id = p_device_id;
  DELETE FROM data.snmp_device_config WHERE device_id = p_device_id;
  PERFORM audit.append_command_audit(
    'snmp.device.deleted', 'device', p_device_id,
    jsonb_build_object('credential_leases_revoked', TRUE), p_now
  );
  -- PLAN-03 P4b（A3）：与本地审计同事务入队，供 relay 复制到主库。
  PERFORM api.enqueue_outbox_event(
    gen_random_uuid(), gen_random_uuid(),
    'snmp.device.deleted', 1::SMALLINT,
    'device', p_device_id,
    jsonb_build_object('credential_leases_revoked', TRUE),
    p_now, p_now
  );
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.append_snmp_sample(
  p_id TEXT,
  p_item_id TEXT,
  p_device_id TEXT,
  p_item_key TEXT,
  p_raw_value TEXT,
  p_mapped_value TEXT,
  p_state TEXT,
  p_error TEXT,
  p_checked_at BIGINT,
  p_created_at BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_safe_token(p_item_id, 64)
    OR NOT audit.is_safe_token(p_device_id, 64)
    OR NOT audit.is_safe_token(p_item_key, 255)
    OR p_state IS NULL
    OR octet_length(p_state) > 32
    OR p_raw_value IS NOT NULL AND octet_length(p_raw_value) > 4096
    OR p_mapped_value IS NOT NULL AND octet_length(p_mapped_value) > 4096
    OR p_error IS NOT NULL AND octet_length(p_error) > 1000
    OR p_checked_at IS NULL OR p_checked_at < 0
    OR p_created_at IS NULL OR p_created_at < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_sample' USING ERRCODE = '22023';
  END IF;
  PERFORM data.lock_active_snmp_device(p_device_id);
  IF NOT EXISTS (
    SELECT 1
    FROM data.snmp_monitor_item AS item
    JOIN data.snmp_device_config AS device ON device.device_id = item.device_id
    WHERE item.id = p_item_id
      AND item.device_id = p_device_id
      AND item.item_key = p_item_key
      AND item.enabled = TRUE
      AND device.enabled = TRUE
  ) THEN
    RAISE EXCEPTION 'snmp_sample_target_not_active' USING ERRCODE = '23503';
  END IF;
  INSERT INTO data.snmp_sample (
    id, item_id, device_id, item_key, raw_value, mapped_value, state, error,
    checked_at, created_at
  ) VALUES (
    p_id, p_item_id, p_device_id, p_item_key, p_raw_value, p_mapped_value,
    p_state, p_error, p_checked_at, p_created_at
  ) ON CONFLICT DO NOTHING;
  RETURN FOUND;
EXCEPTION WHEN unique_violation THEN
  -- 分区表的跨月 ID 冲突来自登记表，保持原始幂等返回值。
  DECLARE constraint_name_seen text;
  BEGIN
    GET STACKED DIAGNOSTICS constraint_name_seen=CONSTRAINT_NAME;
    IF constraint_name_seen='sample_ids_pkey' THEN RETURN false; END IF;
    RAISE;
  END;
END;
$$;

CREATE OR REPLACE FUNCTION api.append_snmp_trap(
  p_id TEXT,
  p_source_host TEXT,
  p_payload JSONB,
  p_received_at BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_source_host IS NULL
    OR octet_length(p_source_host) NOT BETWEEN 1 AND 253
    OR p_source_host ~ '[[:cntrl:]]'
    OR p_payload IS NULL
    OR jsonb_typeof(p_payload) <> 'object'
    OR pg_column_size(p_payload) > 1048576
    OR p_received_at IS NULL OR p_received_at < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_trap' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.snmp_trap_event (id, source_host, payload_json, received_at)
  VALUES (p_id, p_source_host, p_payload, p_received_at);
END;
$$;

DROP FUNCTION IF EXISTS api.upsert_snmp_trigger_rule(text,text,text,text,text,text,int,text,boolean,text,bigint);
CREATE OR REPLACE FUNCTION api.upsert_snmp_trigger_rule(
  p_id TEXT, p_name TEXT, p_device_id TEXT, p_item_id TEXT, p_operator TEXT,
  p_threshold TEXT, p_nodata_seconds INT, p_level TEXT, p_enabled BOOLEAN,
  p_description TEXT, p_now BIGINT, p_revision BIGINT
)
RETURNS data.snmp_trigger_rule
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE v_rule data.snmp_trigger_rule%ROWTYPE;
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_name, 255)
    OR p_device_id IS NOT NULL AND NOT audit.is_safe_token(p_device_id, 64)
    OR p_item_id IS NOT NULL AND NOT audit.is_safe_token(p_item_id, 64)
    OR p_operator IS NULL
    OR p_operator NOT IN ('gt', 'ge', 'lt', 'le', 'eq', 'ne', 'change', 'nodata')
    OR p_operator IN ('gt', 'ge', 'lt', 'le', 'eq', 'ne')
      AND NOT audit.is_bounded_text(p_threshold, 255)
    OR p_operator IN ('change', 'nodata') AND p_threshold IS NOT NULL
    OR p_nodata_seconds IS NULL OR p_nodata_seconds NOT BETWEEN 60 AND 7200
    OR p_level IS NULL OR p_level NOT IN ('WARN', 'ERROR')
    OR p_enabled IS NULL
    OR p_description IS NOT NULL AND (
      octet_length(p_description) > 1000
      OR p_description ~ '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]'
    )
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_trigger_rule' USING ERRCODE = '22023';
  END IF;
  IF p_device_id IS NOT NULL THEN
    PERFORM data.lock_active_snmp_device(p_device_id);
  END IF;
  IF p_revision IS NULL THEN
    INSERT INTO data.snmp_trigger_rule (id,name,device_id,item_id,operator,threshold,nodata_seconds,level,enabled,description,created_at,updated_at)
    VALUES (p_id,p_name,p_device_id,p_item_id,p_operator,p_threshold,p_nodata_seconds,p_level,p_enabled,p_description,p_now,p_now)
    ON CONFLICT (tenant_id,id) DO NOTHING RETURNING * INTO v_rule;
  ELSE
    UPDATE data.snmp_trigger_rule SET name=p_name,device_id=p_device_id,item_id=p_item_id,operator=p_operator,
      threshold=p_threshold,nodata_seconds=p_nodata_seconds,level=p_level,enabled=p_enabled,description=p_description,
      updated_at=greatest(updated_at+1,p_now) WHERE tenant_id = nullif(current_setting('adms.tenant_id',true),'')::uuid AND id=p_id AND updated_at=p_revision RETURNING * INTO v_rule;
  END IF;
  RETURN v_rule;
END;
$$;

CREATE OR REPLACE FUNCTION api.lock_snmp_trigger_revision(p_id TEXT, p_revision BIGINT, p_device_id TEXT, p_item_id TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  -- 设备退役持有同一把独占锁；等待后重新检查，而不信任读样本时的快照。
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('snmp-device:' || p_device_id, 0));
  IF EXISTS (SELECT FROM data.snmp_retired_device WHERE device_id = p_device_id) THEN RETURN FALSE; END IF;
  PERFORM FROM data.snmp_device_config d
    JOIN data.snmp_device_origin o ON o.device_id=d.device_id AND o.tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid
    JOIN data.snmp_monitor_item i ON i.device_id = d.device_id
    JOIN data.snmp_trigger_rule r ON (r.device_id IS NULL OR r.device_id = d.device_id)
      AND (r.item_id IS NULL OR r.item_id = i.id)
    WHERE d.device_id = p_device_id AND i.id = p_item_id AND d.enabled AND d.alert_enabled AND i.enabled
      AND r.id = p_id AND r.enabled AND r.updated_at = p_revision
    FOR SHARE OF d, i, r;
  RETURN FOUND;
END;
$$;

DROP FUNCTION IF EXISTS api.delete_snmp_trigger_rule(text);
CREATE OR REPLACE FUNCTION api.delete_snmp_trigger_rule(p_id TEXT,p_revision BIGINT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) THEN
    RAISE EXCEPTION 'invalid_snmp_trigger_rule_delete' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.snmp_trigger_rule WHERE tenant_id = nullif(current_setting('adms.tenant_id',true),'')::uuid AND id = p_id AND updated_at=p_revision;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.upsert_snmp_trigger_state(
  p_rule_id TEXT, p_device_id TEXT, p_item_id TEXT, p_state TEXT, p_last_value TEXT,
  p_last_checked_at BIGINT, p_changed_at BIGINT, p_alert_id TEXT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_rule_id, 64)
    OR NOT audit.is_safe_token(p_device_id, 64)
    OR NOT audit.is_safe_token(p_item_id, 64)
    OR p_state NOT IN ('ok', 'problem')
    OR p_last_value IS NOT NULL AND octet_length(p_last_value) > 1048576
    OR p_last_checked_at IS NOT NULL AND p_last_checked_at < 0
    OR p_changed_at IS NULL OR p_changed_at < 0
    OR p_alert_id IS NOT NULL AND NOT audit.is_safe_token(p_alert_id, 64)
  THEN
    RAISE EXCEPTION 'invalid_snmp_trigger_state' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.snmp_trigger_state (
    rule_id, device_id, item_id, state, last_value, last_checked_at, changed_at, alert_id
  ) VALUES (
    p_rule_id, p_device_id, p_item_id, p_state, p_last_value, p_last_checked_at,
    p_changed_at, p_alert_id
  ) ON CONFLICT (tenant_id,rule_id,device_id,item_id) DO UPDATE SET
    state = EXCLUDED.state, last_value = EXCLUDED.last_value,
    last_checked_at = EXCLUDED.last_checked_at, changed_at = EXCLUDED.changed_at,
    alert_id = EXCLUDED.alert_id;
END;
$$;

CREATE OR REPLACE FUNCTION api.create_snmp_alert(
  p_id TEXT, p_event_time BIGINT, p_level TEXT, p_source_name TEXT,
  p_event_type TEXT, p_content TEXT, p_related_resource TEXT,
  p_device_id TEXT, p_device_name TEXT, p_oid_name TEXT, p_oid TEXT,
  p_formatted_value TEXT
)
RETURNS data.snmp_alert
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE v_alert data.snmp_alert%ROWTYPE;
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_event_time IS NULL OR p_event_time < 0
    OR p_level IS NULL OR p_level NOT IN ('WARN', 'ERROR')
    OR NOT audit.is_bounded_text(p_source_name, 255)
    OR NOT audit.is_bounded_text(p_event_type, 255)
    OR NOT audit.is_bounded_text(p_content, 4000)
    OR p_related_resource IS NOT NULL AND NOT audit.is_bounded_text(p_related_resource, 255)
    OR p_device_id IS NOT NULL AND NOT audit.is_safe_token(p_device_id, 64)
    OR p_device_name IS NOT NULL AND NOT audit.is_bounded_text(p_device_name, 255)
    OR p_oid_name IS NOT NULL AND NOT audit.is_bounded_text(p_oid_name, 255)
    OR p_oid IS NOT NULL AND NOT audit.is_bounded_text(p_oid, 512)
    OR p_formatted_value IS NOT NULL AND (
      octet_length(p_formatted_value) > 4096 OR p_formatted_value ~ '[\x00]'
    )
  THEN
    RAISE EXCEPTION 'invalid_snmp_alert' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.snmp_alert (
    id, event_time, level, source_name, event_type, content, related_resource,
    device_id, device_name, oid_name, oid, formatted_value, first_seen_at,
    last_seen_at
  ) VALUES (
    p_id, p_event_time, p_level, p_source_name, p_event_type, p_content,
    p_related_resource, p_device_id, p_device_name, p_oid_name, p_oid,
    p_formatted_value, p_event_time, p_event_time
  ) RETURNING * INTO v_alert;
  RETURN v_alert;
END;
$$;

CREATE OR REPLACE FUNCTION api.bump_snmp_alert(
  p_id TEXT, p_seen_at BIGINT, p_content TEXT, p_formatted_value TEXT
)
RETURNS SETOF data.snmp_alert
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_seen_at IS NULL OR p_seen_at < 0
    OR NOT audit.is_bounded_text(p_content, 4000)
    OR p_formatted_value IS NOT NULL AND (
      octet_length(p_formatted_value) > 4096 OR p_formatted_value ~ '[\x00]'
    )
  THEN
    RAISE EXCEPTION 'invalid_snmp_alert_bump' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY UPDATE data.snmp_alert SET
    repeat_count = repeat_count + 1, last_seen_at = p_seen_at,
    content = p_content, formatted_value = p_formatted_value
  WHERE id = p_id AND status = 'active' RETURNING *;
END;
$$;

CREATE OR REPLACE FUNCTION api.resolve_snmp_alert(p_id TEXT, p_resolved_at BIGINT)
RETURNS SETOF data.snmp_alert
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_resolved_at IS NULL OR p_resolved_at < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_alert_resolve' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY UPDATE data.snmp_alert SET
    status = 'resolved', last_seen_at = p_resolved_at
  WHERE id = p_id AND status = 'active' RETURNING *;
END;
$$;

CREATE OR REPLACE FUNCTION api.upsert_snmp_action_rule(
  p_id TEXT, p_name TEXT, p_rule_text TEXT, p_priority INT,
  p_enabled BOOLEAN, p_description TEXT, p_now BIGINT
)
RETURNS data.snmp_action_rule
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE v_rule data.snmp_action_rule%ROWTYPE;
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_name, 255)
    OR p_rule_text IS NULL OR octet_length(p_rule_text) NOT BETWEEN 1 AND 4000
    OR btrim(p_rule_text, E' \t\r\n') = '' OR p_rule_text ~ '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]'
    OR p_priority IS NULL OR p_priority NOT BETWEEN 0 AND 10000 OR p_enabled IS NULL
    OR p_description IS NOT NULL AND (
      octet_length(p_description) > 1000
      OR p_description ~ '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]'
    )
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_action_rule' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.snmp_action_rule (
    id, name, rule_text, priority, enabled, description, created_at, updated_at
  ) VALUES (
    p_id, p_name, p_rule_text, p_priority, p_enabled, p_description, p_now, p_now
  ) ON CONFLICT (tenant_id,id) DO UPDATE SET
    name = EXCLUDED.name, rule_text = EXCLUDED.rule_text,
    priority = EXCLUDED.priority, enabled = EXCLUDED.enabled,
    description = EXCLUDED.description, updated_at = EXCLUDED.updated_at
  RETURNING * INTO v_rule;
  RETURN v_rule;
END;
$$;

-- 编辑只能命中已有记录。锁定同租户行后复用与创建相同的验证，避免并发删除时将其复活。
CREATE OR REPLACE FUNCTION api.edit_snmp_action_rule(
  p_id TEXT, p_name TEXT, p_rule_text TEXT, p_priority INT,
  p_enabled BOOLEAN, p_description TEXT, p_now BIGINT
) RETURNS SETOF data.snmp_action_rule LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, data, audit AS $$
BEGIN
  PERFORM 1 FROM data.snmp_action_rule WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND id=p_id FOR UPDATE;
  IF FOUND THEN
    RETURN QUERY SELECT * FROM api.upsert_snmp_action_rule(p_id,p_name,p_rule_text,p_priority,p_enabled,p_description,p_now);
  END IF;
END; $$;

CREATE OR REPLACE FUNCTION api.delete_snmp_action_rule(p_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) THEN
    RAISE EXCEPTION 'invalid_snmp_action_rule_delete' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.snmp_action_rule WHERE id = p_id
    AND tenant_id = nullif(current_setting('adms.tenant_id',true),'')::uuid;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.insert_snmp_action_dispatch(
  p_id TEXT, p_alert_id TEXT, p_rule_id TEXT, p_rule_name TEXT,
  p_action_kind TEXT, p_target TEXT, p_status TEXT, p_detail TEXT,
  p_scheduled_at BIGINT, p_expires_at BIGINT, p_now BIGINT
)
RETURNS data.snmp_action_dispatch
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE v_dispatch data.snmp_action_dispatch%ROWTYPE; realm uuid := nullif(current_setting('adms.tenant_id',true),'')::uuid; v_profile text := 'default';
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_safe_token(p_alert_id, 64)
    OR NOT audit.is_safe_token(p_rule_id, 64)
    OR NOT audit.is_bounded_text(p_rule_name, 255)
    OR p_action_kind IS NULL
    OR p_action_kind NOT IN ('email', 'webhook', 'sms', 'escalate', 'silence')
    OR p_status IS NULL
    OR p_status NOT IN ('pending', 'scheduled', 'silenced')
    OR p_action_kind <> 'silence' AND NOT audit.is_bounded_text(p_target, 512)
    OR p_action_kind = 'silence' AND p_target IS NOT NULL
    OR p_action_kind IN ('email', 'webhook', 'sms')
      AND (p_status <> 'pending' OR p_scheduled_at IS NOT NULL OR p_expires_at IS NOT NULL)
    OR p_action_kind = 'escalate'
      AND (p_status <> 'scheduled' OR p_scheduled_at IS NULL OR p_scheduled_at < p_now
        OR p_expires_at IS NOT NULL)
    OR p_action_kind = 'silence'
      AND (p_status <> 'silenced' OR p_scheduled_at IS NOT NULL
        OR p_expires_at IS NOT NULL AND p_expires_at <= p_now)
    OR p_detail IS NOT NULL AND (
      octet_length(p_detail) > 1000
      OR p_detail ~ '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]'
    )
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_action_dispatch' USING ERRCODE = '22023';
  END IF;
  IF realm IS NULL OR NOT EXISTS (SELECT FROM data.snmp_action_rule WHERE tenant_id=realm AND id=p_rule_id AND enabled) THEN
    RAISE EXCEPTION 'notification_rule_denied' USING ERRCODE='42501';
  END IF;
  IF p_action_kind <> 'silence' THEN
    SELECT g.profile INTO v_profile FROM data.snmp_notification_grants g
    WHERE g.tenant_id=realm AND g.channel=CASE p_action_kind WHEN 'escalate' THEN 'email' ELSE p_action_kind END
      AND g.target=p_target;
    IF NOT FOUND THEN RAISE EXCEPTION 'notification_target_denied' USING ERRCODE='42501'; END IF;
  END IF;
  INSERT INTO data.snmp_action_dispatch (
    tenant_id, profile, id, alert_id, rule_id, rule_name, action_kind, target, status, detail,
    scheduled_at, expires_at, next_attempt_at, created_at, updated_at
  ) VALUES (
    realm, v_profile, p_id, p_alert_id, p_rule_id, p_rule_name, p_action_kind, p_target,
    p_status, p_detail, p_scheduled_at, p_expires_at,
    CASE WHEN p_status = 'pending' THEN p_now ELSE NULL END, p_now, p_now
  ) ON CONFLICT (tenant_id, alert_id, rule_id, action_kind, (COALESCE(target, '')))
    DO NOTHING RETURNING * INTO v_dispatch;
  IF v_dispatch.id IS NULL THEN
    SELECT * INTO v_dispatch FROM data.snmp_action_dispatch
    WHERE tenant_id=realm AND alert_id = p_alert_id AND rule_id = p_rule_id
      AND action_kind = p_action_kind AND COALESCE(target, '') = COALESCE(p_target, '');
  END IF;
  RETURN v_dispatch;
END;
$$;

CREATE OR REPLACE FUNCTION api.promote_due_snmp_escalations(p_now BIGINT, p_limit BIGINT)
RETURNS SETOF data.snmp_action_dispatch
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_now IS NULL OR p_now < 0 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'invalid_snmp_escalation_promotion' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY WITH due AS (
    SELECT id FROM data.snmp_action_dispatch
    WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND status = 'scheduled' AND scheduled_at <= p_now
    ORDER BY scheduled_at, id LIMIT p_limit FOR UPDATE SKIP LOCKED
  ) UPDATE data.snmp_action_dispatch AS dispatch SET
    status = 'pending', next_attempt_at = p_now, updated_at = p_now
  FROM due WHERE dispatch.id = due.id RETURNING dispatch.*;
END;
$$;

CREATE OR REPLACE FUNCTION api.claim_due_snmp_notifications(
  p_now BIGINT, p_limit BIGINT, p_lease_until BIGINT
)
RETURNS SETOF data.snmp_action_dispatch
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_now IS NULL OR p_now < 0 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000
    OR p_lease_until IS NULL OR p_lease_until <= p_now
    OR p_lease_until - p_now > 3600000
  THEN
    RAISE EXCEPTION 'invalid_snmp_notification_claim' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY WITH due AS (
    SELECT q.id, current_setting('adms.notification_permitted',true) IS NOT DISTINCT FROM 'true'
      AND EXISTS (SELECT FROM data.snmp_notification_grants g
      WHERE g.tenant_id=q.tenant_id AND g.target=q.target AND g.profile=q.profile
        AND g.channel=CASE q.action_kind WHEN 'escalate' THEN 'email' ELSE q.action_kind END)
      AND EXISTS (SELECT FROM data.snmp_action_rule r WHERE r.tenant_id=q.tenant_id AND r.id=q.rule_id AND r.enabled) AS allowed
    FROM data.snmp_action_dispatch q
    WHERE q.tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND (
      (q.status='pending' AND COALESCE(q.next_attempt_at,q.created_at)<=p_now) OR
      (q.status='delivering' AND q.lease_until<=p_now))
    ORDER BY COALESCE(q.next_attempt_at,q.created_at),q.id LIMIT p_limit FOR UPDATE OF q SKIP LOCKED
  ), rejected AS (
    UPDATE data.snmp_action_dispatch q SET status='dead_letter',detail='租户、套餐、通知规则或目标授权已失效',
      next_attempt_at=NULL,lease_until=NULL,dead_lettered_at=p_now,updated_at=p_now
    FROM due WHERE q.id=due.id AND NOT due.allowed
  ) UPDATE data.snmp_action_dispatch q SET status='delivering',attempt_count=q.attempt_count+1,
    lease_until=p_lease_until,updated_at=p_now
  FROM due WHERE q.id=due.id AND due.allowed RETURNING q.*;
END;
$$;

CREATE OR REPLACE FUNCTION api.mark_snmp_notification_sent(
  p_id TEXT, p_attempt_count INT, p_delivery_id TEXT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) OR p_attempt_count NOT BETWEEN 1 AND 1000000
    OR NOT audit.is_bounded_text(p_delivery_id, 192) OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_notification_success' USING ERRCODE = '22023';
  END IF;
  UPDATE data.snmp_action_dispatch SET
    status = 'sent', delivery_id = p_delivery_id, sent_at = p_now,
    lease_until = NULL, updated_at = p_now
  WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND id = p_id AND status = 'delivering' AND attempt_count = p_attempt_count;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.mark_snmp_notification_failure(
  p_id TEXT, p_attempt_count INT, p_detail TEXT, p_retryable BOOLEAN,
  p_retry_at BIGINT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) OR p_attempt_count NOT BETWEEN 1 AND 1000000
    OR NOT audit.is_bounded_text(p_detail, 1000) OR p_retryable IS NULL
    OR p_now IS NULL OR p_now < 0 OR p_retry_at IS NULL OR p_retry_at < p_now
  THEN
    RAISE EXCEPTION 'invalid_snmp_notification_failure' USING ERRCODE = '22023';
  END IF;
  UPDATE data.snmp_action_dispatch SET
    status = CASE WHEN p_retryable AND attempt_count < max_attempts
      THEN 'pending' ELSE 'dead_letter' END,
    detail = p_detail,
    next_attempt_at = CASE WHEN p_retryable AND attempt_count < max_attempts
      THEN p_retry_at ELSE NULL END,
    lease_until = NULL,
    dead_lettered_at = CASE WHEN p_retryable AND attempt_count < max_attempts
      THEN NULL ELSE p_now END,
    updated_at = p_now
  WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND id = p_id AND status = 'delivering' AND attempt_count = p_attempt_count;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.replay_snmp_notification_dead_letter(p_alert_id TEXT, p_id TEXT, p_now BIGINT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_alert_id, 64) OR NOT audit.is_safe_token(p_id, 64) OR p_now IS NULL OR p_now < 0 THEN
    RAISE EXCEPTION 'invalid_snmp_notification_replay' USING ERRCODE = '22023';
  END IF;
  UPDATE data.snmp_action_dispatch SET
    status = 'pending', attempt_count = 0, next_attempt_at = p_now,
    lease_until = NULL, dead_lettered_at = NULL,
    detail = '人工重放已排队', updated_at = p_now
  WHERE tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND alert_id = p_alert_id AND id = p_id AND status = 'dead_letter';
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.ensure_snmp_bootstrap_snapshot(
  p_revision TEXT,
  p_snapshot JSONB,
  p_created_at BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_revision, 64)
    OR p_snapshot IS NULL
    OR jsonb_typeof(p_snapshot) <> 'object'
    OR p_created_at IS NULL OR p_created_at < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_bootstrap' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.snmp_config_snapshot (
    revision, snapshot_json, worker_snapshot_json, created_at, created_by, is_active
  )
  SELECT p_revision, p_snapshot, p_snapshot, p_created_at, 'snmp-executor-bootstrap', TRUE
  WHERE NOT EXISTS (SELECT 1 FROM data.snmp_config_snapshot WHERE is_active = TRUE);
END;
$$;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;
