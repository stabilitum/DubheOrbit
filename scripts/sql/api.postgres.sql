-- RDaemon 主库运行时命令接口。业务读取继续通过只读 SELECT；关键状态写入必须通过
-- 本文件中的具名 SECURITY DEFINER 函数，并由无登录 owner 加载。

CREATE OR REPLACE FUNCTION api.set_iam_roles_status(p_id TEXT, p_enabled BOOLEAN, p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data, audit AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) OR p_enabled IS NULL OR p_now IS NULL OR p_now < 0 THEN
    RAISE EXCEPTION 'invalid_status_patch' USING ERRCODE = '22023';
  END IF;
  UPDATE data.iam_roles SET status = p_enabled, updated_at = p_now WHERE id = p_id AND editable AND NOT system_builtin;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  PERFORM audit.append_command_audit('iam.role.updated', 'iam_role', p_id, jsonb_build_object('status', p_enabled), p_now);
  RETURN TRUE;
END;
$$;

-- `adms_snmp` 告警的只读 UI 投影写入口。主库不计算触发状态，也不保存原始 Trap、规则状态
-- 或凭据；同一权威告警 ID 只做幂等覆盖，供分页查询和 SSE 启动快照使用。
-- 旧签名不携带作业租户；重新加载合同时也不能保留这个入口。
DROP FUNCTION IF EXISTS api.upsert_snmp_alert_projection(text,bigint,text,text,text,text,text,text,text,text,text,text,int,bigint,bigint,text);
CREATE OR REPLACE FUNCTION api.upsert_snmp_alert_projection(
  p_id TEXT, p_event_time BIGINT, p_level TEXT, p_source_name TEXT,
  p_event_type TEXT, p_content TEXT, p_related_resource TEXT, p_device_id TEXT,
  p_device_name TEXT, p_oid_name TEXT, p_oid TEXT, p_formatted_value TEXT,
  p_repeat_count INT, p_first_seen_at BIGINT, p_last_seen_at BIGINT, p_status TEXT, p_job_tenant UUID
)
RETURNS SETOF data.alerts
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE realm uuid; prior text:=coalesce(current_setting('adms.tenant_id',true),'');
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_event_time IS NULL OR p_event_time < 0
    OR NOT audit.is_safe_token(p_level, 16)
    OR p_source_name IS NULL OR octet_length(p_source_name) NOT BETWEEN 1 AND 255
    OR p_event_type IS NULL OR octet_length(p_event_type) NOT BETWEEN 1 AND 255
    OR p_content IS NULL OR octet_length(p_content) NOT BETWEEN 1 AND 4000
    OR p_related_resource IS NOT NULL AND octet_length(p_related_resource) > 255
    OR p_device_id IS NOT NULL AND NOT audit.is_safe_token(p_device_id, 64)
    OR p_device_name IS NOT NULL AND octet_length(p_device_name) > 255
    OR p_oid_name IS NOT NULL AND octet_length(p_oid_name) > 255
    OR p_oid IS NOT NULL AND octet_length(p_oid) > 512
    OR p_formatted_value IS NOT NULL AND octet_length(p_formatted_value) > 4096
    OR p_repeat_count IS NULL OR p_repeat_count < 1
    OR p_first_seen_at IS NULL OR p_first_seen_at < 0
    OR p_last_seen_at IS NULL OR p_last_seen_at < p_first_seen_at
    OR NOT audit.is_safe_token(p_status, 32)
  THEN
    RAISE EXCEPTION 'invalid_snmp_alert_projection' USING ERRCODE = '22023';
  END IF;
  IF prior<>'' OR nullif(current_setting('adms.actor_id',true),'') IS NOT NULL THEN RAISE insufficient_privilege; END IF;
  SELECT origin.tenant_id INTO STRICT realm FROM alert_internal.device_origin origin
    JOIN data.tenants t ON t.id=origin.tenant_id
    WHERE origin.device_id=p_device_id AND origin.tenant_id=p_job_tenant AND t.enabled FOR SHARE OF t;
  -- 持锁至投影提交：套餐切换或最后一项告警能力撤销，与此结果按真实提交顺序生效。
  PERFORM FROM data.tenant_package_features f JOIN data.tenants t ON t.package_id=f.package_id
    WHERE t.id=realm AND f.feature_key IN ('feature.alert-panel.trigger-rules.view','feature.alert-panel.trigger-rules.manage')
    ORDER BY f.feature_key LIMIT 1 FOR SHARE OF f;
  IF NOT FOUND THEN RAISE no_data_found; END IF;
  PERFORM set_config('adms.tenant_id',realm::text,true);
  PERFORM FROM data.devices WHERE tenant_id=realm AND id=p_device_id AND ownership_state='OWNED' FOR SHARE;
  IF NOT FOUND THEN RAISE no_data_found; END IF;
  RETURN QUERY
  INSERT INTO data.alerts (
    id, event_time, level, source_type, source_name, event_type, content,
    username, ip, related_resource, device_id, device_name, profile_id,
    oid_name, oid, formatted_value, repeat_count, first_seen_at, last_seen_at,
    status, detail_text, raw_payload_json, raw_oid_json
  ) VALUES (
    p_id, p_event_time, p_level, 'snmp', p_source_name, p_event_type, p_content,
    NULL, NULL, p_related_resource, p_device_id, p_device_name, NULL,
    p_oid_name, p_oid, p_formatted_value, p_repeat_count, p_first_seen_at,
    p_last_seen_at, p_status, NULL, NULL, NULL
  )
  ON CONFLICT (id) DO UPDATE SET
    event_time = EXCLUDED.event_time,
    level = EXCLUDED.level,
    source_type = 'snmp',
    source_name = EXCLUDED.source_name,
    event_type = EXCLUDED.event_type,
    content = EXCLUDED.content,
    username = NULL,
    ip = NULL,
    related_resource = EXCLUDED.related_resource,
    device_id = EXCLUDED.device_id,
    device_name = EXCLUDED.device_name,
    profile_id = NULL,
    oid_name = EXCLUDED.oid_name,
    oid = EXCLUDED.oid,
    formatted_value = EXCLUDED.formatted_value,
    repeat_count = EXCLUDED.repeat_count,
    first_seen_at = EXCLUDED.first_seen_at,
    last_seen_at = EXCLUDED.last_seen_at,
    status = EXCLUDED.status,
    detail_text = NULL,
    raw_payload_json = NULL,
    raw_oid_json = NULL
  WHERE data.alerts.source_type = 'snmp' AND data.alerts.tenant_id=realm AND data.alerts.device_id=p_device_id
  RETURNING data.alerts.*;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'snmp_alert_projection_id_conflict' USING ERRCODE = '23505';
  END IF;
  PERFORM set_config('adms.tenant_id',prior,true);
END;
$$;

CREATE OR REPLACE FUNCTION api.create_device_credential(
  p_id TEXT, p_category TEXT, p_protocol TEXT, p_auth_type TEXT, p_name TEXT,
  p_description TEXT, p_username TEXT, p_encrypted_password TEXT,
  p_encrypted_private_key TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_safe_token(p_category, 64)
    OR NOT audit.is_safe_token(p_protocol, 64)
    OR NOT audit.is_safe_token(p_auth_type, 64)
    OR p_name IS NULL OR octet_length(p_name) NOT BETWEEN 1 AND 255
    OR p_username IS NULL OR octet_length(p_username) > 255
    OR p_description IS NOT NULL AND octet_length(p_description) > 1000
    OR p_encrypted_password IS NOT NULL AND octet_length(p_encrypted_password) > 140000
    OR p_encrypted_private_key IS NOT NULL AND octet_length(p_encrypted_private_key) > 140000
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_device_credential' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT FROM data.credential_actor a JOIN data.principal_effective_apis p USING(user_id)
      WHERE a.writer AND NOT coalesce(a.auditor,false) AND a.can_read AND p.api_code='POST:/api/v1/my-assets/credentials') THEN
    RAISE insufficient_privilege;
  END IF;
  INSERT INTO data.device_credentials (
    tenant_id, id, category, protocol, auth_type, name, description, type, username,
    encrypted_password, encrypted_private_key, created_at, updated_at
  ) VALUES (
    data.session_tenant(), p_id, p_category, p_protocol, p_auth_type, p_name, p_description, p_auth_type,
    p_username, p_encrypted_password, p_encrypted_private_key, p_now, p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.update_device_credential(
  p_id TEXT, p_category TEXT, p_protocol TEXT, p_auth_type TEXT, p_name TEXT,
  p_description TEXT, p_username TEXT, p_overwrite_password BOOLEAN,
  p_encrypted_password TEXT, p_overwrite_private_key BOOLEAN,
  p_encrypted_private_key TEXT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_safe_token(p_category, 64)
    OR NOT audit.is_safe_token(p_protocol, 64)
    OR NOT audit.is_safe_token(p_auth_type, 64)
    OR p_name IS NULL OR octet_length(p_name) NOT BETWEEN 1 AND 255
    OR p_username IS NULL OR octet_length(p_username) > 255
    OR p_description IS NOT NULL AND octet_length(p_description) > 1000
    OR p_overwrite_password IS NULL OR p_overwrite_private_key IS NULL
    OR NOT p_overwrite_password AND p_encrypted_password IS NOT NULL
    OR NOT p_overwrite_private_key AND p_encrypted_private_key IS NOT NULL
    OR p_overwrite_password AND p_encrypted_password IS NOT NULL
      AND octet_length(p_encrypted_password) > 140000
    OR p_overwrite_private_key AND p_encrypted_private_key IS NOT NULL
      AND octet_length(p_encrypted_private_key) > 140000
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_device_credential' USING ERRCODE = '22023';
  END IF;
  UPDATE data.device_credentials
  SET category = p_category, protocol = p_protocol, auth_type = p_auth_type,
      type = p_auth_type, name = p_name, description = p_description,
      username = p_username,
      encrypted_password = CASE WHEN p_overwrite_password THEN p_encrypted_password ELSE encrypted_password END,
      encrypted_private_key = CASE WHEN p_overwrite_private_key THEN p_encrypted_private_key ELSE encrypted_private_key END,
      updated_at = p_now
  WHERE tenant_id = data.session_tenant() AND id = p_id AND EXISTS (
      SELECT FROM data.credential_metadata m JOIN data.principal_effective_apis p
        ON p.user_id=current_setting('adms.actor_id',true) AND p.api_code='PUT:/api/v1/my-assets/credentials/{id}'
      WHERE m.id=p_id AND m.can_manage AND m.ownership_state NOT IN ('FROZEN','ARCHIVED'));
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_device_credential(p_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) THEN
    RAISE EXCEPTION 'invalid_device_credential_id' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.device_credentials WHERE tenant_id = data.session_tenant() AND id = p_id AND EXISTS (
      SELECT FROM data.credential_metadata m JOIN data.principal_effective_apis p
        ON p.user_id=current_setting('adms.actor_id',true) AND p.api_code='DELETE:/api/v1/my-assets/credentials/{id}'
      WHERE m.id=p_id AND m.can_manage AND m.ownership_state NOT IN ('FROZEN','ARCHIVED'));
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.create_node(
  p_id TEXT, p_name TEXT, p_type TEXT, p_status TEXT, p_host TEXT, p_port INT,
  p_location TEXT, p_description TEXT, p_use_relay BOOLEAN, p_relay_node_id TEXT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_name IS NULL OR octet_length(p_name) NOT BETWEEN 1 AND 255
    OR NOT audit.is_safe_token(p_type, 64)
    OR NOT audit.is_safe_token(p_status, 64)
    OR p_host IS NULL OR octet_length(p_host) NOT BETWEEN 1 AND 255
    OR p_port IS NULL OR p_port NOT BETWEEN 1 AND 65535
    OR p_use_relay IS NULL
    OR p_relay_node_id IS NOT NULL AND NOT audit.is_safe_token(p_relay_node_id, 64)
  THEN
    RAISE EXCEPTION 'invalid_node' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.nodes (
    id, name, type, status, host, port, location, cpu_usage, mem_usage, uptime,
    last_heartbeat_at, description, use_relay, relay_node_id
  ) VALUES (
    p_id, p_name, p_type, p_status, p_host, p_port, p_location, 0, 0, 0,
    NULL, p_description, p_use_relay, p_relay_node_id
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.update_node(
  p_id TEXT, p_name TEXT, p_type TEXT, p_host TEXT, p_port INT,
  p_location TEXT, p_description TEXT, p_use_relay BOOLEAN, p_relay_node_id TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_name IS NULL OR octet_length(p_name) NOT BETWEEN 1 AND 255
    OR NOT audit.is_safe_token(p_type, 64)
    OR p_host IS NULL OR octet_length(p_host) NOT BETWEEN 1 AND 255
    OR p_port IS NULL OR p_port NOT BETWEEN 1 AND 65535
    OR p_use_relay IS NULL
    OR p_relay_node_id IS NOT NULL AND NOT audit.is_safe_token(p_relay_node_id, 64)
  THEN
    RAISE EXCEPTION 'invalid_node' USING ERRCODE = '22023';
  END IF;
  IF p_id='node-local' THEN
    UPDATE data.nodes SET location=p_location WHERE id=p_id;
    RETURN FOUND;
  END IF;
  UPDATE data.nodes
  SET name = p_name, type = p_type, host = p_host, port = p_port,
      location = p_location, description = p_description, use_relay = p_use_relay,
      relay_node_id = p_relay_node_id
  WHERE id = p_id;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_node(p_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) THEN
    RAISE EXCEPTION 'invalid_node_id' USING ERRCODE = '22023';
  END IF;
  IF p_id='node-local' THEN RETURN false; END IF;
  IF EXISTS (SELECT FROM data.nodes WHERE relay_node_id=p_id AND use_relay) THEN
    RAISE EXCEPTION 'node_in_use' USING ERRCODE='23503';
  END IF;
  DELETE FROM data.nodes WHERE id = p_id;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.create_device(
  p_id TEXT, p_name TEXT, p_type TEXT, p_status TEXT, p_ip TEXT, p_ssh_port INT,
  p_ssh_username TEXT, p_credential_id TEXT, p_auth_type TEXT, p_protocol TEXT,
  p_rdp_validate_certificate BOOLEAN, p_ssh_host_key_fingerprint TEXT,
  p_ssh_host_key_line TEXT, p_description TEXT, p_address TEXT, p_node_id TEXT,
  p_node_name TEXT, p_node_location TEXT, p_now BIGINT,
  p_department text DEFAULT NULL, p_owner text DEFAULT NULL, p_co_owners text[] DEFAULT '{}'
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_name IS NULL OR octet_length(p_name) NOT BETWEEN 1 AND 255
    OR p_type IS NULL OR octet_length(p_type) NOT BETWEEN 1 AND 64
    OR p_type <> btrim(p_type) OR p_type ~ '[[:cntrl:]<>]'
    OR NOT audit.is_safe_token(p_status, 64)
    OR p_ssh_port IS NOT NULL AND p_ssh_port NOT BETWEEN 1 AND 65535
    OR p_credential_id IS NOT NULL AND NOT audit.is_safe_token(p_credential_id, 64)
    OR p_node_id IS NOT NULL AND NOT audit.is_safe_token(p_node_id, 64)
    OR p_rdp_validate_certificate IS NULL
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_device' USING ERRCODE = '22023';
  END IF;
  IF p_co_owners IS NULL OR cardinality(p_co_owners)>16 OR EXISTS (
    SELECT FROM unnest(p_co_owners) member GROUP BY member
    HAVING count(*)>1 OR NOT coalesce(audit.is_safe_token(member,64),false)
  ) THEN RAISE invalid_parameter_value; END IF;
  INSERT INTO data.devices (
    id, name, type, status, ip, ssh_port, ssh_username, credential_id, auth_type,
    protocol, rdp_validate_certificate, ssh_host_key_fingerprint, ssh_host_key_line,
    last_seen_at, description, address, node_id, node_name, node_location,
    created_at, updated_at, department_id, owner_id
  ) VALUES (
    p_id, p_name, p_type, p_status, p_ip, p_ssh_port, p_ssh_username,
    p_credential_id, p_auth_type, p_protocol, p_rdp_validate_certificate,
    p_ssh_host_key_fingerprint, p_ssh_host_key_line, NULL, p_description,
    p_address, p_node_id, p_node_name, p_node_location, p_now, p_now, p_department, p_owner
  );
  INSERT INTO data.asset_co_owners(tenant_id,device_id,user_id)
    SELECT data.session_tenant(),p_id,member FROM unnest(p_co_owners) member;
END;
$$;

CREATE OR REPLACE FUNCTION api.update_device(
  p_id TEXT, p_name TEXT, p_type TEXT, p_ip TEXT, p_ssh_port INT,
  p_ssh_username TEXT, p_credential_id TEXT, p_auth_type TEXT, p_protocol TEXT,
  p_rdp_validate_certificate BOOLEAN, p_ssh_host_key_fingerprint TEXT,
  p_ssh_host_key_line TEXT, p_description TEXT, p_address TEXT, p_node_id TEXT,
  p_node_name TEXT, p_node_location TEXT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_name IS NULL OR octet_length(p_name) NOT BETWEEN 1 AND 255
    OR p_type IS NULL OR octet_length(p_type) NOT BETWEEN 1 AND 64
    OR p_type <> btrim(p_type) OR p_type ~ '[[:cntrl:]<>]'
    OR p_ssh_port IS NOT NULL AND p_ssh_port NOT BETWEEN 1 AND 65535
    OR p_credential_id IS NOT NULL AND NOT audit.is_safe_token(p_credential_id, 64)
    OR p_node_id IS NOT NULL AND NOT audit.is_safe_token(p_node_id, 64)
    OR p_rdp_validate_certificate IS NULL
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_device' USING ERRCODE = '22023';
  END IF;
  UPDATE data.devices
  SET name = p_name, type = p_type, ip = p_ip, ssh_port = p_ssh_port,
      ssh_username = p_ssh_username, credential_id = p_credential_id,
      auth_type = p_auth_type, protocol = p_protocol,
      rdp_validate_certificate = p_rdp_validate_certificate,
      ssh_host_key_fingerprint = p_ssh_host_key_fingerprint,
      ssh_host_key_line = p_ssh_host_key_line, description = p_description,
      address = p_address, node_id = p_node_id, node_name = p_node_name,
      node_location = p_node_location, updated_at = p_now
  WHERE id = p_id;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_device(p_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) THEN
    RAISE EXCEPTION 'invalid_device_id' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.devices WHERE id = p_id;
  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;
  INSERT INTO data.device_cleanup_jobs(device_id) VALUES (p_id);
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.claim_device_cleanup(p_lease UUID)
RETURNS SETOF TEXT
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_lease IS NULL THEN
    RAISE EXCEPTION 'invalid_device_cleanup_lease' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
    WITH due AS (
      SELECT device_id FROM data.device_cleanup_jobs
      WHERE available_at <= clock_timestamp()
      ORDER BY available_at, device_id LIMIT 16 FOR UPDATE SKIP LOCKED
    )
    UPDATE data.device_cleanup_jobs AS job
      SET lease_id = p_lease, available_at = clock_timestamp() + INTERVAL '60 seconds'
      FROM due WHERE job.device_id = due.device_id RETURNING job.device_id::TEXT;
END;
$$;

-- 清理发生在设备删除之后；归属只取自不可重用的设备登记，不信任请求字段。
CREATE OR REPLACE FUNCTION api.claim_device_cleanup_with_origin(p_lease UUID)
RETURNS TABLE(device_id TEXT, tenant_id UUID)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY SELECT job.id, origin.tenant_id FROM api.claim_device_cleanup(p_lease) AS job(id)
  JOIN alert_internal.device_origin origin ON origin.device_id=job.id;
END;
$$;

CREATE OR REPLACE FUNCTION api.finish_device_cleanup(p_lease UUID, p_ids TEXT[])
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_lease IS NULL OR cardinality(p_ids) IS NULL OR cardinality(p_ids) NOT BETWEEN 1 AND 16 THEN
    RAISE EXCEPTION 'invalid_device_cleanup_ack' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.device_cleanup_jobs WHERE lease_id = p_lease AND device_id = ANY(p_ids);
END;
$$;

CREATE OR REPLACE FUNCTION api.insert_audit_log(
  p_id TEXT, p_level TEXT, p_source TEXT, p_source_name TEXT, p_event_type TEXT,
  p_summary TEXT, p_username TEXT, p_ip TEXT, p_detail TEXT, p_timestamp BIGINT,
  p_fingerprint TEXT, p_related_resource TEXT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_action TEXT;
  v_aggregate_type TEXT;
  v_aggregate_id TEXT;
  v_detail JSONB;
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_timestamp IS NULL OR p_timestamp < 0
    OR p_username IS NOT NULL AND NOT audit.is_bounded_text(p_username, 128)
  THEN
    RAISE EXCEPTION 'invalid_audit_log' USING ERRCODE = '22023';
  END IF;
  -- PLAN-03 §10 M3：写入统一到 `audit.audit_event`（`data.audit_logs` 已改为视图）。
  -- `audit_event` 对 action/aggregate_* 有**严格 token 校验**，而本函数历史上只校验长度，
  -- 故一律净化到安全值——**审计必须总能写进去**，宁可形状变形也不丢一条审计。
  v_action := CASE
    WHEN audit.is_safe_token(p_event_type, 128) THEN p_event_type
    ELSE 'audit.event'
  END;
  v_aggregate_type := CASE
    WHEN audit.is_safe_token(p_source, 64) THEN p_source
    ELSE 'app'
  END;
  v_aggregate_id := CASE
    WHEN audit.is_safe_token(p_related_resource, 128) THEN p_related_resource
    WHEN audit.is_safe_token(p_id, 128) THEN p_id
    ELSE 'audit'
  END;
  BEGIN
    v_detail := COALESCE(NULLIF(p_detail, '')::jsonb, '{}'::jsonb);
  EXCEPTION WHEN others THEN
    v_detail := jsonb_build_object('raw_detail', left(COALESCE(p_detail, ''), 4000));
  END;
  PERFORM audit.append_audit_event_v2(
    p_id::uuid,
    v_action,
    v_aggregate_type,
    v_aggregate_id,
    v_detail,
    p_timestamp,
    p_level,
    p_source,
    p_source_name,
    p_summary,
    p_ip,
    p_fingerprint,
    p_related_resource
  );
  UPDATE audit.audit_event SET actor_name = p_username WHERE event_id = p_id::uuid;
END;
$$;

CREATE OR REPLACE FUNCTION api.upsert_system_setting(
  p_setting_key TEXT, p_setting_value TEXT, p_user_id TEXT, p_username TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_setting_key, 128)
    OR p_setting_value IS NULL OR octet_length(p_setting_value) > 1048576
    OR NOT audit.is_safe_token(p_user_id, 64)
    OR p_username IS NULL OR octet_length(p_username) NOT BETWEEN 1 AND 128
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_system_setting' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.system_settings (
    setting_key, setting_value, updated_by_user_id, updated_by_username, updated_at
  ) VALUES (
    p_setting_key, p_setting_value, p_user_id, p_username, p_now
  ) ON CONFLICT (setting_key) DO UPDATE SET
    setting_value = EXCLUDED.setting_value,
    updated_by_user_id = EXCLUDED.updated_by_user_id,
    updated_by_username = EXCLUDED.updated_by_username,
    updated_at = EXCLUDED.updated_at;
END;
$$;

CREATE OR REPLACE FUNCTION api.create_captcha(
  p_captcha_id TEXT, p_code_hash TEXT, p_created_at BIGINT, p_expires_at BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_captcha_id, 128)
    OR p_code_hash IS NULL OR octet_length(p_code_hash) NOT BETWEEN 1 AND 255
    OR p_created_at IS NULL OR p_created_at < 0
    OR p_expires_at IS NULL OR p_expires_at <= p_created_at
  THEN
    RAISE EXCEPTION 'invalid_captcha' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.captchas (captcha_id, code_hash, created_at, expires_at)
  VALUES (p_captcha_id, p_code_hash, p_created_at, p_expires_at);
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_captcha(p_captcha_id TEXT)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_captcha_id, 128) THEN
    RAISE EXCEPTION 'invalid_captcha_id' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.captchas WHERE captcha_id = p_captcha_id;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_expired_captchas(p_now BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_deleted BIGINT;
BEGIN
  IF p_now IS NULL OR p_now < 0 THEN
    RAISE EXCEPTION 'invalid_captcha_cleanup' USING ERRCODE = '22023';
  END IF;
  WITH deleted AS (DELETE FROM data.captchas WHERE expires_at <= p_now RETURNING 1)
  SELECT count(*)::BIGINT INTO v_deleted FROM deleted;
  RETURN v_deleted;
END;
$$;

-- HMAC-SHA256 的无填充 Base64URL 摘要允许以连字符或下划线开头。
CREATE OR REPLACE FUNCTION data.is_main_session_hash(p_value text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path=pg_catalog AS $$
  SELECT p_value IS NOT NULL AND octet_length(p_value)=43 AND p_value COLLATE "C" ~ '^[A-Za-z0-9_-]{43}$'
$$;

CREATE OR REPLACE FUNCTION api.create_op_token(
  p_token_id TEXT, p_session_id TEXT, p_token_hash TEXT, p_expires_at BIGINT,
  p_scope TEXT, p_auth_mode TEXT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_token_id, 128)
    OR NOT data.is_main_session_hash(p_session_id)
    OR p_token_hash IS NULL OR octet_length(p_token_hash) NOT BETWEEN 1 AND 255
    OR p_expires_at IS NULL OR p_expires_at < 0
    OR NOT audit.is_safe_token(p_scope, 192)
    OR NOT audit.is_safe_token(p_auth_mode, 32)
  THEN
    RAISE EXCEPTION 'invalid_op_token' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.op_tokens (
    token_id, main_session_id, token_hash, expires_at, op_type, auth_mode
  ) VALUES (
    p_token_id, p_session_id, p_token_hash, p_expires_at, p_scope, p_auth_mode
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.consume_op_token(
  p_session_id TEXT, p_token_hash TEXT, p_scope TEXT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT data.is_main_session_hash(p_session_id)
    OR p_token_hash IS NULL OR octet_length(p_token_hash) NOT BETWEEN 1 AND 255
    OR NOT audit.is_safe_token(p_scope, 192)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_op_token' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.op_tokens
  WHERE main_session_id = p_session_id AND token_hash = p_token_hash
    AND op_type = p_scope AND expires_at > p_now;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_expired_op_tokens(p_now BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_deleted BIGINT;
BEGIN
  IF p_now IS NULL OR p_now < 0 THEN
    RAISE EXCEPTION 'invalid_op_token_cleanup' USING ERRCODE = '22023';
  END IF;
  WITH deleted AS (DELETE FROM data.op_tokens WHERE expires_at <= p_now RETURNING 1)
  SELECT count(*)::BIGINT INTO v_deleted FROM deleted;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION api.create_remote_session(
  p_session_id TEXT, p_main_session_id TEXT, p_user_id TEXT, p_device_id TEXT,
  p_protocol TEXT, p_state TEXT, p_created_at BIGINT, p_expires_at BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_session_id, 128)
    OR NOT data.is_main_session_hash(p_main_session_id)
    OR NOT audit.is_safe_token(p_user_id, 64)
    OR NOT audit.is_safe_token(p_device_id, 64)
    OR NOT audit.is_safe_token(p_protocol, 32)
    OR NOT audit.is_safe_token(p_state, 32)
    OR p_created_at IS NULL OR p_created_at < 0
    OR p_expires_at IS NULL OR p_expires_at <= p_created_at
  THEN
    RAISE EXCEPTION 'invalid_remote_session' USING ERRCODE = '22023';
  END IF;
  IF p_state IS DISTINCT FROM 'CREATED' OR p_user_id IS DISTINCT FROM nullif(current_setting('adms.actor_id',true),'')
    OR NOT EXISTS (SELECT FROM data.remote_connect_methods m WHERE m.id=p_device_id AND m.protocol=p_protocol) THEN
    RAISE EXCEPTION 'remote_session_not_authorized' USING ERRCODE='42501';
  END IF;
  INSERT INTO data.remote_sessions (
    session_id, main_session_id, user_id, device_id, protocol, state,
    created_at, expires_at
  ) VALUES (
    p_session_id, p_main_session_id, p_user_id, p_device_id, p_protocol,
    p_state, p_created_at, p_expires_at
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.update_remote_session_state(
  p_session_id TEXT, p_state TEXT, p_connected_at BIGINT, p_activated_at BIGINT,
  p_closed_at BIGINT, p_close_reason TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_session_id, 128)
    OR NOT audit.is_safe_token(p_state, 32)
    OR p_close_reason IS NOT NULL AND octet_length(p_close_reason) > 255
  THEN
    RAISE EXCEPTION 'invalid_remote_session_state' USING ERRCODE = '22023';
  END IF;
  UPDATE data.remote_sessions
  SET state = p_state,
      connected_at = COALESCE(p_connected_at, connected_at),
      activated_at = COALESCE(p_activated_at, activated_at),
      closed_at = COALESCE(p_closed_at, closed_at),
      close_reason = COALESCE(p_close_reason, close_reason)
  WHERE session_id = p_session_id AND tenant_id=data.session_tenant()
    AND user_id=nullif(current_setting('adms.actor_id',true),'')
    AND CASE p_state
      WHEN 'CONNECTING' THEN state='CREATED'
      WHEN 'ACTIVE' THEN state='CONNECTING'
      WHEN 'CLOSED' THEN state IN ('CREATED','CONNECTING','ACTIVE','CLOSED')
      WHEN 'FAILED' THEN state IN ('CREATED','CONNECTING','ACTIVE','FAILED')
      ELSE FALSE END;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.create_remote_recording(
  p_recording_id TEXT, p_session_id TEXT, p_user_id TEXT, p_device_id TEXT,
  p_protocol TEXT, p_storage_operation_id UUID, p_wrapped_dek TEXT,
  p_state TEXT, p_created_at BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_recording_id, 128)
    OR NOT audit.is_safe_token(p_session_id, 128)
    OR NOT audit.is_safe_token(p_user_id, 64)
    OR NOT audit.is_safe_token(p_device_id, 64)
    OR NOT audit.is_safe_token(p_protocol, 32)
    OR p_storage_operation_id IS NULL
    OR p_wrapped_dek IS NULL OR octet_length(p_wrapped_dek) NOT BETWEEN 1 AND 16384
    OR p_state IS NULL
    OR p_state NOT IN ('STARTING', 'RECORDING', 'PENDING_REPLICATION', 'COMPLETED', 'FAILED')
    OR p_created_at IS NULL OR p_created_at < 0
  THEN
    RAISE EXCEPTION 'invalid_remote_recording' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.remote_recordings (
    tenant_id,recording_id,session_id,user_id,device_id,protocol,storage_operation_id,wrapped_dek,state,created_at
  ) SELECT s.tenant_id,p_recording_id,s.session_id,s.user_id,s.device_id,s.protocol,p_storage_operation_id,
           p_wrapped_dek,p_state,p_created_at
    FROM data.remote_sessions s WHERE s.session_id=p_session_id AND s.tenant_id=data.session_tenant()
      AND s.user_id=nullif(current_setting('adms.actor_id',true),'') AND s.user_id=p_user_id
      AND s.device_id=p_device_id AND s.protocol=p_protocol AND s.state='CREATED' AND p_state='STARTING'
      AND s.expires_at>p_created_at FOR SHARE OF s;
  IF NOT FOUND THEN RAISE EXCEPTION 'recording_session_mismatch' USING ERRCODE='42501'; END IF;
END;
$$;

CREATE OR REPLACE FUNCTION api.update_remote_recording_state(
  p_recording_id TEXT, p_state TEXT, p_started_at BIGINT, p_finished_at BIGINT,
  p_failure_reason TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_recording_id, 128)
    OR p_state IS NULL
    OR p_state NOT IN ('STARTING', 'RECORDING', 'PENDING_REPLICATION', 'COMPLETED', 'FAILED')
    OR p_failure_reason IS NOT NULL AND octet_length(p_failure_reason) > 255
  THEN
    RAISE EXCEPTION 'invalid_remote_recording_state' USING ERRCODE = '22023';
  END IF;
  UPDATE data.remote_recordings
  SET state = p_state,
      started_at = COALESCE(p_started_at, started_at),
      finished_at = COALESCE(p_finished_at, finished_at),
      failure_reason = COALESCE(p_failure_reason, failure_reason)
  WHERE recording_id=p_recording_id AND tenant_id=data.session_tenant()
    AND user_id=nullif(current_setting('adms.actor_id',true),'') AND (state=p_state OR
      (state='STARTING' AND p_state IN ('RECORDING','PENDING_REPLICATION','COMPLETED','FAILED')) OR
      (state='RECORDING' AND p_state IN ('PENDING_REPLICATION','COMPLETED','FAILED')) OR
      (state='PENDING_REPLICATION' AND p_state='COMPLETED'));
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.create_recording_playback_token(
  p_token_id TEXT, p_token_hash TEXT, p_main_session_id TEXT, p_user_id TEXT,
  p_recording_id TEXT,
  p_expires_at BIGINT, p_created_at BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_token_id, 128)
    OR p_token_hash IS NULL OR octet_length(p_token_hash) NOT BETWEEN 1 AND 255
    OR NOT data.is_main_session_hash(p_main_session_id)
    OR NOT audit.is_safe_token(p_user_id, 64)
    OR NOT audit.is_safe_token(p_recording_id, 128)
    OR p_created_at IS NULL OR p_created_at < 0
    OR p_expires_at IS NULL OR p_expires_at <= p_created_at
  THEN
    RAISE EXCEPTION 'invalid_recording_playback_token' USING ERRCODE = '22023';
  END IF;
  IF p_user_id IS DISTINCT FROM nullif(current_setting('adms.actor_id',true),'') OR NOT EXISTS(
    SELECT FROM data.remote_recordings r JOIN data.user_resources g
      ON (g.tenant_id,g.user_id,g.device_id)=(r.tenant_id,r.user_id,r.device_id)
    WHERE r.tenant_id=data.session_tenant() AND r.recording_id=p_recording_id AND r.user_id=p_user_id
  ) THEN RAISE EXCEPTION 'recording_owner_mismatch' USING ERRCODE='42501'; END IF;
  INSERT INTO data.recording_playback_tokens (
    token_id, token_hash, main_session_id, user_id, recording_id, expires_at, created_at
  ) VALUES (
    p_token_id, p_token_hash, p_main_session_id, p_user_id, p_recording_id,
    p_expires_at, p_created_at
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_expired_recording_playback_tokens(p_now BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_deleted BIGINT := 0;
  removed BIGINT;
  prior_realm uuid := data.session_tenant();
  realm uuid;
BEGIN
  IF p_now IS NULL OR p_now < 0 THEN
    RAISE EXCEPTION 'invalid_recording_token_cleanup' USING ERRCODE = '22023';
  END IF;
  FOR realm IN SELECT id FROM data.tenants WHERE id=prior_realm OR
    (prior_realm IS NULL AND nullif(current_setting('adms.actor_id',true),'') IS NULL) LOOP
    PERFORM set_config('adms.tenant_id',realm::text,true);
    DELETE FROM data.recording_playback_tokens WHERE tenant_id=realm AND expires_at<=least(p_now,(extract(epoch FROM statement_timestamp())*1000)::bigint);
    GET DIAGNOSTICS removed = ROW_COUNT;
    v_deleted := v_deleted + removed;
  END LOOP;
  PERFORM set_config('adms.tenant_id',coalesce(prior_realm::text,''),true);
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_expired_remote_sessions(p_now BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  realm uuid;
  prior_realm uuid := data.session_tenant();
  removed BIGINT;
  v_deleted BIGINT := 0;
BEGIN
  IF p_now IS NULL OR p_now < 0 THEN
    RAISE EXCEPTION 'invalid_remote_session_cleanup' USING ERRCODE = '22023';
  END IF;
  -- 后台按租户使用过期索引；请求上下文不能借清理函数操作其他租户。
  IF prior_realm IS NULL AND nullif(current_setting('adms.actor_id',true),'') IS NOT NULL THEN RETURN 0; END IF;
  FOR realm IN SELECT id FROM data.tenants WHERE prior_realm IS NULL OR id=prior_realm LOOP
    PERFORM set_config('adms.tenant_id',realm::text,true);
    DELETE FROM data.remote_sessions
    WHERE tenant_id=realm AND expires_at <= least(p_now,(extract(epoch FROM statement_timestamp())*1000)::bigint)
      AND state IN ('CREATED','CLOSED','FAILED','EXPIRED');
    GET DIAGNOSTICS removed = ROW_COUNT;
    v_deleted := v_deleted + removed;
  END LOOP;
  PERFORM set_config('adms.tenant_id',coalesce(prior_realm::text,''),true);
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION api.create_iam_role(
  p_id TEXT, p_name TEXT, p_code TEXT, p_description TEXT, p_group_id TEXT,
  p_status BOOLEAN, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_name, 128)
    OR NOT audit.is_safe_token(p_code, 128)
    OR p_description IS NOT NULL AND octet_length(p_description) > 1000
    OR NOT audit.is_safe_token(p_group_id, 64)
    OR p_status IS NULL
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_role' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.iam_roles (
    id, name, code, description, group_id, status, system_builtin,
    editable, deletable, assignable, created_at, updated_at
  ) VALUES (
    p_id, p_name, p_code, p_description, p_group_id, p_status, FALSE,
    TRUE, TRUE, TRUE, p_now, p_now
  );
  PERFORM audit.append_command_audit(
    'iam.role.created', 'iam_role', p_id,
    jsonb_build_object('group_id', p_group_id, 'status', p_status), p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.update_iam_role(
  p_id TEXT, p_name TEXT, p_code TEXT, p_description TEXT, p_group_id TEXT,
  p_status BOOLEAN, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_updated BOOLEAN;
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_name, 128)
    OR NOT audit.is_safe_token(p_code, 128)
    OR p_description IS NOT NULL AND octet_length(p_description) > 1000
    OR NOT audit.is_safe_token(p_group_id, 64)
    OR p_status IS NULL
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_role' USING ERRCODE = '22023';
  END IF;
  UPDATE data.iam_roles
  SET name = p_name, code = p_code, description = p_description,
      group_id = p_group_id, status = p_status, updated_at = p_now
  WHERE id = p_id;
  v_updated := FOUND;
  IF v_updated THEN
    PERFORM audit.append_command_audit(
      'iam.role.updated', 'iam_role', p_id,
      jsonb_build_object('group_id', p_group_id, 'status', p_status), p_now
    );
  END IF;
  RETURN v_updated;
END;
$$;

CREATE OR REPLACE FUNCTION api.replace_iam_role_feature_grants(
  p_role_id TEXT, p_feature_codes TEXT[], p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_role_id, 64)
    OR NOT audit.is_safe_token_array(p_feature_codes, 512, 128)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_role_feature_grants' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.iam_role_feature_grants WHERE role_id = p_role_id;
  INSERT INTO data.iam_role_feature_grants (role_id, feature_key, created_at)
  SELECT p_role_id, value.feature_code, p_now
  FROM unnest(p_feature_codes) AS value(feature_code);
  PERFORM audit.append_command_audit(
    'iam.role.features_replaced', 'iam_role', p_role_id,
    jsonb_build_object('feature_count', cardinality(p_feature_codes)), p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.replace_iam_role_api_overrides(
  p_role_id TEXT, p_allow_codes TEXT[], p_deny_codes TEXT[], p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_role_id, 64)
    OR NOT audit.is_bounded_text_array(p_allow_codes, 1024, 128)
    OR NOT audit.is_bounded_text_array(p_deny_codes, 1024, 128)
    OR EXISTS (
      SELECT 1 FROM unnest(p_allow_codes) AS allowed(api_code)
      INNER JOIN unnest(p_deny_codes) AS denied(api_code) USING (api_code)
    )
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_role_api_overrides' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.iam_role_api_overrides WHERE role_id = p_role_id;
  INSERT INTO data.iam_role_api_overrides (role_id, api_code, override_mode, created_at)
  SELECT p_role_id, value.api_code, 'allow', p_now
  FROM unnest(p_allow_codes) AS value(api_code)
  UNION ALL
  SELECT p_role_id, value.api_code, 'deny', p_now
  FROM unnest(p_deny_codes) AS value(api_code);
  PERFORM audit.append_command_audit(
    'iam.role.api_overrides_replaced', 'iam_role', p_role_id,
    jsonb_build_object(
      'allow_count', cardinality(p_allow_codes),
      'deny_count', cardinality(p_deny_codes)
    ), p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.replace_iam_role_effective_api_grants(
  p_role_id TEXT, p_api_codes TEXT[], p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_role_id, 64)
    OR NOT audit.is_bounded_text_array(p_api_codes, 2048, 128)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_role_effective_grants' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.iam_role_effective_api_grants WHERE role_id = p_role_id;
  INSERT INTO data.iam_role_effective_api_grants (role_id, api_code, created_at)
  SELECT p_role_id, value.api_code, p_now
  FROM unnest(p_api_codes) AS value(api_code);
  PERFORM audit.append_command_audit(
    'iam.role.effective_grants_replaced', 'iam_role', p_role_id,
    jsonb_build_object('api_count', cardinality(p_api_codes)), p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.touch_iam_users_bound_to_role(p_role_id TEXT, p_now BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_count BIGINT;
BEGIN
  IF NOT audit.is_safe_token(p_role_id, 64) OR p_now IS NULL OR p_now < 0 THEN
    RAISE EXCEPTION 'invalid_iam_role_touch' USING ERRCODE = '22023';
  END IF;
  WITH updated AS (
    UPDATE data.iam_users AS iam_user
    SET authz_version = iam_user.authz_version + 1, updated_at = p_now
    FROM (
      SELECT DISTINCT binding.user_id
      FROM data.iam_user_role_bindings AS binding
      WHERE binding.role_id = p_role_id
    ) AS bindings
    WHERE bindings.user_id = iam_user.id
    RETURNING 1
  )
  SELECT count(*)::BIGINT INTO v_count FROM updated;
  IF v_count > 0 THEN
    PERFORM audit.append_command_audit(
      'iam.role.bound_users_touched', 'iam_role', p_role_id,
      jsonb_build_object('user_count', v_count), p_now
    );
  END IF;
  RETURN v_count;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_iam_role(p_role_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_deleted BOOLEAN;
  v_now BIGINT := (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT;
BEGIN
  IF NOT audit.is_safe_token(p_role_id, 64) THEN
    RAISE EXCEPTION 'invalid_iam_role_id' USING ERRCODE = '22023';
  END IF;
  -- 先锁定可删除的角色，再清除授权；复合外键阻止并发新增绑定与删除同时提交。
  PERFORM FROM data.iam_roles r WHERE r.tenant_id=data.session_tenant() AND r.id=p_role_id
    AND EXISTS (SELECT FROM data.visible_role_directory v WHERE v.id=r.id AND v.deletable) FOR UPDATE OF r;
  IF NOT FOUND THEN RETURN false; END IF;
  IF EXISTS (SELECT FROM data.iam_user_role_bindings WHERE role_id=p_role_id) OR
     EXISTS (SELECT FROM data.iam_invitation_code_roles WHERE role_id=p_role_id) THEN
    RAISE EXCEPTION '角色仍被用户或邀请码引用' USING ERRCODE='23503';
  END IF;
  DELETE FROM data.iam_role_feature_grants WHERE role_id = p_role_id;
  DELETE FROM data.iam_role_api_overrides WHERE role_id = p_role_id;
  DELETE FROM data.iam_role_effective_api_grants WHERE role_id = p_role_id;
  DELETE FROM data.iam_roles WHERE tenant_id=data.session_tenant() AND id = p_role_id;
  v_deleted := FOUND;
  IF v_deleted THEN
    PERFORM audit.append_command_audit(
      'iam.role.deleted', 'iam_role', p_role_id, '{}'::JSONB, v_now
    );
  END IF;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION api.create_iam_user_group(
  p_id TEXT, p_name TEXT, p_code TEXT, p_parent_id TEXT, p_path TEXT,
  p_depth INT, p_sort_order INT, p_status BOOLEAN, p_remark TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_name, 128)
    OR NOT audit.is_safe_token(p_code, 128)
    OR p_parent_id IS NOT NULL AND NOT audit.is_safe_token(p_parent_id, 64)
    OR NOT audit.is_bounded_text(p_path, 1024)
    OR p_depth IS NULL OR p_depth NOT BETWEEN 0 AND 128
    OR p_sort_order IS NULL
    OR p_status IS NULL
    OR p_remark IS NOT NULL AND octet_length(p_remark) > 1000
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user_group' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.iam_user_groups (
    id, name, code, parent_id, path, depth, sort_order, status, hidden,
    system_builtin, editable, deletable, allow_member_bind, owner_user_id,
    remark, created_at, updated_at
  ) VALUES (
    p_id, p_name, p_code, p_parent_id, p_path, p_depth, p_sort_order, p_status,
    FALSE, FALSE, TRUE, TRUE, TRUE, NULL, p_remark, p_now, p_now
  );
  PERFORM audit.append_command_audit(
    'iam.user_group.created', 'iam_user_group', p_id,
    jsonb_build_object('parent_id', p_parent_id, 'status', p_status), p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.update_iam_user_group(
  p_id TEXT, p_name TEXT, p_code TEXT, p_parent_id TEXT, p_path TEXT,
  p_depth INT, p_sort_order INT, p_status BOOLEAN, p_remark TEXT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_updated BOOLEAN;
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_name, 128)
    OR NOT audit.is_safe_token(p_code, 128)
    OR p_parent_id IS NOT NULL AND NOT audit.is_safe_token(p_parent_id, 64)
    OR NOT audit.is_bounded_text(p_path, 1024)
    OR p_depth IS NULL OR p_depth NOT BETWEEN 0 AND 128
    OR p_sort_order IS NULL
    OR p_status IS NULL
    OR p_remark IS NOT NULL AND octet_length(p_remark) > 1000
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user_group' USING ERRCODE = '22023';
  END IF;
  UPDATE data.iam_user_groups
  SET name = p_name, code = p_code, parent_id = p_parent_id, path = p_path,
      depth = p_depth, sort_order = p_sort_order, status = p_status,
      remark = p_remark, updated_at = p_now
  WHERE id = p_id;
  v_updated := FOUND;
  IF v_updated THEN
    PERFORM audit.append_command_audit(
      'iam.user_group.updated', 'iam_user_group', p_id,
      jsonb_build_object('parent_id', p_parent_id, 'status', p_status), p_now
    );
  END IF;
  RETURN v_updated;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_iam_user_group(p_group_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_deleted BOOLEAN;
  v_code text;
  v_parent text;
  v_now BIGINT := (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT;
BEGIN
  IF NOT audit.is_safe_token(p_group_id, 64) THEN
    RAISE EXCEPTION 'invalid_iam_user_group_id' USING ERRCODE = '22023';
  END IF;
  -- 先限定租户、操作者的可见子树和删除权；只有授权的行才可能触发依赖冲突。
  DELETE FROM data.iam_user_groups g WHERE g.id = p_group_id AND g.tenant_id = data.session_tenant()
    AND NOT g.hidden AND NOT g.system_builtin AND g.deletable AND g.parent_id IS NOT NULL
    AND EXISTS (SELECT FROM data.visible_departments d WHERE d.id=g.id AND d.deletable)
    RETURNING g.code,g.parent_id INTO v_code,v_parent;
  v_deleted := FOUND;
  IF v_deleted THEN
    PERFORM audit.append_command_audit(
      'iam.user_group.deleted', 'iam_user_group', p_group_id, jsonb_build_object('groupCode',v_code,'parentId',v_parent), v_now
    );
  END IF;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION api.create_iam_invitation(
  p_id TEXT, p_code_hash TEXT, p_name TEXT, p_description TEXT,
  p_target_group_id TEXT, p_status TEXT, p_usage_limit INT, p_expires_at BIGINT,
  p_created_by_user_id TEXT, p_created_by_group_id TEXT, p_now BIGINT, p_scope TEXT DEFAULT 'SELF'
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_code_hash, 255)
    OR NOT audit.is_bounded_text(p_name, 128)
    OR p_description IS NOT NULL AND octet_length(p_description) > 1000
    OR NOT audit.is_safe_token(p_target_group_id, 64)
    OR p_status IS NULL
    OR p_status NOT IN ('active', 'inactive', 'revoked')
    OR p_usage_limit IS NULL OR p_usage_limit NOT BETWEEN 1 AND 100000
    OR p_expires_at IS NOT NULL AND p_expires_at < 0
    OR NOT audit.is_safe_token(p_created_by_user_id, 64)
    OR NOT audit.is_safe_token(p_created_by_group_id, 64)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_invitation' USING ERRCODE = '22023';
  END IF;
  PERFORM data.check_member_scope_assignment(p_target_group_id,p_scope);
  IF p_created_by_user_id IS DISTINCT FROM nullif(current_setting('adms.actor_id',true),'') THEN
    RAISE insufficient_privilege;
  END IF;
  INSERT INTO data.iam_invitation_codes (
    default_scope, id, code_hash, name, description, target_group_id, status, usage_limit,
    usage_count, expires_at, created_by_user_id, created_by_group_id, created_at
  ) VALUES (
    p_scope, p_id, p_code_hash, p_name, p_description, p_target_group_id, p_status,
    p_usage_limit, 0, p_expires_at, p_created_by_user_id, p_created_by_group_id, p_now
  );
  PERFORM audit.append_command_audit(
    'iam.invitation.created', 'iam_invitation', p_id,
    jsonb_build_object(
      'target_group_id', p_target_group_id,
      'status', p_status,
      'usage_limit', p_usage_limit
    ), p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.create_iam_invitation_role(
  p_invitation_id TEXT, p_role_id TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_invitation_id, 64)
    OR NOT audit.is_safe_token(p_role_id, 64)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_invitation_role' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (
    SELECT FROM data.iam_invitation_codes i JOIN data.user_creation_roles r
      ON (r.tenant_id,r.group_id,r.id)=(i.tenant_id,i.target_group_id,p_role_id)
    WHERE i.id=p_invitation_id AND i.tenant_id=data.session_tenant()
      AND i.created_by_user_id=current_setting('adms.actor_id',true)
  ) THEN RAISE insufficient_privilege; END IF;
  INSERT INTO data.iam_invitation_code_roles (invitation_code_id, role_id, created_at)
  VALUES (p_invitation_id, p_role_id, p_now);
END;
$$;

CREATE OR REPLACE FUNCTION api.increment_iam_invitation_usage(p_invitation_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_updated BOOLEAN;
  v_now BIGINT := (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT;
BEGIN
  IF NOT audit.is_safe_token(p_invitation_id, 64) THEN
    RAISE EXCEPTION 'invalid_iam_invitation_id' USING ERRCODE = '22023';
  END IF;
  UPDATE data.iam_invitation_codes
  SET usage_count = usage_count + 1
  WHERE id = p_invitation_id AND tenant_id = data.session_tenant()
    AND status = 'active' AND usage_count < usage_limit
    AND (expires_at IS NULL OR expires_at > v_now)
    AND data.invitation_still_delegable(p_invitation_id)
    AND EXISTS (SELECT FROM data.tenants t WHERE t.id = iam_invitation_codes.tenant_id AND t.enabled);
  v_updated := FOUND;
  IF v_updated THEN
    PERFORM audit.append_command_audit(
      'iam.invitation.consumed', 'iam_invitation', p_invitation_id, '{}'::JSONB, v_now
    );
  END IF;
  RETURN v_updated;
END;
$$;

-- 注册尚无会话。通过邀请码摘要取得唯一租户，行锁随调用方事务释放。
-- 运行角色没有 UPDATE 权限，不能直接对这两张表执行带行锁的 SELECT。
CREATE FUNCTION api.lock_registration_invitation(p_hash text)
RETURNS TABLE(id text, tenant_id uuid, tenant_code text, target_group_id text, status text,
              usage_limit integer, usage_count integer, expires_at bigint)
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT i.id::text, i.tenant_id, t.code::text, i.target_group_id::text, i.status::text,
           i.usage_limit, i.usage_count, i.expires_at
    FROM data.iam_invitation_codes AS i JOIN data.tenants AS t ON t.id = i.tenant_id
    WHERE i.code_hash = p_hash AND t.enabled
    FOR SHARE OF t FOR UPDATE OF i
$$;

CREATE OR REPLACE FUNCTION api.create_iam_user(
  p_id TEXT, p_username TEXT, p_invitation_code_id TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_username, 128)
    OR p_invitation_code_id IS NOT NULL AND NOT audit.is_safe_token(p_invitation_code_id, 64)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.iam_users (
    id, username, status, bootstrap_admin, invitation_code_id,
    created_at, updated_at, authz_version
  ) VALUES (
    p_id, p_username, TRUE, FALSE, p_invitation_code_id,
    p_now, p_now, 0
  );
  PERFORM audit.append_command_audit(
    'iam.user.created', 'iam_user', p_id,
    jsonb_build_object('invitation_code_id', p_invitation_code_id, 'status', TRUE), p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.create_iam_user_group_member(
  p_user_id TEXT, p_group_id TEXT, p_primary_group BOOLEAN, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64)
    OR NOT audit.is_safe_token(p_group_id, 64)
    OR p_primary_group IS NULL
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user_group_member' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.iam_user_group_members (user_id, group_id, primary_group, created_at)
  VALUES (p_user_id, p_group_id, p_primary_group, p_now);
END;
$$;

CREATE OR REPLACE FUNCTION api.create_iam_user_role_binding(
  p_user_id TEXT, p_role_id TEXT, p_group_id TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64)
    OR NOT audit.is_safe_token(p_role_id, 64)
    OR NOT audit.is_safe_token(p_group_id, 64)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user_role_binding' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.iam_user_role_bindings (user_id, role_id, group_id, created_at)
  VALUES (p_user_id, p_role_id, p_group_id, p_now);
END;
$$;

CREATE OR REPLACE FUNCTION api.create_iam_admin_user(
  p_id TEXT, p_username TEXT, p_email TEXT, p_phone TEXT,
  p_status BOOLEAN, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_username, 128)
    OR p_email IS NOT NULL AND NOT audit.is_bounded_text(p_email, 255)
    OR p_phone IS NOT NULL AND NOT audit.is_bounded_text(p_phone, 64)
    OR p_status IS NULL
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_admin_user' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.iam_users (
    id, username, email, phone, status, bootstrap_admin,
    invitation_code_id, created_at, updated_at, authz_version
  ) VALUES (
    p_id, p_username, p_email, p_phone, p_status, FALSE,
    NULL, p_now, p_now, 0
  );
  PERFORM audit.append_command_audit(
    'iam.user.created_by_admin', 'iam_user', p_id,
    jsonb_build_object('status', p_status), p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.update_iam_admin_user(
  p_id TEXT, p_username TEXT, p_email TEXT, p_phone TEXT, p_status BOOLEAN, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_updated BOOLEAN;
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_bounded_text(p_username, 128)
    OR p_email IS NOT NULL AND NOT audit.is_bounded_text(p_email, 255)
    OR p_phone IS NOT NULL AND NOT audit.is_bounded_text(p_phone, 64)
    OR p_status IS NULL
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_admin_user' USING ERRCODE = '22023';
  END IF;
  UPDATE data.iam_users
  SET username = p_username, email = p_email, phone = p_phone, status = p_status,
      authz_version = authz_version + 1, updated_at = p_now
  WHERE id = p_id;
  v_updated := FOUND;
  IF v_updated THEN
    PERFORM audit.append_command_audit(
      'iam.user.updated_by_admin', 'iam_user', p_id,
      jsonb_build_object('status', p_status), p_now
    );
  END IF;
  RETURN v_updated;
END;
$$;

CREATE OR REPLACE FUNCTION api.update_iam_user_profile(
  p_user_id TEXT, p_email TEXT, p_phone TEXT, p_now BIGINT, p_nickname TEXT DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_updated BOOLEAN;
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64)
    OR (p_email IS NOT NULL AND NOT audit.is_bounded_text(p_email, 255))
    OR (p_phone IS NOT NULL AND NOT audit.is_bounded_text(p_phone, 64))
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user_profile' USING ERRCODE = '22023';
  END IF;
  -- 自助资料更新只写联系字段：登录标识（username）与会话主体版本（authz_version）都不动，
  -- 否则前端保存成功后立刻重读 /user-center/info 会因会话版本漂移被拒。
  UPDATE data.iam_users
  SET email = p_email, phone = p_phone, updated_at = p_now,
      nickname = CASE WHEN p_nickname IS NULL THEN nickname ELSE nullif(p_nickname, '') END
  WHERE id = p_user_id AND EXISTS (SELECT FROM data.self_account_profile me WHERE me.id = p_user_id);
  v_updated := FOUND;
  IF v_updated THEN
    PERFORM audit.append_command_audit(
      'iam.user.profile_updated', 'iam_user', p_user_id,
      jsonb_build_object(
        'email_changed', p_email IS NOT NULL,
        'phone_changed', p_phone IS NOT NULL
      ),
      p_now
    );
  END IF;
  RETURN v_updated;
END;
$$;

CREATE OR REPLACE FUNCTION api.update_iam_user_avatar(
  p_user_id TEXT, p_operation_id UUID, p_wrapped_dek TEXT,
  p_mime TEXT, p_avatar_url TEXT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_updated BOOLEAN;
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64)
    OR p_operation_id IS NULL
    OR NOT audit.is_bounded_text(p_wrapped_dek, 4096)
    OR NOT audit.is_bounded_text(p_mime, 64)
    OR NOT audit.is_bounded_text(p_avatar_url, 1024)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user_avatar' USING ERRCODE = '22023';
  END IF;
  -- 四列必须一起写：只写 URL 而不写 DEK 会留下"有地址但读不出来"的不可读状态。
  -- `avatar` 列只放对外 URL（管理端用户视图把它当图片地址消费），不放 JSON。
  UPDATE data.iam_users
  SET avatar = p_avatar_url,
      avatar_operation_id = p_operation_id,
      avatar_wrapped_dek = p_wrapped_dek,
      avatar_mime = p_mime,
      updated_at = p_now
  WHERE id = p_user_id AND EXISTS (SELECT FROM data.self_account_profile me WHERE me.id=p_user_id);
  v_updated := FOUND;
  IF v_updated THEN
    PERFORM audit.append_command_audit(
      'iam.user.avatar_updated', 'iam_user', p_user_id,
      jsonb_build_object('mime', p_mime),
      p_now
    );
  END IF;
  RETURN v_updated;
END;
$$;

CREATE OR REPLACE FUNCTION api.update_iam_username(
  p_user_id TEXT, p_username TEXT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_updated BOOLEAN;
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64)
    OR NOT audit.is_bounded_text(p_username, 128)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_username' USING ERRCODE = '22023';
  END IF;
  UPDATE data.iam_users
  SET username = p_username, authz_version = authz_version + 1, updated_at = p_now
  WHERE id = p_user_id AND EXISTS (SELECT FROM data.self_account_profile me WHERE me.id=p_user_id);
  v_updated := FOUND;
  IF v_updated THEN
    PERFORM audit.append_command_audit(
      'iam.user.username_updated', 'iam_user', p_user_id, '{}'::JSONB, p_now
    );
  END IF;
  RETURN v_updated;
END;
$$;

CREATE OR REPLACE FUNCTION api.set_iam_user_status(
  p_user_id TEXT, p_status BOOLEAN, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_updated BOOLEAN;
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64)
    OR p_status IS NULL
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user_status' USING ERRCODE = '22023';
  END IF;
  UPDATE data.iam_users
  SET status = p_status, authz_version = authz_version + 1, updated_at = p_now
  WHERE id=p_user_id AND tenant_id=data.session_tenant() AND NOT bootstrap_admin AND status IS DISTINCT FROM p_status
    AND EXISTS (SELECT FROM data.editable_department_users d WHERE (d.tenant_id,d.id)=(iam_users.tenant_id,iam_users.id)
      AND d.api_code='PATCH:/api/v1/usage/users/{id}/status');
  v_updated := FOUND;
  IF v_updated THEN
    PERFORM audit.append_command_audit(
      'iam.user.status_updated', 'iam_user', p_user_id,
      jsonb_build_object('status', p_status), p_now
    );
  END IF;
  RETURN v_updated;
END;
$$;

CREATE OR REPLACE FUNCTION api.touch_iam_user_authz(
  p_user_id TEXT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_updated BOOLEAN;
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user_authz' USING ERRCODE = '22023';
  END IF;
  UPDATE data.iam_users
  SET authz_version = authz_version + 1, updated_at = p_now
  WHERE id = p_user_id;
  v_updated := FOUND;
  IF v_updated THEN
    PERFORM audit.append_command_audit(
      'iam.user.authz_advanced', 'iam_user', p_user_id, '{}'::JSONB, p_now
    );
  END IF;
  RETURN v_updated;
END;
$$;

CREATE OR REPLACE FUNCTION api.replace_iam_user_primary_group(
  p_user_id TEXT, p_group_id TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64)
    OR p_group_id IS NOT NULL AND NOT audit.is_safe_token(p_group_id, 64)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user_primary_group' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.iam_user_group_members WHERE user_id = p_user_id;
  IF p_group_id IS NOT NULL THEN
    INSERT INTO data.iam_user_group_members (user_id, group_id, primary_group, created_at)
    VALUES (p_user_id, p_group_id, TRUE, p_now);
  END IF;
  PERFORM audit.append_command_audit(
    'iam.user.primary_group_replaced', 'iam_user', p_user_id,
    jsonb_build_object('group_id', p_group_id), p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.replace_iam_user_role_bindings(
  p_user_id TEXT, p_role_ids TEXT[], p_group_id TEXT, p_now BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64)
    OR NOT audit.is_safe_token_array(p_role_ids, 64, 64)
    OR NOT audit.is_safe_token(p_group_id, 64)
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_iam_user_role_bindings' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.iam_user_role_bindings WHERE user_id = p_user_id;
  INSERT INTO data.iam_user_role_bindings (user_id, role_id, group_id, created_at)
  SELECT p_user_id, value.role_id, p_group_id, p_now
  FROM unnest(p_role_ids) AS value(role_id);
  PERFORM audit.append_command_audit(
    'iam.user.roles_replaced', 'iam_user', p_user_id,
    jsonb_build_object('group_id', p_group_id, 'role_count', cardinality(p_role_ids)), p_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.replace_iam_user_resources(
  p_user_id TEXT, p_resource_ids TEXT[]
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_now BIGINT := (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT;
  v_inserted INTEGER;
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64)
    OR NOT audit.is_safe_token_array(p_resource_ids, 2000, 64)
  THEN
    RAISE EXCEPTION 'invalid_iam_user_resources' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT FROM data.iam_users WHERE id=p_user_id AND tenant_id=data.session_tenant() FOR UPDATE) THEN
    RAISE EXCEPTION 'invalid_resource_subject' USING ERRCODE='22023';
  END IF;
  DELETE FROM data.user_resources WHERE user_id=p_user_id AND tenant_id=data.session_tenant();
  INSERT INTO data.user_resources (user_id,resource_id,device_id,node_id)
  SELECT p_user_id,v.id,d.id,CASE WHEN d.id IS NULL THEN n.id END
  FROM unnest(p_resource_ids) AS v(id)
  LEFT JOIN data.devices d ON d.id=v.id AND d.tenant_id=data.session_tenant()
  LEFT JOIN data.nodes n ON n.id=v.id AND EXISTS (SELECT FROM data.devices child
    WHERE child.node_id=n.id AND child.tenant_id=data.session_tenant())
  WHERE d.id IS NOT NULL OR n.id IS NOT NULL;
  GET DIAGNOSTICS v_inserted = ROW_COUNT;
  IF v_inserted <> cardinality(p_resource_ids) THEN
    -- 未知和不可见资源使用相同响应；异常同时撤回本次删除与插入。
    RAISE EXCEPTION 'invalid_resource_assignment' USING ERRCODE='22023';
  END IF;
  PERFORM audit.append_command_audit(
    'iam.user.resources_replaced', 'iam_user', p_user_id,
    jsonb_build_object('resource_count', cardinality(p_resource_ids)), v_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_iam_user(p_user_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_deleted BOOLEAN;
  v_now BIGINT := (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT;
BEGIN
  IF NOT audit.is_safe_token(p_user_id, 64) THEN
    RAISE EXCEPTION 'invalid_iam_user_id' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.iam_user_role_bindings WHERE user_id = p_user_id;
  DELETE FROM data.iam_user_group_members WHERE user_id = p_user_id;
  DELETE FROM data.user_resources WHERE user_id = p_user_id;
  DELETE FROM data.iam_users WHERE id = p_user_id;
  v_deleted := FOUND;
  IF v_deleted THEN
    PERFORM audit.append_command_audit(
      'iam.user.deleted', 'iam_user', p_user_id, '{}'::JSONB, v_now
    );
  END IF;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION api.set_iam_invitation_status(
  p_invitation_id TEXT, p_status TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_updated BOOLEAN;
  v_now BIGINT := (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT;
BEGIN
  IF NOT audit.is_safe_token(p_invitation_id, 64)
    OR p_status IS NULL
    OR p_status NOT IN ('active', 'inactive', 'revoked')
  THEN
    RAISE EXCEPTION 'invalid_iam_invitation_status' USING ERRCODE = '22023';
  END IF;
  UPDATE data.iam_invitation_codes SET status = p_status WHERE id = p_invitation_id;
  v_updated := FOUND;
  IF v_updated THEN
    PERFORM audit.append_command_audit(
      'iam.invitation.status_updated', 'iam_invitation', p_invitation_id,
      jsonb_build_object('status', p_status), v_now
    );
  END IF;
  RETURN v_updated;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_iam_invitation(p_invitation_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_deleted BOOLEAN;
  v_now BIGINT := (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT;
BEGIN
  IF NOT audit.is_safe_token(p_invitation_id, 64) THEN
    RAISE EXCEPTION 'invalid_iam_invitation_id' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.iam_invitation_code_roles WHERE invitation_code_id = p_invitation_id;
  DELETE FROM data.iam_invitation_codes WHERE id = p_invitation_id;
  v_deleted := FOUND;
  IF v_deleted THEN
    PERFORM audit.append_command_audit(
      'iam.invitation.deleted', 'iam_invitation', p_invitation_id, '{}'::JSONB, v_now
    );
  END IF;
  RETURN v_deleted;
END;
$$;


CREATE FUNCTION api.mark_notice_read(p_notice uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid; actor text := current_setting('adms.actor_id',true);
BEGIN
    SELECT n.tenant_id INTO realm FROM data.tenant_notices n WHERE n.id=p_notice
        AND EXISTS (SELECT FROM data.principal_effective_apis a WHERE a.user_id=actor AND a.api_code='POST:/api/v1/notices/{id}/read');
    IF NOT FOUND THEN RETURN false; END IF;
    INSERT INTO data.tenant_notice_receipts(tenant_id,user_id,notice_id) VALUES(realm,actor,p_notice)
        ON CONFLICT (tenant_id,user_id,notice_id) DO NOTHING;
    RETURN true;
END $$;

CREATE FUNCTION api.publish_tenant_notice(p_title text,p_body text,p_audience text,p_target text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    realm uuid := nullif(current_setting('adms.tenant_id',true),'')::uuid;
    actor text := nullif(current_setting('adms.actor_id',true),'');
    notice uuid := gen_random_uuid();
BEGIN
    IF NOT EXISTS (SELECT FROM data.principal_effective_apis a JOIN data.iam_users u ON u.id=a.user_id
        WHERE u.id=actor AND u.tenant_id=realm AND a.api_code='POST:/api/v1/notices') THEN RETURN NULL; END IF;
    IF (p_audience='all') <> (p_target IS NULL) THEN RETURN NULL; END IF;
    IF p_audience='user' AND NOT EXISTS (SELECT FROM data.iam_users WHERE tenant_id=realm AND id=p_target AND status) THEN RETURN NULL; END IF;
    IF p_audience='department' AND NOT EXISTS (SELECT FROM data.iam_user_groups WHERE tenant_id=realm AND id=p_target AND status) THEN RETURN NULL; END IF;
    INSERT INTO data.tenant_notices(id,tenant_id,author_id,audience,user_target,department_target,title,body)
    VALUES (notice,realm,actor,p_audience,CASE WHEN p_audience='user' THEN p_target END,
        CASE WHEN p_audience='department' THEN p_target END,btrim(p_title),btrim(p_body));
    PERFORM audit.append_command_audit('notice.published','tenant_notice',notice::text,
        jsonb_build_object('tenantId',realm,'audience',p_audience), (extract(epoch FROM now())*1000)::bigint);
    RETURN notice;
END;
$$;

-- 种子默认套餐是可分配功能的上限。新套餐不自动继承任何未勾选功能。
CREATE OR REPLACE VIEW data.assignable_package_features WITH (security_invoker = true) AS
SELECT f.feature_key,f.name,f.module_code,f.sort_order FROM data.tenant_packages p
JOIN data.tenant_package_features g ON g.package_id=p.id
JOIN data.iam_feature_catalog f USING (feature_key) WHERE p.code='default'
AND (f.feature_key NOT IN ('feature.system.customer-operations.view','feature.system.customer-operations.followup','feature.system.customer-operations.transfer','feature.system.customer-operations.propose-code','feature.system.customer-operations.package') OR EXISTS (SELECT FROM data.tenants t WHERE t.id=data.session_tenant() AND t.is_system));

CREATE OR REPLACE FUNCTION api.create_tenant_package(p_code text,p_name text,p_features text[]) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE package uuid; ts bigint := (extract(epoch FROM now())*1000)::bigint;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (
        SELECT FROM data.iam_users WHERE id=current_setting('adms.actor_id',true)
        AND bootstrap_admin AND id IN (SELECT id FROM data.platform_administrators) AND status FOR SHARE) THEN
        RAISE EXCEPTION 'platform administrator required' USING ERRCODE='42501';
    END IF;
    IF p_code IS NULL OR p_code !~ '^[a-z][a-z0-9_-]{0,47}$' OR p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 128
        OR p_name ~ '[[:cntrl:]]' OR p_features IS NULL OR cardinality(p_features)>256 OR
        cardinality(p_features)<>(SELECT count(DISTINCT f.feature_key) FROM unnest(p_features) AS k(key)
            JOIN data.assignable_package_features f ON f.feature_key=k.key) THEN
        RAISE EXCEPTION 'invalid package parameters' USING ERRCODE='22023';
    END IF;
    INSERT INTO data.tenant_packages(code,name) VALUES(p_code,btrim(p_name)) RETURNING id INTO package;
    INSERT INTO data.tenant_package_features(package_id,feature_key) SELECT package,unnest(p_features);
    PERFORM audit.append_command_audit('package.created','tenant_package',package::text,jsonb_build_object('features',p_features),ts);
    RETURN package;
END; $$;

-- 创建的管理账号始终属于新租户；不切换当前平台操作者的请求上下文。
CREATE OR REPLACE FUNCTION api.provision_tenant(p_code text,p_name text,p_package uuid,p_username text)
RETURNS TABLE(tenant_id uuid,principal_id text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    actor text := nullif(current_setting('adms.actor_id',true),'');
    realm uuid := gen_random_uuid();
    principal text := gen_random_uuid()::text;
    department text := gen_random_uuid()::text;
    admin_role text := gen_random_uuid()::text;
    ts bigint := (extract(epoch FROM now())*1000)::bigint;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.iam_users u WHERE u.id=actor
        AND u.bootstrap_admin AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id) AND u.status FOR SHARE) THEN
        RAISE EXCEPTION 'platform administrator required' USING ERRCODE='42501';
    END IF;
    IF p_code IS NULL OR p_code COLLATE "C" !~ '^[A-Za-z][A-Za-z0-9_-]{0,47}$' OR p_name IS NULL OR p_username IS NULL
        OR length(btrim(p_name)) NOT BETWEEN 1 AND 128 OR length(btrim(p_username)) NOT BETWEEN 1 AND 128
        OR p_name ~ '[[:cntrl:]]' OR p_username ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid tenant parameters' USING ERRCODE='22023';
    END IF;
    IF NOT EXISTS (SELECT FROM data.tenant_packages p WHERE p.id=p_package FOR SHARE) THEN
        RAISE EXCEPTION 'package unavailable' USING ERRCODE='22023';
    END IF;
    INSERT INTO data.tenants(id,code,name,package_id) VALUES(realm,p_code,btrim(p_name),p_package);
    INSERT INTO data.iam_user_groups(id,name,code,path,depth,created_at,updated_at,tenant_id)
        VALUES(department,'管理部门','admins','/admins',0,ts,ts,realm);
    INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at,tenant_id,system_builtin,editable,deletable,assignable,data_scope)
        VALUES(admin_role,'租户所有者','admin',department,ts,ts,realm,true,false,false,false,2);
    PERFORM data.provision_tenant_roles(realm,department,p_package,ts);
    INSERT INTO data.iam_users(id,username,created_at,updated_at,tenant_id) VALUES(principal,btrim(p_username),ts,ts,realm);
    INSERT INTO data.iam_user_group_members(user_id,group_id,primary_group,created_at,tenant_id) VALUES(principal,department,true,ts,realm);
    INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at,tenant_id) VALUES(principal,admin_role,department,ts,realm);
    INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
        SELECT admin_role,f.feature_key,ts FROM data.tenant_package_features f
        WHERE f.package_id=p_package AND f.feature_key NOT LIKE 'feature.system.customer-operations.%';
    INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
        SELECT DISTINCT admin_role,l.api_code,ts FROM data.iam_feature_api_links l
        JOIN data.tenant_package_features f USING(feature_key)
        WHERE f.package_id=p_package AND f.feature_key NOT LIKE 'feature.system.customer-operations.%';
    PERFORM audit.append_command_audit('tenant.created','tenant',realm::text,
        jsonb_build_object('packageId',p_package,'administratorId',principal),ts);
    RETURN QUERY SELECT realm,principal;
END;
$$;

-- 锁定租户后比较侧栏打开时的状态和代次，重复请求不能覆盖他人的变更。
CREATE FUNCTION api.set_tenant_status(p_tenant uuid,p_enabled boolean,p_epoch bigint,p_reason text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE current_row data.tenants%ROWTYPE;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.iam_users u
        WHERE u.id=nullif(current_setting('adms.actor_id',true),'') AND u.bootstrap_admin
          AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id) AND u.status FOR SHARE) THEN
        RAISE EXCEPTION 'platform administrator required' USING ERRCODE='42501';
    END IF;
    IF p_enabled IS NULL OR p_epoch IS NULL OR p_epoch<1 OR p_reason IS NULL
       OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid status change' USING ERRCODE='22023';
    END IF;
    SELECT * INTO STRICT current_row FROM data.tenants WHERE id=p_tenant FOR UPDATE;
    IF current_row.enabled=p_enabled OR current_row.session_epoch<>p_epoch THEN
        RAISE EXCEPTION 'tenant status changed' USING ERRCODE='P0001';
    END IF;
    UPDATE data.tenants SET enabled=p_enabled WHERE id=p_tenant;
    PERFORM audit.append_command_audit('tenant.status.changed','tenant',p_tenant::text,
        jsonb_build_object('enabled',p_enabled,'reason',btrim(p_reason)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
END; $$;

-- 公司显示名不参与登录定位。比较原名，避免用会话代次代替显示名的并发检查。
CREATE FUNCTION api.change_tenant_name(p_tenant uuid,p_code text,p_old text,p_new text,p_epoch bigint,p_reason text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE; new_name text:=btrim(p_new);
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.iam_users u
        JOIN data.platform_administrators a ON a.id=u.id WHERE u.id=current_setting('adms.actor_id',true)
        AND u.bootstrap_admin AND u.status FOR SHARE OF u) THEN
        RAISE EXCEPTION 'platform administrator required' USING ERRCODE='42501'; END IF;
    IF p_code IS NULL OR p_old IS NULL OR new_name IS NULL OR length(new_name) NOT BETWEEN 1 AND 128
        OR p_new ~ '[[:cntrl:]]' OR p_epoch IS NULL OR p_epoch<1 OR p_reason IS NULL
        OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid display name change' USING ERRCODE='22023'; END IF;
    SELECT * INTO STRICT t FROM data.tenants WHERE id=p_tenant FOR UPDATE;
    IF lower(t.code COLLATE "C")<>lower(p_code COLLATE "C") OR t.name<>p_old OR t.session_epoch<>p_epoch OR t.name=new_name THEN
        RAISE EXCEPTION 'stale tenant name' USING ERRCODE='P0001'; END IF;
    UPDATE data.tenants SET name=new_name WHERE id=p_tenant;
    PERFORM audit.append_command_audit('tenant.name.changed','tenant',p_tenant::text,
        jsonb_build_object('oldName',t.name,'newName',new_name,'reason',btrim(p_reason)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN new_name;
END; $$;
REVOKE EXECUTE ON FUNCTION api.change_tenant_name(uuid,text,text,text,bigint,text) FROM PUBLIC;

-- 输入的旧代码必须逐字确认。通过不可变主键和代次锁定被操作的那一行。
CREATE FUNCTION api.rename_tenant(p_tenant uuid,p_old text,p_new text,p_epoch bigint,p_reason text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators
        WHERE id=current_setting('adms.actor_id',true)) THEN
        RAISE EXCEPTION 'platform administrator required' USING ERRCODE='42501'; END IF;
    IF p_new IS NULL OR p_new COLLATE "C" !~ '^[A-Za-z][A-Za-z0-9_-]{0,47}$' OR p_old IS NULL OR p_old=p_new
        OR p_epoch IS NULL OR p_epoch<1 OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid code change' USING ERRCODE='22023'; END IF;
    SELECT * INTO STRICT t FROM data.tenants WHERE id=p_tenant FOR UPDATE;
    IF t.code<>p_old OR t.session_epoch<>p_epoch THEN RAISE EXCEPTION 'stale tenant' USING ERRCODE='P0001'; END IF;
    UPDATE data.tenants SET code=p_new WHERE id=p_tenant;
    PERFORM audit.append_command_audit('tenant.code.changed','tenant',p_tenant::text,
        jsonb_build_object('oldCode',t.code,'newCode',p_new,'reason',btrim(p_reason)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
END; $$;
REVOKE EXECUTE ON FUNCTION api.rename_tenant(uuid,text,text,bigint,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.set_tenant_package(p_tenant uuid,p_package uuid,p_epoch bigint,p_reason text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE current_row data.tenants%ROWTYPE;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.iam_users u
        WHERE u.id=nullif(current_setting('adms.actor_id',true),'') AND u.bootstrap_admin
          AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id) AND u.status FOR SHARE) THEN
        RAISE EXCEPTION 'platform administrator required' USING ERRCODE='42501';
    END IF;
    IF p_package IS NULL OR p_epoch IS NULL OR p_epoch<1 OR p_reason IS NULL
       OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid package change' USING ERRCODE='22023';
    END IF;
    -- 与套餐编辑共享锁顺序：先套餐、再绑定租户。
    IF NOT EXISTS (SELECT FROM data.tenant_packages WHERE id=p_package FOR SHARE) THEN
        RAISE EXCEPTION 'unknown package' USING ERRCODE='22023';
    END IF;
    SELECT * INTO STRICT current_row FROM data.tenants WHERE id=p_tenant FOR UPDATE;
    IF current_row.package_id=p_package OR current_row.session_epoch<>p_epoch THEN
        RAISE EXCEPTION 'tenant package changed' USING ERRCODE='P0001';
    END IF;
    UPDATE data.tenants SET package_id=p_package WHERE id=p_tenant;
    PERFORM audit.append_command_audit('tenant.package.changed','tenant',p_tenant::text,
        jsonb_build_object('oldPackageId',current_row.package_id,'newPackageId',p_package,'reason',btrim(p_reason)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
END; $$;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;
