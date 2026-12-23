-- IDCL 运行时命令接口。输入由 Rust executor 做结构化边界校验，数据库函数再次校验
-- 长度、状态和集合大小；运行角色只有 api schema 的 EXECUTE 权限。

CREATE OR REPLACE FUNCTION api.set_idcl_scripts_status(p_id TEXT, p_enabled BOOLEAN, p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data, audit AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) OR p_enabled IS NULL OR p_now IS NULL OR p_now < 0 THEN
    RAISE EXCEPTION 'invalid_status_patch' USING ERRCODE = '22023';
  END IF;
  UPDATE data.idcl_scripts SET enabled = p_enabled, updated_at = p_now WHERE id = p_id;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.upsert_idcl_script(
  p_id TEXT, p_name TEXT, p_source_text TEXT, p_sandbox_table_name TEXT,
  p_capabilities VARCHAR(1000)[], p_enabled BOOLEAN,
  p_instruction_budget_per_run INT, p_timeout_seconds INT, p_max_memory_mb INT,
  p_now_ms BIGINT, p_created_by TEXT
)
RETURNS TABLE (
  id VARCHAR(64), name VARCHAR(255), source_text TEXT, sandbox_table_name VARCHAR(128),
  capabilities VARCHAR(1000)[], enabled BOOLEAN, instruction_budget_per_run INT,
  timeout_seconds INT, max_memory_mb INT, created_at BIGINT, updated_at BIGINT,
  created_by VARCHAR(64)
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_name IS NULL
    OR octet_length(p_name) NOT BETWEEN 1 AND 255
    OR p_source_text IS NULL
    OR octet_length(p_source_text) NOT BETWEEN 1 AND 1048576
    OR p_sandbox_table_name IS NULL
    OR p_sandbox_table_name !~ '^script_[0-9a-f]{32}$'
    OR p_capabilities IS NULL
    OR cardinality(p_capabilities) > 32
    OR EXISTS (
      SELECT 1
      FROM unnest(p_capabilities) AS capability
      WHERE NOT audit.is_safe_token(capability, 1000)
    )
    OR p_enabled IS NULL
    OR p_instruction_budget_per_run IS NULL
    -- 资源限额必须与解释器常量、前端 IDCL_LIMITS 三处一致（FIX-29）。
    -- 此前这里是 1..100000000 / 1..3600 / 1..768，均**宽于**解释器（1000..10^7 / 1..300 / 8..512）：
    -- 于是脚本能保存成功，却在执行时被解释器拒绝——错误暴露得太晚。以执行器为准收紧。
    -- 注意：本函数是 CREATE OR REPLACE，部署时会被重放；表中无对应 CHECK，
    -- 因此收紧只影响新建/更新，既有行仍可读。
    OR p_instruction_budget_per_run NOT BETWEEN 1000 AND 10000000
    OR p_timeout_seconds IS NULL
    OR p_timeout_seconds NOT BETWEEN 1 AND 300
    OR p_max_memory_mb IS NULL
    OR p_max_memory_mb NOT BETWEEN 8 AND 512
    OR p_now_ms IS NULL
    OR p_now_ms < 0
    OR NOT audit.is_safe_token(p_created_by, 64)
  THEN
    RAISE EXCEPTION 'invalid_idcl_script' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.idcl_realms(tenant_id) VALUES(data.idcl_realm()) ON CONFLICT DO NOTHING;
  RETURN QUERY
  INSERT INTO data.idcl_scripts (
    id, name, source_text, sandbox_table_name, capabilities, enabled,
    instruction_budget_per_run, timeout_seconds, max_memory_mb,
    created_at, updated_at, created_by
  ) VALUES (
    p_id, p_name, p_source_text, p_sandbox_table_name, p_capabilities, p_enabled,
    p_instruction_budget_per_run, p_timeout_seconds, p_max_memory_mb,
    p_now_ms, p_now_ms, p_created_by
  )
  ON CONFLICT ON CONSTRAINT idcl_scripts_pkey DO UPDATE SET
    name = EXCLUDED.name,
    source_text = EXCLUDED.source_text,
    capabilities = EXCLUDED.capabilities,
    enabled = EXCLUDED.enabled,
    instruction_budget_per_run = EXCLUDED.instruction_budget_per_run,
    timeout_seconds = EXCLUDED.timeout_seconds,
    max_memory_mb = EXCLUDED.max_memory_mb,
    updated_at = EXCLUDED.updated_at
  RETURNING data.idcl_scripts.id, data.idcl_scripts.name, data.idcl_scripts.source_text,
    data.idcl_scripts.sandbox_table_name, data.idcl_scripts.capabilities,
    data.idcl_scripts.enabled, data.idcl_scripts.instruction_budget_per_run,
    data.idcl_scripts.timeout_seconds, data.idcl_scripts.max_memory_mb,
    data.idcl_scripts.created_at, data.idcl_scripts.updated_at, data.idcl_scripts.created_by;
END;
$$;

\ir timer.postgres.sql

CREATE OR REPLACE FUNCTION api.replace_idcl_bindings(p_script_id TEXT, p_bindings JSONB)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_script_id, 64)
    OR p_bindings IS NULL
    OR jsonb_typeof(p_bindings) <> 'array'
    -- 事件绑定数上限必须与解释器 MAX_EVENT_BINDINGS = 32 一致（FIX-29）。
-- 此前这里是 64：DB 接受 33..64 个绑定，而解释器在保存时以 400 拒绝，用户看到的是
-- "数据库层没问题、执行面报错"的割裂语义。以执行器为准收紧。
OR jsonb_array_length(p_bindings) > 32
  THEN
    RAISE EXCEPTION 'invalid_idcl_bindings' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT FROM data.idcl_scripts s WHERE s.id=p_script_id) THEN RAISE no_data_found; END IF;
  DELETE FROM data.idcl_event_bindings WHERE script_id = p_script_id;
  INSERT INTO data.idcl_event_bindings (script_id, event_type, handler_function, enabled, timer_actor, next_run_at)
  SELECT p_script_id, item.event_type, item.handler_function, item.enabled,
    CASE WHEN data.timer_period_ms(item.event_type) IS NOT NULL THEN current_setting('adms.timer_actor',true) END,
    (extract(epoch from statement_timestamp())*1000)::bigint + data.timer_period_ms(item.event_type)
  FROM jsonb_to_recordset(p_bindings) AS item(
    event_type TEXT, handler_function TEXT, enabled BOOLEAN
  )
  WHERE audit.is_safe_token(item.event_type, 128)
    AND audit.is_safe_token(item.handler_function, 255)
    AND item.enabled IS NOT NULL;
  IF (SELECT count(*) FROM data.idcl_event_bindings WHERE script_id = p_script_id)
     <> jsonb_array_length(p_bindings)
  THEN
    RAISE EXCEPTION 'invalid_idcl_bindings' USING ERRCODE = '22023';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_idcl_script(p_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE v_deleted TEXT;
BEGIN
  IF NOT audit.is_safe_token(p_id, 64) THEN
    RAISE EXCEPTION 'invalid_idcl_script_id' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.idcl_scripts WHERE id = p_id RETURNING id INTO v_deleted;
  RETURN v_deleted IS NOT NULL;
END;
$$;

CREATE OR REPLACE FUNCTION api.insert_idcl_audit(
  p_script_id TEXT, p_run_id TEXT, p_event_type TEXT, p_action TEXT,
  p_target TEXT, p_detail TEXT, p_status TEXT, p_executed_at BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_script_id, 64)
    OR NOT audit.is_safe_token(p_run_id, 64)
    OR NOT audit.is_safe_token(p_event_type, 128)
    OR NOT audit.is_safe_token(p_action, 64)
    OR p_target IS NOT NULL AND octet_length(p_target) > 512
    OR p_detail IS NOT NULL AND octet_length(p_detail) > 2000
    OR NOT audit.is_safe_token(p_status, 32)
    OR p_executed_at IS NULL OR p_executed_at < 0
  THEN
    RAISE EXCEPTION 'invalid_idcl_audit' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT FROM data.idcl_scripts s WHERE s.id=p_script_id) THEN RAISE no_data_found; END IF;
  INSERT INTO data.idcl_audit_log (
    script_id, run_id, event_type, action, target, detail, status, executed_at
  ) VALUES (p_script_id, p_run_id, p_event_type, p_action, p_target, p_detail, p_status, p_executed_at);
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_idcl_audit_older_than(p_cutoff BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_deleted BIGINT;
BEGIN
  IF p_cutoff IS NULL OR p_cutoff < 0 THEN
    RAISE EXCEPTION 'invalid_idcl_audit_cleanup' USING ERRCODE = '22023';
  END IF;
  WITH deleted AS (
    DELETE FROM data.idcl_audit_log WHERE executed_at < p_cutoff RETURNING 1
  ) SELECT count(*)::BIGINT INTO v_deleted FROM deleted;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION api.insert_idcl_run_stats(
  p_run_id TEXT, p_script_id TEXT, p_event_type TEXT, p_started_at BIGINT,
  p_finished_at BIGINT, p_instructions_executed INT, p_status TEXT, p_error_message TEXT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_run_id, 64)
    OR NOT audit.is_safe_token(p_script_id, 64)
    OR NOT audit.is_safe_token(p_event_type, 128)
    OR p_started_at IS NULL OR p_started_at < 0
    OR p_finished_at IS NULL OR p_finished_at < p_started_at
    OR p_instructions_executed IS NULL OR p_instructions_executed < 0
    OR NOT audit.is_safe_token(p_status, 32)
    OR p_error_message IS NOT NULL AND octet_length(p_error_message) > 2000
  THEN
    RAISE EXCEPTION 'invalid_idcl_run_stats' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT FROM data.idcl_scripts s WHERE s.id=p_script_id) THEN RAISE no_data_found; END IF;
  INSERT INTO data.idcl_run_stats (
    run_id, script_id, event_type, started_at, finished_at,
    instructions_executed, peak_memory_kb, status, error_message
  ) VALUES (
    p_run_id, p_script_id, p_event_type, p_started_at, p_finished_at,
    p_instructions_executed, 0, p_status, p_error_message
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_idcl_run_stats_older_than(p_cutoff BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_deleted BIGINT;
BEGIN
  IF p_cutoff IS NULL OR p_cutoff < 0 THEN
    RAISE EXCEPTION 'invalid_idcl_run_stats_cleanup' USING ERRCODE = '22023';
  END IF;
  -- 单次执行上限五分钟；保留额外缓冲后仍未完成的认领不重放。
  UPDATE data.idcl_run_stats SET status='failed', finished_at=(extract(epoch FROM statement_timestamp())*1000)::bigint,
    error_message='执行器未确认完成' WHERE status='running' AND started_at < (extract(epoch FROM statement_timestamp())*1000)::bigint - 900000;
  WITH deleted AS (
    DELETE FROM data.idcl_run_stats WHERE started_at < p_cutoff RETURNING 1
  ) SELECT count(*)::BIGINT INTO v_deleted FROM deleted;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION api.enqueue_idcl_notification(
  p_id TEXT, p_script_id TEXT, p_run_id TEXT, p_event_type TEXT,
  p_channel TEXT, p_target TEXT, p_subject TEXT, p_body TEXT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE v_profile varchar(128);
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_safe_token(p_script_id, 64)
    OR NOT audit.is_safe_token(p_run_id, 64)
    OR NOT audit.is_safe_token(p_event_type, 128)
    OR p_channel IS NULL OR p_channel NOT IN ('email', 'webhook', 'sms')
    OR p_target IS NULL OR octet_length(p_target) NOT BETWEEN 1 AND 512
    OR p_subject IS NOT NULL AND octet_length(p_subject) > 256
    OR p_body IS NULL OR octet_length(p_body) NOT BETWEEN 1 AND 1048576
    OR p_now IS NULL OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_idcl_notification' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT FROM data.idcl_scripts s WHERE s.id=p_script_id) THEN RAISE no_data_found; END IF;
  SELECT g.profile INTO v_profile FROM data.idcl_notification_grants g
    WHERE g.tenant_id=data.idcl_realm() AND g.channel=p_channel AND g.target=p_target;
  IF NOT FOUND THEN RAISE EXCEPTION 'notification_target_denied' USING ERRCODE='42501'; END IF;
  INSERT INTO data.idcl_notification_outbox (
    id, script_id, run_id, event_type, channel, profile, target, subject, body,
    status, attempt_count, next_attempt_at, created_at, updated_at
  ) VALUES (
    p_id, p_script_id, p_run_id, p_event_type, p_channel, v_profile, p_target,
    p_subject, p_body, 'pending', 0, p_now, p_now, p_now
  ) ON CONFLICT (id) DO NOTHING;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.claim_idcl_notifications(
  p_now BIGINT, p_lease_until BIGINT, p_limit INT
)
RETURNS TABLE (
  id VARCHAR(64), script_id VARCHAR(64), run_id VARCHAR(64), event_type VARCHAR(128),
  channel VARCHAR(32), profile VARCHAR(128), target VARCHAR(512), subject VARCHAR(256),
  body TEXT, attempt_count INT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_now IS NULL OR p_now < 0
    OR p_lease_until IS NULL OR p_lease_until <= p_now
    OR p_lease_until - p_now > 3600000
    OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000
  THEN
    RAISE EXCEPTION 'invalid_idcl_notification_claim' USING ERRCODE = '22023';
  END IF;
  -- 排队期间若许可被撤销或指向不同适配器，旧正文不可发送给新目标。
  RETURN QUERY
  WITH due AS (
    SELECT notification.id, EXISTS (SELECT FROM data.idcl_notification_grants g
      WHERE g.tenant_id=notification.tenant_id AND g.channel=notification.channel
        AND g.target=notification.target AND g.profile=notification.profile) AS allowed
    FROM data.idcl_notification_outbox AS notification
    WHERE (notification.status = 'pending' AND notification.next_attempt_at <= p_now)
       OR (notification.status = 'delivering' AND notification.lease_until < p_now)
    ORDER BY notification.next_attempt_at, notification.created_at
    LIMIT p_limit
    FOR UPDATE SKIP LOCKED
  )
  , rejected AS (
    UPDATE data.idcl_notification_outbox n SET status='dead_letter', lease_until=NULL,
      last_error='notification_target_denied', dead_lettered_at=p_now, updated_at=p_now
    FROM due WHERE n.id=due.id AND NOT due.allowed
  )
  UPDATE data.idcl_notification_outbox AS notification
  SET status = 'delivering', attempt_count = notification.attempt_count + 1,
      lease_until = p_lease_until, updated_at = p_now
  FROM due WHERE notification.id = due.id AND due.allowed
  RETURNING notification.id, notification.script_id, notification.run_id,
    notification.event_type, notification.channel, notification.profile,
    notification.target, notification.subject, notification.body, notification.attempt_count;
END;
$$;

CREATE OR REPLACE FUNCTION api.mark_idcl_notification_sent(
  p_id TEXT, p_attempt_count INT, p_delivery_id TEXT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_attempt_count IS NULL
    OR p_attempt_count < 1
    OR NOT audit.is_safe_token(p_delivery_id, 128)
    OR p_now IS NULL
    OR p_now < 0
  THEN
    RAISE EXCEPTION 'invalid_idcl_notification_receipt' USING ERRCODE = '22023';
  END IF;
  UPDATE data.idcl_notification_outbox
  SET status = 'sent', delivery_id = p_delivery_id, lease_until = NULL,
      delivered_at = p_now, last_error = NULL, updated_at = p_now
  WHERE id = p_id AND status = 'delivering' AND attempt_count = p_attempt_count
  ;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.mark_idcl_notification_failed(
  p_id TEXT, p_attempt_count INT, p_error TEXT, p_retryable BOOLEAN,
  p_retry_at BIGINT, p_now BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR p_attempt_count IS NULL
    OR p_attempt_count < 1
    OR p_error IS NULL
    OR octet_length(p_error) NOT BETWEEN 1 AND 512
    OR p_retryable IS NULL
    OR p_now IS NULL OR p_now < 0
    OR p_retry_at IS NULL OR p_retry_at < p_now
  THEN
    RAISE EXCEPTION 'invalid_idcl_notification_failure' USING ERRCODE = '22023';
  END IF;
  UPDATE data.idcl_notification_outbox
  SET status = CASE WHEN (NOT p_retryable OR p_attempt_count >= 8) THEN 'dead_letter' ELSE 'pending' END,
      next_attempt_at = p_retry_at, lease_until = NULL, last_error = left(p_error, 512),
      dead_lettered_at = CASE WHEN (NOT p_retryable OR p_attempt_count >= 8) THEN p_now ELSE NULL END,
      updated_at = p_now
  WHERE id = p_id AND status = 'delivering' AND attempt_count = p_attempt_count
  ;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.delete_idcl_notifications_older_than(p_cutoff BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_deleted BIGINT;
BEGIN
  IF p_cutoff IS NULL OR p_cutoff < 0 THEN
    RAISE EXCEPTION 'invalid_idcl_notification_cleanup' USING ERRCODE = '22023';
  END IF;
  WITH deleted AS (
    DELETE FROM data.idcl_notification_outbox
    WHERE status IN ('sent', 'dead_letter') AND updated_at < p_cutoff RETURNING 1
  ) SELECT count(*)::BIGINT INTO v_deleted FROM deleted;
  RETURN v_deleted;
END;
$$;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;
