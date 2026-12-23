-- 五库共用的审计、Outbox/Inbox 与安全函数基础。调用方必须通过 psql 变量
-- outbox_channel 提供当前数据库的固定通知频道；本文件仅由无登录 owner 执行。

CREATE TABLE IF NOT EXISTS audit.audit_event (
  event_id UUID PRIMARY KEY,
  actor_id VARCHAR(64) NULL,
  request_id VARCHAR(128) NULL,
  traceparent VARCHAR(55) NULL,
  tracestate VARCHAR(512) NULL,
  action VARCHAR(128) NOT NULL,
  aggregate_type VARCHAR(64) NOT NULL,
  aggregate_id VARCHAR(128) NOT NULL,
  detail JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at_ms BIGINT NOT NULL,
  CONSTRAINT chk_audit_event_detail_object CHECK (
    jsonb_typeof(detail) = 'object' AND pg_column_size(detail) <= 65536
  ),
  CONSTRAINT chk_audit_event_tokens CHECK (
    action ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$' AND octet_length(action) <= 128
    AND aggregate_type ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
    AND octet_length(aggregate_type) <= 64
    AND aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
    AND octet_length(aggregate_id) <= 128
  ),
  CONSTRAINT chk_audit_event_time CHECK (created_at_ms >= 0)
);
CREATE INDEX IF NOT EXISTS idx_audit_event_aggregate
  ON audit.audit_event (aggregate_type, aggregate_id, created_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_event_request
  ON audit.audit_event (request_id, created_at_ms DESC)
  WHERE request_id IS NOT NULL;

-- PLAN-03 §10 M1：审计读面迁移前置——补齐 `audit_logs` 的展示字段。
--
-- 这些字段在 `audit_logs` 里已存在，但 `audit_event` 没有；迁移读面之前必须先让新表能表达
-- 同样信息，否则审计页会丢列（v1.06 记录了这个缺口）。
-- 全部 **nullable** 且 `IF NOT EXISTS`：纯新增，旧写入路径与既有数据完全不受影响。
ALTER TABLE audit.audit_event ADD COLUMN IF NOT EXISTS level VARCHAR(16) NULL;
ALTER TABLE audit.audit_event ADD COLUMN IF NOT EXISTS source VARCHAR(64) NULL;
ALTER TABLE audit.audit_event ADD COLUMN IF NOT EXISTS source_name VARCHAR(255) NULL;
ALTER TABLE audit.audit_event ADD COLUMN IF NOT EXISTS actor_name VARCHAR(128) NULL;
ALTER TABLE audit.audit_event ADD COLUMN IF NOT EXISTS summary VARCHAR(255) NULL;
ALTER TABLE audit.audit_event ADD COLUMN IF NOT EXISTS ip VARCHAR(128) NULL;
ALTER TABLE audit.audit_event ADD COLUMN IF NOT EXISTS fingerprint VARCHAR(255) NULL;
ALTER TABLE audit.audit_event ADD COLUMN IF NOT EXISTS related_resource VARCHAR(128) NULL;

-- 迁移后审计分页按时间倒序；视图 UNION 两侧都需要时间索引。
CREATE INDEX IF NOT EXISTS idx_audit_event_created_at
  ON audit.audit_event (created_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_event_action_created
  ON audit.audit_event (action, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS audit.outbox_event (
  event_id UUID PRIMARY KEY,
  operation_id UUID NOT NULL,
  event_type VARCHAR(128) NOT NULL,
  schema_version SMALLINT NOT NULL CHECK (schema_version BETWEEN 1 AND 32767),
  aggregate_type VARCHAR(64) NOT NULL,
  aggregate_id VARCHAR(128) NOT NULL,
  traceparent VARCHAR(55) NULL,
  tracestate VARCHAR(512) NULL,
  payload JSONB NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'PENDING'
    CHECK (status IN ('PENDING', 'PROCESSING', 'PUBLISHED', 'RETRY', 'DEAD_LETTER')),
  attempt_count INT NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  available_at_ms BIGINT NOT NULL,
  lease_owner VARCHAR(128) NULL,
  lease_until_ms BIGINT NULL,
  created_at_ms BIGINT NOT NULL,
  published_at_ms BIGINT NULL,
  last_error_code VARCHAR(128) NULL,
  CONSTRAINT chk_outbox_tokens CHECK (
    event_type ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$' AND octet_length(event_type) <= 128
    AND aggregate_type ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
    AND octet_length(aggregate_type) <= 64
    AND aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
    AND octet_length(aggregate_id) <= 128
    AND (
      lease_owner IS NULL OR (
        lease_owner ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
        AND octet_length(lease_owner) <= 128
      )
    )
    AND (
      last_error_code IS NULL OR (
        last_error_code ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
        AND octet_length(last_error_code) <= 128
      )
    )
  ),
  CONSTRAINT chk_outbox_trace_context CHECK (
    (
      traceparent IS NULL OR (
        traceparent ~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'
        AND substring(traceparent FROM 4 FOR 32) <> '00000000000000000000000000000000'
        AND substring(traceparent FROM 37 FOR 16) <> '0000000000000000'
      )
    )
    AND (
      tracestate IS NULL OR (
        octet_length(tracestate) BETWEEN 1 AND 512
        AND tracestate ~ '^[\x20-\x7e]+$'
        AND tracestate !~ '[\r\n]'
      )
    )
  ),
  CONSTRAINT chk_outbox_payload_object CHECK (
    jsonb_typeof(payload) = 'object'
    AND pg_column_size(payload) <= 262144
    AND lower(payload::text) !~ '"(password|session|ticket|nonce|jwe|dek|private[_-]?key|community|passphrase|authorization|cookie|secret|token)"[[:space:]]*:'
  ),
  CONSTRAINT chk_outbox_lease_pair CHECK (
    (lease_owner IS NULL AND lease_until_ms IS NULL)
    OR (lease_owner IS NOT NULL AND lease_until_ms IS NOT NULL)
  ),
  CONSTRAINT chk_outbox_time_order CHECK (
    created_at_ms >= 0
    AND available_at_ms >= created_at_ms
    AND (lease_until_ms IS NULL OR lease_until_ms >= available_at_ms)
    AND (published_at_ms IS NULL OR published_at_ms >= created_at_ms)
  ),
  CONSTRAINT chk_outbox_delivery_state CHECK (
    (
      status = 'PENDING' AND attempt_count = 0 AND lease_owner IS NULL
      AND published_at_ms IS NULL AND last_error_code IS NULL
    ) OR (
      status = 'PROCESSING' AND attempt_count > 0 AND lease_owner IS NOT NULL
      AND published_at_ms IS NULL AND last_error_code IS NULL
    ) OR (
      status = 'PUBLISHED' AND attempt_count > 0 AND lease_owner IS NULL
      AND published_at_ms IS NOT NULL AND last_error_code IS NULL
    ) OR (
      status IN ('RETRY', 'DEAD_LETTER') AND attempt_count > 0 AND lease_owner IS NULL
      AND published_at_ms IS NULL AND last_error_code IS NOT NULL
    )
  )
);
CREATE INDEX IF NOT EXISTS idx_outbox_due
  ON audit.outbox_event (status, available_at_ms, created_at_ms)
  WHERE status IN ('PENDING', 'RETRY', 'PROCESSING');
CREATE INDEX IF NOT EXISTS idx_outbox_operation
  ON audit.outbox_event (operation_id, created_at_ms);

CREATE TABLE IF NOT EXISTS audit.inbox_event (
  consumer_name VARCHAR(128) NOT NULL,
  event_id UUID NOT NULL,
  operation_id UUID NOT NULL,
  event_type VARCHAR(128) NOT NULL,
  schema_version SMALLINT NOT NULL CHECK (schema_version BETWEEN 1 AND 32767),
  traceparent VARCHAR(55) NULL,
  tracestate VARCHAR(512) NULL,
  received_at_ms BIGINT NOT NULL,
  processed_at_ms BIGINT NULL,
  result_code VARCHAR(128) NULL,
  CONSTRAINT chk_inbox_tokens CHECK (
    consumer_name ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
    AND octet_length(consumer_name) <= 128
    AND event_type ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
    AND octet_length(event_type) <= 128
    AND (
      result_code IS NULL OR (
        result_code ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
        AND octet_length(result_code) <= 128
      )
    )
  ),
  CONSTRAINT chk_inbox_trace_context CHECK (
    (
      traceparent IS NULL OR (
        traceparent ~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'
        AND substring(traceparent FROM 4 FOR 32) <> '00000000000000000000000000000000'
        AND substring(traceparent FROM 37 FOR 16) <> '0000000000000000'
      )
    )
    AND (
      tracestate IS NULL OR (
        octet_length(tracestate) BETWEEN 1 AND 512
        AND tracestate ~ '^[\x20-\x7e]+$'
        AND tracestate !~ '[\r\n]'
      )
    )
  ),
  CONSTRAINT chk_inbox_time_order CHECK (
    received_at_ms >= 0 AND (processed_at_ms IS NULL OR processed_at_ms >= received_at_ms)
  ),
  PRIMARY KEY (consumer_name, event_id)
);
CREATE INDEX IF NOT EXISTS idx_inbox_operation
  ON audit.inbox_event (consumer_name, operation_id, received_at_ms DESC);

CREATE OR REPLACE FUNCTION audit.is_safe_token(p_value TEXT, p_max_bytes INT)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
  SELECT p_value IS NOT NULL
    AND p_max_bytes IS NOT NULL
    AND p_max_bytes BETWEEN 1 AND 4096
    AND octet_length(p_value) BETWEEN 1 AND p_max_bytes
    AND p_value ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
$$;

CREATE OR REPLACE FUNCTION audit.is_safe_token_array(
  p_values TEXT[],
  p_max_items INT,
  p_max_bytes INT
)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, audit
AS $$
  SELECT p_values IS NOT NULL
    AND p_max_items IS NOT NULL
    AND p_max_bytes IS NOT NULL
    AND p_max_items BETWEEN 0 AND 10000
    AND p_max_bytes BETWEEN 1 AND 4096
    AND cardinality(p_values) <= p_max_items
    AND NOT EXISTS (
      SELECT 1
      FROM unnest(p_values) AS value(item)
      WHERE NOT audit.is_safe_token(value.item, p_max_bytes)
    )
    AND cardinality(p_values) = (
      SELECT count(DISTINCT value.item)::INT
      FROM unnest(p_values) AS value(item)
    )
$$;

CREATE OR REPLACE FUNCTION audit.is_bounded_text(p_value TEXT, p_max_bytes INT)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
  SELECT p_value IS NOT NULL
    AND p_max_bytes IS NOT NULL
    AND p_max_bytes BETWEEN 1 AND 1048576
    AND octet_length(p_value) BETWEEN 1 AND p_max_bytes
    AND p_value !~ '[\x00-\x1f\x7f]'
$$;

CREATE OR REPLACE FUNCTION audit.is_bounded_text_array(
  p_values TEXT[],
  p_max_items INT,
  p_max_bytes INT
)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, audit
AS $$
  SELECT p_values IS NOT NULL
    AND p_max_items IS NOT NULL
    AND p_max_bytes IS NOT NULL
    AND p_max_items BETWEEN 0 AND 10000
    AND p_max_bytes BETWEEN 1 AND 65536
    AND cardinality(p_values) <= p_max_items
    AND NOT EXISTS (
      SELECT 1
      FROM unnest(p_values) AS value(item)
      WHERE NOT audit.is_bounded_text(value.item, p_max_bytes)
    )
    AND cardinality(p_values) = (
      SELECT count(DISTINCT value.item)::INT
      FROM unnest(p_values) AS value(item)
    )
$$;

CREATE OR REPLACE FUNCTION audit.is_valid_traceparent(p_value TEXT)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
  SELECT p_value IS NULL OR (
    p_value ~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'
    AND substring(p_value FROM 4 FOR 32) <> '00000000000000000000000000000000'
    AND substring(p_value FROM 37 FOR 16) <> '0000000000000000'
  )
$$;

CREATE OR REPLACE FUNCTION audit.is_valid_tracestate(p_value TEXT)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
  SELECT p_value IS NULL OR (
    octet_length(p_value) BETWEEN 1 AND 512
    AND p_value ~ '^[\x20-\x7e]+$'
    AND p_value !~ '[\r\n]'
  )
$$;

CREATE OR REPLACE FUNCTION audit.payload_is_safe(p_payload JSONB)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
  SELECT p_payload IS NOT NULL
    AND jsonb_typeof(p_payload) = 'object'
    AND pg_column_size(p_payload) <= 262144
    AND lower(p_payload::text) !~ '"(password|session|ticket|nonce|jwe|dek|private[_-]?key|community|passphrase|authorization|cookie|secret|token)"[[:space:]]*:'
$$;

CREATE OR REPLACE FUNCTION api.set_audit_context(
  p_actor_id TEXT,
  p_request_id TEXT,
  p_traceparent TEXT DEFAULT NULL,
  p_tracestate TEXT DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit
AS $$
BEGIN
  IF p_actor_id IS NOT NULL AND NOT audit.is_safe_token(p_actor_id, 64) THEN
    RAISE EXCEPTION 'invalid_actor_id' USING ERRCODE = '22023';
  END IF;
  IF p_request_id IS NOT NULL AND NOT audit.is_safe_token(p_request_id, 128) THEN
    RAISE EXCEPTION 'invalid_request_id' USING ERRCODE = '22023';
  END IF;
  IF NOT audit.is_valid_traceparent(p_traceparent) THEN
    RAISE EXCEPTION 'invalid_traceparent' USING ERRCODE = '22023';
  END IF;
  IF NOT audit.is_valid_tracestate(p_tracestate) THEN
    RAISE EXCEPTION 'invalid_tracestate' USING ERRCODE = '22023';
  END IF;

  PERFORM set_config('adms.actor_id', COALESCE(p_actor_id, ''), TRUE);
  PERFORM set_config('adms.request_id', COALESCE(p_request_id, ''), TRUE);
  PERFORM set_config('adms.traceparent', COALESCE(p_traceparent, ''), TRUE);
  PERFORM set_config('adms.tracestate', COALESCE(p_tracestate, ''), TRUE);
END;
$$;

CREATE OR REPLACE FUNCTION audit.append_audit_event(
  p_event_id UUID,
  p_action TEXT,
  p_aggregate_type TEXT,
  p_aggregate_id TEXT,
  p_detail JSONB,
  p_created_at_ms BIGINT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_actor_id TEXT := NULLIF(current_setting('adms.actor_id', TRUE), '');
  v_request_id TEXT := NULLIF(current_setting('adms.request_id', TRUE), '');
  v_traceparent TEXT := NULLIF(current_setting('adms.traceparent', TRUE), '');
  v_tracestate TEXT := NULLIF(current_setting('adms.tracestate', TRUE), '');
BEGIN
  IF p_event_id IS NULL
    OR v_actor_id IS NOT NULL AND NOT audit.is_safe_token(v_actor_id, 64)
    OR v_request_id IS NOT NULL AND NOT audit.is_safe_token(v_request_id, 128)
    OR NOT audit.is_valid_traceparent(v_traceparent)
    OR NOT audit.is_valid_tracestate(v_tracestate)
    OR NOT audit.is_safe_token(p_action, 128)
    OR NOT audit.is_safe_token(p_aggregate_type, 64)
    OR NOT audit.is_safe_token(p_aggregate_id, 128)
    OR p_created_at_ms IS NULL OR p_created_at_ms < 0
    OR NOT audit.payload_is_safe(p_detail)
    OR pg_column_size(p_detail) > 65536
  THEN
    RAISE EXCEPTION 'invalid_audit_event' USING ERRCODE = '22023';
  END IF;

  INSERT INTO audit.audit_event (
    event_id, actor_id, request_id, traceparent, tracestate, action,
    aggregate_type, aggregate_id, detail, created_at_ms
  ) VALUES (
    p_event_id, v_actor_id, v_request_id, v_traceparent, v_tracestate, p_action,
    p_aggregate_type, p_aggregate_id, p_detail, p_created_at_ms
  );
  RETURN p_event_id;
END;
$$;

CREATE OR REPLACE FUNCTION audit.append_command_audit(
  p_action TEXT,
  p_aggregate_type TEXT,
  p_aggregate_id TEXT,
  p_detail JSONB,
  p_created_at_ms BIGINT
)
RETURNS UUID
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
  SELECT audit.append_audit_event(
    gen_random_uuid(),
    p_action,
    p_aggregate_type,
    p_aggregate_id,
    p_detail,
    p_created_at_ms
  )
$$;

-- PLAN-03 §10 M2：带展示字段的审计写入（v2）。
--
-- 与 v1 的 6 参版本**并存**：v1 被现有 5 处 SNMP 写入使用，删掉会打断在线写入。
-- 实现上复用 v1（含全部校验与 payload 安全检查），再补齐展示字段，避免两套校验逻辑漂移。
CREATE OR REPLACE FUNCTION audit.append_audit_event_v2(
  p_event_id UUID,
  p_action TEXT,
  p_aggregate_type TEXT,
  p_aggregate_id TEXT,
  p_detail JSONB,
  p_created_at_ms BIGINT,
  p_level TEXT,
  p_source TEXT,
  p_source_name TEXT,
  p_summary TEXT,
  p_ip TEXT,
  p_fingerprint TEXT,
  p_related_resource TEXT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  -- 展示字段同样要过边界校验：它们会直接进审计页，未校验即为注入/溢出面。
  IF p_level IS NOT NULL AND NOT audit.is_bounded_text(p_level, 16)
    OR p_source IS NOT NULL AND NOT audit.is_bounded_text(p_source, 64)
    OR p_source_name IS NOT NULL AND NOT audit.is_bounded_text(p_source_name, 255)
    OR p_summary IS NOT NULL AND NOT audit.is_bounded_text(p_summary, 255)
    OR p_ip IS NOT NULL AND NOT audit.is_bounded_text(p_ip, 128)
    OR p_fingerprint IS NOT NULL AND NOT audit.is_bounded_text(p_fingerprint, 255)
    OR p_related_resource IS NOT NULL AND NOT audit.is_bounded_text(p_related_resource, 128)
  THEN
    RAISE EXCEPTION 'invalid_audit_event_display' USING ERRCODE = '22023';
  END IF;
  PERFORM audit.append_audit_event(
    p_event_id, p_action, p_aggregate_type, p_aggregate_id, p_detail, p_created_at_ms
  );
  UPDATE audit.audit_event
  SET level = p_level,
      source = p_source,
      source_name = p_source_name,
      summary = p_summary,
      ip = p_ip,
      fingerprint = p_fingerprint,
      related_resource = p_related_resource
  WHERE event_id = p_event_id;
  RETURN p_event_id;
END;
$$;

CREATE OR REPLACE FUNCTION audit.append_outbox_event(
  p_event_id UUID,
  p_operation_id UUID,
  p_event_type TEXT,
  p_schema_version SMALLINT,
  p_aggregate_type TEXT,
  p_aggregate_id TEXT,
  p_payload JSONB,
  p_available_at_ms BIGINT,
  p_created_at_ms BIGINT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_traceparent TEXT := NULLIF(current_setting('adms.traceparent', TRUE), '');
  v_tracestate TEXT := NULLIF(current_setting('adms.tracestate', TRUE), '');
BEGIN
  IF p_event_id IS NULL
    OR p_operation_id IS NULL
    OR NOT audit.is_valid_traceparent(v_traceparent)
    OR NOT audit.is_valid_tracestate(v_tracestate)
    OR NOT audit.is_safe_token(p_event_type, 128)
    OR p_schema_version IS NULL OR p_schema_version NOT BETWEEN 1 AND 32767
    OR NOT audit.is_safe_token(p_aggregate_type, 64)
    OR NOT audit.is_safe_token(p_aggregate_id, 128)
    OR NOT audit.payload_is_safe(p_payload)
    OR p_available_at_ms IS NULL OR p_available_at_ms < 0
    OR p_created_at_ms IS NULL OR p_created_at_ms < 0
    OR p_available_at_ms < p_created_at_ms
  THEN
    RAISE EXCEPTION 'invalid_outbox_event' USING ERRCODE = '22023';
  END IF;

  INSERT INTO audit.outbox_event (
    event_id, operation_id, event_type, schema_version, aggregate_type, aggregate_id,
    traceparent, tracestate, payload, status, available_at_ms, created_at_ms
  ) VALUES (
    p_event_id, p_operation_id, p_event_type, p_schema_version, p_aggregate_type,
    p_aggregate_id, v_traceparent, v_tracestate, p_payload, 'PENDING',
    p_available_at_ms, p_created_at_ms
  );
  RETURN p_event_id;
END;
$$;

CREATE OR REPLACE FUNCTION audit.notify_outbox_insert()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit
AS $$
BEGIN
  PERFORM pg_catalog.pg_notify(TG_ARGV[0], NEW.event_id::text);
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_outbox_event_notify ON audit.outbox_event;
CREATE TRIGGER trg_outbox_event_notify
AFTER INSERT ON audit.outbox_event
FOR EACH ROW EXECUTE FUNCTION audit.notify_outbox_insert(:'outbox_channel');

CREATE OR REPLACE FUNCTION api.enqueue_outbox_event(
  p_event_id UUID,
  p_operation_id UUID,
  p_event_type TEXT,
  p_schema_version SMALLINT,
  p_aggregate_type TEXT,
  p_aggregate_id TEXT,
  p_payload JSONB,
  p_available_at_ms BIGINT,
  p_created_at_ms BIGINT
)
RETURNS UUID
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
  SELECT audit.append_outbox_event(
    p_event_id, p_operation_id, p_event_type, p_schema_version, p_aggregate_type,
    p_aggregate_id, p_payload, p_available_at_ms, p_created_at_ms
  )
$$;

CREATE OR REPLACE FUNCTION api.claim_outbox_events(
  p_lease_owner TEXT,
  p_now_ms BIGINT,
  p_lease_until_ms BIGINT,
  p_limit INT
)
RETURNS SETOF audit.outbox_event
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_lease_owner, 128)
    OR p_now_ms IS NULL OR p_now_ms < 0
    OR p_lease_until_ms IS NULL OR p_lease_until_ms <= p_now_ms
    OR p_lease_until_ms - p_now_ms > 3600000
    OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000
  THEN
    RAISE EXCEPTION 'invalid_outbox_claim' USING ERRCODE = '22023';
  END IF;

  RETURN QUERY
  WITH due AS (
    SELECT event_id
    FROM audit.outbox_event
    WHERE (
      status IN ('PENDING', 'RETRY') AND available_at_ms <= p_now_ms
    ) OR (
      status = 'PROCESSING' AND lease_until_ms <= p_now_ms
    )
    ORDER BY available_at_ms, created_at_ms
    LIMIT p_limit
    FOR UPDATE SKIP LOCKED
  )
  UPDATE audit.outbox_event AS event
  SET status = 'PROCESSING',
      attempt_count = event.attempt_count + 1,
      lease_owner = p_lease_owner,
      lease_until_ms = p_lease_until_ms,
      last_error_code = NULL
  FROM due
  WHERE event.event_id = due.event_id
  RETURNING event.*;
END;
$$;

CREATE OR REPLACE FUNCTION api.mark_outbox_published(
  p_event_id UUID,
  p_lease_owner TEXT,
  p_published_at_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_event_id IS NULL
    OR NOT audit.is_safe_token(p_lease_owner, 128)
    OR p_published_at_ms IS NULL OR p_published_at_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_outbox_publish' USING ERRCODE = '22023';
  END IF;

  UPDATE audit.outbox_event
  SET status = 'PUBLISHED',
      published_at_ms = p_published_at_ms,
      lease_owner = NULL,
      lease_until_ms = NULL,
      last_error_code = NULL
  WHERE event_id = p_event_id
    AND status = 'PROCESSING'
    AND lease_owner = p_lease_owner;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.reschedule_outbox_event(
  p_event_id UUID,
  p_lease_owner TEXT,
  p_available_at_ms BIGINT,
  p_error_code TEXT,
  p_dead_letter BOOLEAN
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_event_id IS NULL
    OR NOT audit.is_safe_token(p_lease_owner, 128)
    OR p_available_at_ms IS NULL OR p_available_at_ms < 0
    OR NOT audit.is_safe_token(p_error_code, 128)
    OR p_dead_letter IS NULL
  THEN
    RAISE EXCEPTION 'invalid_outbox_reschedule' USING ERRCODE = '22023';
  END IF;

  UPDATE audit.outbox_event
  SET status = CASE WHEN p_dead_letter THEN 'DEAD_LETTER' ELSE 'RETRY' END,
      available_at_ms = p_available_at_ms,
      lease_owner = NULL,
      lease_until_ms = NULL,
      last_error_code = p_error_code
  WHERE event_id = p_event_id
    AND status = 'PROCESSING'
    AND lease_owner = p_lease_owner;
  RETURN FOUND;
END;
$$;

-- 死信重放（PLAN-03 P3）。定案：**保留 `attempt_count`**，仅把状态改回 RETRY 并重排可用时间。
--
-- 为什么不做成 HTTP 接口：负责人定案"仅数据库操作"。这里提供一个**受校验且可审计**的函数，
-- 而不是让运维手写 `UPDATE`——裸 UPDATE 容易漏掉 lease 清理或改错状态，也不会留下审计痕迹。
--
-- 保留 attempt_count 的含义：重放不是"重新开始"，而是"再给一次机会"。因此接近上限的事件
-- 重放后仍会很快回到死信——这是**刻意的**，避免无限重放掩盖"这个事件永远投不出去"。
CREATE OR REPLACE FUNCTION api.replay_outbox_dead_letter(
  p_event_id UUID,
  p_available_at_ms BIGINT,
  p_now_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_event_type TEXT;
BEGIN
  IF p_event_id IS NULL
    OR p_available_at_ms IS NULL OR p_available_at_ms < 0
    OR p_now_ms IS NULL OR p_now_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_outbox_replay' USING ERRCODE = '22023';
  END IF;

  -- 只允许从 DEAD_LETTER 重放：其它状态重放会与 Worker 的租约竞争。
  -- 注意这里**不触碰 attempt_count**（定案：保留），也不改 payload。
  UPDATE audit.outbox_event
  SET status = 'RETRY',
      available_at_ms = p_available_at_ms,
      lease_owner = NULL,
      lease_until_ms = NULL,
      last_error_code = 'replayed_from_dead_letter'
  WHERE event_id = p_event_id
    AND status = 'DEAD_LETTER'
  RETURNING event_type INTO v_event_type;

  IF v_event_type IS NULL THEN
    RETURN FALSE;
  END IF;

  PERFORM audit.append_command_audit(
    'outbox.dead_letter_replayed', 'outbox_event', p_event_id::TEXT,
    jsonb_build_object('event_type', v_event_type),
    p_now_ms
  );
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.record_inbox_event(
  p_consumer_name TEXT,
  p_event_id UUID,
  p_operation_id UUID,
  p_event_type TEXT,
  p_schema_version SMALLINT,
  p_traceparent TEXT,
  p_tracestate TEXT,
  p_received_at_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_consumer_name, 128)
    OR p_event_id IS NULL
    OR p_operation_id IS NULL
    OR NOT audit.is_safe_token(p_event_type, 128)
    OR p_schema_version IS NULL OR p_schema_version NOT BETWEEN 1 AND 32767
    OR NOT audit.is_valid_traceparent(p_traceparent)
    OR NOT audit.is_valid_tracestate(p_tracestate)
    OR p_received_at_ms IS NULL OR p_received_at_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_inbox_event' USING ERRCODE = '22023';
  END IF;

  INSERT INTO audit.inbox_event (
    consumer_name, event_id, operation_id, event_type, schema_version,
    traceparent, tracestate, received_at_ms
  ) VALUES (
    p_consumer_name, p_event_id, p_operation_id, p_event_type, p_schema_version,
    p_traceparent, p_tracestate, p_received_at_ms
  ) ON CONFLICT (consumer_name, event_id) DO NOTHING;
  RETURN FOUND;
END;
$$;

REVOKE ALL ON TABLE audit.audit_event, audit.outbox_event, audit.inbox_event FROM PUBLIC;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api, audit FROM PUBLIC;
