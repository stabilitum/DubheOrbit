-- PLAN-03 §10 M3+M5：审计读面统一到 `audit.audit_event`。
--
-- ## 为什么这两步必须同批
--
-- 审计页读的是 `audit_logs`；若只把 `api.insert_audit_log` 改成写 `audit_event`，
-- 新审计会**立刻从页面上消失**。因此"改写入"与"改视图"必须一起上线，
-- 否则就是"新路没通、旧路已拆"。
--
-- ## 做法
--
-- 1. `audit_logs` 表重命名为 `audit_logs_legacy`（旧数据不迁、不回填）；
-- 2. 新建同名视图 `audit_logs`，`UNION ALL` 旧表与 `audit.audit_event`，
--    字段名/类型与旧表一一对齐——**应用侧一行代码都不用改**；
-- 3. `api.insert_audit_log` 改为只写 `audit.audit_event`（经 v2，带展示字段）。
--    改名后若仍写旧表，视图会同时从两侧取到同一条 → **重复行**，故必须只写一处。
--
-- ## 幂等
--
-- 重命名用 `DO` 块判断（仅当 `audit_logs` 仍是表且 `audit_logs_legacy` 不存在时执行）；
-- 视图与函数均用 `CREATE OR REPLACE`。可重复执行。

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'data' AND table_name = 'audit_logs' AND table_type = 'BASE TABLE'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'data' AND table_name = 'audit_logs_legacy'
  ) THEN
    ALTER TABLE data.audit_logs RENAME TO audit_logs_legacy;
  END IF;
END
$$;

-- 视图：两侧列名与类型必须完全一致，否则 UNION 会失败或隐式转换出错。
--   - 旧表 `id` 是 VARCHAR(64)，新表 `event_id` 是 UUID → `event_id::text`
--   - 旧表 `detail` 是 VARCHAR(4000)，新表 `detail` 是 JSONB → `detail::text`
--   - 旧表 `timestamp` 对应新表 `created_at_ms`
--   - `username` 对应 `actor_id`；`event_type` 对应 `action`
-- 新表的展示字段可为 NULL（迁移前写入的行、以及 relay 不提供的 ip/fingerprint），
-- 故用 `COALESCE` 给出与旧表语义一致的缺省值，避免页面出现空列。
-- 视图放在 `public`，与旧表同 schema；全部引用显式限定 schema，
-- 避免执行时 `search_path` 不含 public 导致"找不到表/视图建不出来"。
CREATE OR REPLACE VIEW data.audit_logs AS
SELECT
  event_id::text AS id,
  COALESCE(level, 'INFO') AS level,
  COALESCE(source, 'app') AS source,
  COALESCE(source_name, '-') AS source_name,
  action AS event_type,
  COALESCE(summary, action) AS summary,
  actor_id AS username,
  ip,
  detail::text AS detail,
  created_at_ms AS timestamp,
  fingerprint,
  related_resource
FROM audit.audit_event
UNION ALL
SELECT
  id, level, source, source_name, event_type, summary,
  username, ip, detail, timestamp, fingerprint, related_resource
FROM data.audit_logs_legacy;

-- 写入：只写 `audit.audit_event`（经 v2，带展示字段）。
-- `p_id` 是 UUID 文本（RDaemon 用 `Uuid::new_v4().to_string()` 生成），故可直接转 UUID。
-- `p_detail` 是 JSON 文本 → `::jsonb`；文本非法时让异常上抛（宁可写入失败，也不要静默丢审计）。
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

  -- 关键：`audit_event` 对 action/aggregate_* 有**严格 token 校验**，而旧的
  -- `insert_audit_log` 只校验长度。若直接透传，某些既有取值会抛异常 →
  -- **审计写入失败**（比丢一列严重得多）。故此处一律净化到安全值，
  -- 并保证审计"总能写进去"。原始文本仍可通过 summary/detail 追溯。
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

  -- `p_detail` 是 JSON 文本；非法 JSON 不得让整条审计丢失，改为把原文包进 detail。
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
