-- StorageExecutor 运行时命令接口。文件系统写入仍由 Executor 完成；数据库状态转换、
-- 复制队列领取与回执由具名 SECURITY DEFININER 函数原子执行。

CREATE OR REPLACE FUNCTION api.upsert_storage_target(
  p_name TEXT,
  p_kind TEXT,
  p_endpoint TEXT,
  p_base_path TEXT,
  p_credential_ref TEXT,
  p_enabled BOOLEAN,
  p_created_at_ms BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  -- 浏览器只能看到凭据是否已配置。只允许从同一既有目标沿用引用，锁行防止覆盖并发轮换。
  IF p_kind IN ('S3','SFTP','WEBDAV') AND p_credential_ref IS NULL THEN
    SELECT credential_ref INTO p_credential_ref FROM data.storage_targets
      WHERE name=p_name AND kind=p_kind AND endpoint=p_endpoint AND base_path=p_base_path FOR UPDATE;
    IF NOT FOUND OR p_credential_ref IS NULL THEN
      RAISE EXCEPTION 'invalid_storage_target' USING ERRCODE='22023';
    END IF;
  END IF;
  IF NOT audit.is_safe_token(p_name, 64)
    OR p_kind IS NULL OR p_kind NOT IN ('LOCAL', 'S3', 'SFTP', 'WEBDAV', 'BACKUP_NODE')
    OR p_base_path IS NULL
    OR octet_length(p_base_path) NOT BETWEEN 1 AND 512
    OR p_base_path LIKE '/%'
    OR p_base_path LIKE '%/'
    OR p_base_path ~ '(^|/)\.\.?(/|$)'
    OR p_base_path ~ '[[:cntrl:]]'
    OR p_enabled IS NULL
    OR p_created_at_ms IS NULL OR p_created_at_ms < 0
    OR (
      p_kind = 'LOCAL'
      AND (p_endpoint IS NOT NULL OR p_credential_ref IS NOT NULL)
    )
    OR (
      p_kind NOT IN ('LOCAL','BACKUP_NODE')
      AND (
        p_endpoint IS NULL
        OR octet_length(p_endpoint) NOT BETWEEN 1 AND 512
        OR p_endpoint ~ '[[:cntrl:]]'
        OR NOT audit.is_safe_token(p_credential_ref, 128)
      )
    )
  THEN
    RAISE EXCEPTION 'invalid_storage_target' USING ERRCODE = '22023';
  END IF;

  -- 类型和物理位置不能在删除任务运行期间被重新指向另一个存储库。
  IF p_kind='BACKUP_NODE' AND (p_endpoint IS NULL OR NOT audit.is_safe_token(p_endpoint,64)
       OR p_credential_ref IS NOT NULL OR p_enabled OR NOT audit.is_safe_token(p_base_path,64))
     OR p_kind='LOCAL' AND NOT p_enabled THEN
    RAISE EXCEPTION 'invalid_storage_target' USING ERRCODE='22023';
  END IF;
  INSERT INTO data.storage_targets (
    name, kind, endpoint, base_path, credential_ref, enabled, created_at_ms, scoped_directory
  ) VALUES (
    p_name, p_kind, p_endpoint, p_base_path, p_credential_ref, p_enabled, p_created_at_ms, TRUE
  )
  ON CONFLICT (name) DO UPDATE SET
    kind = EXCLUDED.kind,
    endpoint = EXCLUDED.endpoint,
    base_path = EXCLUDED.base_path,
    credential_ref = EXCLUDED.credential_ref,
    enabled = EXCLUDED.enabled
  WHERE data.storage_targets.kind=EXCLUDED.kind AND data.storage_targets.endpoint IS NOT DISTINCT FROM EXCLUDED.endpoint
    AND data.storage_targets.base_path=EXCLUDED.base_path AND (EXCLUDED.enabled OR NOT EXISTS (
      SELECT FROM data.storage_policy_targets WHERE target_name=p_name AND required));
  IF NOT FOUND THEN RAISE EXCEPTION 'immutable_storage_target' USING ERRCODE='22023'; END IF;
END;
$$;

CREATE OR REPLACE FUNCTION api.upsert_storage_policy(
  p_name TEXT,
  p_namespace TEXT,
  p_retention_days INT,
  p_max_retries INT,
  p_retry_base_seconds INT,
  p_target_names VARCHAR(64)[],
  p_required BOOLEAN[],
  p_priorities INT[],
  p_created_at_ms BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_target_count INT := cardinality(p_target_names);
BEGIN
  IF NOT audit.is_safe_token(p_name, 64)
    OR NOT audit.is_safe_token(p_namespace, 64)
    OR p_retention_days IS NOT NULL AND p_retention_days NOT BETWEEN 1 AND 36500
    OR (p_retention_days IS NOT NULL AND p_namespace NOT IN ('export',
      'recording_raw', 'recording_context', 'recording_preview', 'recording_export',
      'recording_checkpoint', 'audit_command', 'audit_clipboard', 'audit_file_metadata'))
    OR p_max_retries IS NULL
    OR p_max_retries NOT BETWEEN 0 AND 32
    OR p_retry_base_seconds IS NULL
    OR p_retry_base_seconds NOT BETWEEN 1 AND 3600
    OR p_target_names IS NULL
    OR p_required IS NULL
    OR p_priorities IS NULL
    OR v_target_count NOT BETWEEN 1 AND 32
    OR cardinality(p_required) <> v_target_count
    OR cardinality(p_priorities) <> v_target_count
    OR p_created_at_ms IS NULL OR p_created_at_ms < 0
    OR NOT (TRUE = ANY(p_required))
    OR EXISTS (
      SELECT 1
      FROM unnest(p_target_names, p_required, p_priorities)
        AS target(target_name, required, priority)
      WHERE NOT audit.is_safe_token(target.target_name, 64)
        OR target.required IS NULL
        OR target.priority NOT BETWEEN 0 AND 1000
    )
    OR (
      SELECT count(DISTINCT target_name)
      FROM unnest(p_target_names) AS target_name
    ) <> v_target_count
  THEN
    RAISE EXCEPTION 'invalid_storage_policy' USING ERRCODE = '22023';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM data.storage_namespaces WHERE name = p_namespace
  ) OR (
    SELECT count(*)
    FROM data.storage_targets
    WHERE name = ANY(p_target_names)
  ) <> v_target_count
  THEN
    RAISE EXCEPTION 'unknown_storage_policy_reference' USING ERRCODE = '23503';
  END IF;

  INSERT INTO data.storage_policies (
    name, namespace, retention_days, max_retries, retry_base_seconds, created_at_ms
  ) VALUES (
    p_name, p_namespace, p_retention_days, p_max_retries, p_retry_base_seconds,
    p_created_at_ms
  )
  ON CONFLICT (name) DO UPDATE SET
    namespace = EXCLUDED.namespace,
    retention_days = EXCLUDED.retention_days,
    max_retries = EXCLUDED.max_retries,
    retry_base_seconds = EXCLUDED.retry_base_seconds WHERE data.storage_policies.namespace=EXCLUDED.namespace;
  IF NOT FOUND OR NOT ('local-encrypted'=ANY(p_target_names)) OR EXISTS (
    SELECT FROM unnest(p_target_names,p_required) AS s(name,required) JOIN data.storage_targets t USING(name)
    WHERE (t.kind='LOCAL' AND NOT s.required) OR (s.required AND NOT t.enabled) OR t.kind='BACKUP_NODE'
  ) OR EXISTS (SELECT FROM data.storage_policy_targets s JOIN data.storage_targets t ON t.name=s.target_name
      WHERE s.policy_name=p_name AND t.kind='LOCAL' AND NOT (s.target_name=ANY(p_target_names))) THEN
    RAISE EXCEPTION 'protected_policy_target' USING ERRCODE='22023';
  END IF;

  -- 上下文位于权威 raw 首帧，两者必须同寿命；调整任意默认策略同步另一侧。
  IF p_name IN ('recording_raw-default','recording_context-default') THEN
    UPDATE data.storage_policies SET retention_days=p_retention_days
      WHERE name=CASE WHEN p_name='recording_raw-default' THEN 'recording_context-default' ELSE 'recording_raw-default' END;
  END IF;

  DELETE FROM data.storage_policy_targets WHERE policy_name = p_name;
  INSERT INTO data.storage_policy_targets (policy_name, target_name, required, priority)
  SELECT p_name, target_name, required, priority
  FROM unnest(p_target_names, p_required, p_priorities)
    AS target(target_name, required, priority);
END;
$$;

CREATE OR REPLACE FUNCTION api.start_storage_operation(
  p_operation_id UUID,
  p_namespace TEXT,
  p_policy_name TEXT,
  p_capability_hash TEXT,
  p_expires_at_ms BIGINT,
  p_max_bytes BIGINT,
  p_created_at_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_operation_id IS NULL
    OR NOT audit.is_safe_token(p_namespace, 64)
    OR NOT audit.is_safe_token(p_policy_name, 64)
    OR p_capability_hash IS NULL
    OR p_capability_hash !~ '^[0-9a-f]{64}$'
    OR p_created_at_ms IS NULL OR p_created_at_ms < 0
    OR p_expires_at_ms IS NULL
    OR p_expires_at_ms <= p_created_at_ms
    OR p_expires_at_ms - p_created_at_ms > 86400000
    OR p_max_bytes IS NULL
    OR p_max_bytes <= 0
  THEN
    RAISE EXCEPTION 'invalid_storage_operation' USING ERRCODE = '22023';
  END IF;

  INSERT INTO data.storage_operations (
    operation_id, namespace, policy_name, capability_hash, expires_at_ms,
    max_bytes, created_at_ms, state
  )
  SELECT p_operation_id, namespace.name, policy.name, p_capability_hash,
    p_expires_at_ms, p_max_bytes, p_created_at_ms, 'OPEN'
  FROM data.storage_namespaces AS namespace
  INNER JOIN data.storage_policies AS policy ON policy.namespace = namespace.name
  WHERE namespace.name = p_namespace AND policy.name = p_policy_name;

  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;

  INSERT INTO data.storage_objects (
    operation_id, namespace, policy_name, state, created_at_ms
  ) VALUES (
    p_operation_id, p_namespace, p_policy_name, 'WRITING', p_created_at_ms
  );
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.append_storage_chunk(
  p_capability_hash TEXT,
  p_sequence BIGINT,
  p_plaintext_size BIGINT,
  p_encrypted_size BIGINT,
  p_ciphertext_sha256 TEXT,
  p_object_path TEXT,
  p_created_at_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_operation_id UUID;
BEGIN
  IF p_capability_hash IS NULL
    OR p_capability_hash !~ '^[0-9a-f]{64}$'
    OR p_sequence IS NULL OR p_sequence < 0
    OR p_plaintext_size IS NULL
    OR p_plaintext_size <= 0
    OR p_encrypted_size IS NULL
    OR p_encrypted_size <= 0
    OR p_ciphertext_sha256 IS NULL
    OR p_ciphertext_sha256 !~ '^[0-9a-f]{64}$'
    OR p_object_path IS NULL
    OR octet_length(p_object_path) NOT BETWEEN 1 AND 512
    OR p_created_at_ms IS NULL OR p_created_at_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_storage_chunk' USING ERRCODE = '22023';
  END IF;

  SELECT operation_id
  INTO v_operation_id
  FROM data.storage_operations
  WHERE capability_hash = p_capability_hash
    AND state = 'OPEN'
    AND expires_at_ms >= p_created_at_ms
    AND expected_sequence = p_sequence
    AND accepted_bytes + p_plaintext_size <= max_bytes
  FOR UPDATE;

  IF v_operation_id IS NULL THEN
    RETURN FALSE;
  END IF;
  IF p_object_path <> format('%s/%s.chunk', v_operation_id, lpad(p_sequence::TEXT, 20, '0')) THEN
    RAISE EXCEPTION 'invalid_storage_chunk_path' USING ERRCODE = '22023';
  END IF;

  INSERT INTO data.storage_chunks (
    operation_id, sequence, encrypted_size, ciphertext_sha256, object_path, created_at_ms
  ) VALUES (
    v_operation_id, p_sequence, p_encrypted_size, p_ciphertext_sha256,
    p_object_path, p_created_at_ms
  );
  UPDATE data.storage_operations
  SET accepted_bytes = accepted_bytes + p_plaintext_size,
      expected_sequence = expected_sequence + 1
  WHERE operation_id = v_operation_id;
  UPDATE data.storage_objects
  SET ciphertext_bytes = ciphertext_bytes + p_encrypted_size
  WHERE operation_id = v_operation_id AND state = 'WRITING';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'invalid_storage_object_state' USING ERRCODE = '55000';
  END IF;
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.finish_storage_operation(
  p_capability_hash TEXT,
  p_state TEXT,
  p_ciphertext_sha256 TEXT,
  p_ciphertext_bytes BIGINT,
  p_finished_at_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_operation data.storage_operations%ROWTYPE;
  v_chunk_count BIGINT;
  v_chunk_bytes BIGINT;
  v_max_sequence BIGINT;
BEGIN
  IF p_capability_hash IS NULL
    OR p_capability_hash !~ '^[0-9a-f]{64}$'
    OR p_state IS NULL OR p_state NOT IN ('COMPLETED', 'FAILED', 'ABORTED')
    OR p_finished_at_ms IS NULL
    OR p_finished_at_ms < 0
    OR (
      p_state = 'COMPLETED'
      AND (
        p_ciphertext_sha256 IS NULL
        OR p_ciphertext_sha256 !~ '^[0-9a-f]{64}$'
        OR p_ciphertext_bytes IS NULL
        OR p_ciphertext_bytes < 0
      )
    )
    OR (p_state <> 'COMPLETED' AND (p_ciphertext_sha256 IS NOT NULL OR p_ciphertext_bytes IS NOT NULL))
  THEN
    RAISE EXCEPTION 'invalid_storage_finish' USING ERRCODE = '22023';
  END IF;

  SELECT * INTO v_operation
  FROM data.storage_operations
  WHERE capability_hash = p_capability_hash
  FOR UPDATE;
  IF NOT FOUND
    OR v_operation.state <> 'OPEN'
    OR v_operation.expires_at_ms < p_finished_at_ms
  THEN
    RETURN FALSE;
  END IF;

  IF p_state = 'COMPLETED' THEN
    SELECT count(*), COALESCE(sum(encrypted_size), 0), COALESCE(max(sequence), -1)
    INTO v_chunk_count, v_chunk_bytes, v_max_sequence
    FROM data.storage_chunks
    WHERE operation_id = v_operation.operation_id;
    IF v_chunk_count <> v_operation.expected_sequence
      OR (v_chunk_count > 0 AND v_max_sequence <> v_chunk_count - 1)
      OR v_chunk_bytes <> p_ciphertext_bytes
    THEN
      RAISE EXCEPTION 'storage_chunk_sequence_mismatch' USING ERRCODE = '22000';
    END IF;
  END IF;

  UPDATE data.storage_operations
  SET state = p_state, finished_at_ms = p_finished_at_ms
  WHERE operation_id = v_operation.operation_id;
  UPDATE data.storage_objects
  SET state = CASE WHEN p_state = 'COMPLETED' THEN 'PENDING_REPLICATION' ELSE 'FAILED' END,
      ciphertext_bytes = CASE WHEN p_state = 'COMPLETED' THEN p_ciphertext_bytes ELSE ciphertext_bytes END,
      ciphertext_sha256 = CASE WHEN p_state = 'COMPLETED' THEN p_ciphertext_sha256 ELSE ciphertext_sha256 END,
      completed_at_ms = CASE WHEN p_state = 'COMPLETED' THEN p_finished_at_ms ELSE completed_at_ms END,
      retention_expires_at_ms = CASE WHEN retention_expires_at_ms IS NOT NULL THEN retention_expires_at_ms
        WHEN p_state = 'COMPLETED' AND namespace IN ('export',
          'recording_raw', 'recording_context', 'recording_preview', 'recording_export',
          'recording_checkpoint', 'audit_command', 'audit_clipboard', 'audit_file_metadata') THEN
          p_finished_at_ms + (SELECT retention_days::BIGINT * 86400000
            FROM data.storage_policies WHERE name = v_operation.policy_name)
        ELSE NULL
      END
  WHERE operation_id = v_operation.operation_id AND state = 'WRITING';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'invalid_storage_object_state' USING ERRCODE = '55000';
  END IF;
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.upsert_storage_replica(
  p_operation_id UUID,
  p_target_name TEXT,
  p_state TEXT,
  p_ciphertext_bytes BIGINT,
  p_ciphertext_sha256 TEXT,
  p_updated_at_ms BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_operation_id IS NULL
    OR NOT audit.is_safe_token(p_target_name, 64)
    OR p_state IS NULL OR p_state NOT IN ('PENDING', 'ACTIVE', 'FAILED', 'DELETING', 'DELETED')
    OR p_ciphertext_bytes IS NULL
    OR p_ciphertext_bytes < 0
    OR p_ciphertext_sha256 IS NULL
    OR p_ciphertext_sha256 !~ '^[0-9a-f]{64}$'
    OR p_updated_at_ms IS NULL
    OR p_updated_at_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_storage_replica' USING ERRCODE = '22023';
  END IF;
  INSERT INTO data.storage_replicas (
    operation_id, target_name, state, ciphertext_bytes, ciphertext_sha256, updated_at_ms
  ) VALUES (
    p_operation_id, p_target_name, p_state, p_ciphertext_bytes,
    p_ciphertext_sha256, p_updated_at_ms
  )
  ON CONFLICT (operation_id, target_name) DO UPDATE SET
    state = EXCLUDED.state,
    ciphertext_bytes = EXCLUDED.ciphertext_bytes,
    ciphertext_sha256 = EXCLUDED.ciphertext_sha256,
    updated_at_ms = EXCLUDED.updated_at_ms;
END;
$$;

CREATE OR REPLACE FUNCTION api.enqueue_storage_replication_job(
  p_job_id UUID,
  p_operation_id UUID,
  p_target_name TEXT,
  p_action TEXT,
  p_max_retries INT,
  p_available_at_ms BIGINT,
  p_replace_existing BOOLEAN
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_job_id IS NULL
    OR p_operation_id IS NULL
    OR NOT audit.is_safe_token(p_target_name, 64)
    OR p_action IS NULL OR p_action NOT IN ('REPLICATE', 'DELETE', 'REPAIR')
    OR p_max_retries IS NULL
    OR p_max_retries NOT BETWEEN 0 AND 32
    OR p_available_at_ms IS NULL
    OR p_available_at_ms < 0
    OR p_replace_existing IS NULL
  THEN
    RAISE EXCEPTION 'invalid_storage_replication_job' USING ERRCODE = '22023';
  END IF;

  INSERT INTO data.storage_replication_jobs (
    job_id, operation_id, target_name, action, state, max_retries,
    available_at_ms, created_at_ms, updated_at_ms
  ) VALUES (
    p_job_id, p_operation_id, p_target_name, p_action, 'PENDING', p_max_retries,
    p_available_at_ms, p_available_at_ms, p_available_at_ms
  )
  ON CONFLICT (operation_id, target_name, action) DO UPDATE SET
    state = CASE WHEN p_replace_existing THEN 'PENDING' ELSE data.storage_replication_jobs.state END,
    available_at_ms = CASE
      WHEN p_replace_existing THEN EXCLUDED.available_at_ms
      ELSE data.storage_replication_jobs.available_at_ms
    END,
    updated_at_ms = CASE
      WHEN p_replace_existing THEN EXCLUDED.updated_at_ms
      ELSE data.storage_replication_jobs.updated_at_ms
    END;
END;
$$;

CREATE OR REPLACE FUNCTION api.complete_storage_without_remote(
  p_operation_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'invalid_storage_operation_id' USING ERRCODE = '22023';
  END IF;
  UPDATE data.storage_objects
  SET state = 'COMPLETED'
  WHERE operation_id = p_operation_id AND state = 'PENDING_REPLICATION';
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.grant_storage_read_capability(
  p_capability_hash TEXT,
  p_operation_id UUID,
  p_expires_at_ms BIGINT,
  p_created_at_ms BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_capability_hash IS NULL
    OR p_capability_hash !~ '^[0-9a-f]{64}$'
    OR p_operation_id IS NULL
    OR p_created_at_ms IS NULL
    OR p_created_at_ms < 0
    OR p_expires_at_ms IS NULL
    OR p_expires_at_ms <= p_created_at_ms
    OR p_expires_at_ms - p_created_at_ms > 86400000
  THEN
    RAISE EXCEPTION 'invalid_storage_read_capability' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.storage_read_capabilities WHERE expires_at_ms <= p_created_at_ms;
  INSERT INTO data.storage_read_capabilities (
    capability_hash, operation_id, expires_at_ms, created_at_ms
  ) VALUES (
    p_capability_hash, p_operation_id, p_expires_at_ms, p_created_at_ms
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.tombstone_storage_operation(
  p_operation_id UUID,
  p_deleted_at_ms BIGINT,
  p_reason TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_state TEXT;
  v_operation data.storage_operations%ROWTYPE;
  v_target RECORD;
BEGIN
  IF p_operation_id IS NULL OR p_deleted_at_ms IS NULL OR p_deleted_at_ms < 0
    OR p_reason IS NULL OR p_reason NOT IN ('REQUESTED', 'RETENTION', 'REPAIR') THEN
    RAISE EXCEPTION 'invalid_storage_delete' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_operation
  FROM data.storage_operations
  WHERE operation_id = p_operation_id
  FOR UPDATE;
  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;
  v_state := v_operation.state;
  IF v_state = 'DELETED' THEN
    RETURN TRUE;
  END IF;
  IF p_reason = 'RETENTION' AND NOT EXISTS (
    SELECT 1 FROM data.storage_objects
    WHERE operation_id = p_operation_id AND namespace IN ('export',
      'recording_raw', 'recording_context', 'recording_preview', 'recording_export',
      'recording_checkpoint', 'audit_command', 'audit_clipboard', 'audit_file_metadata')
      AND state IN ('COMPLETED', 'PENDING_REPLICATION') AND retention_expires_at_ms <= p_deleted_at_ms
  ) THEN
    RETURN FALSE;
  END IF;
  IF p_reason = 'REPAIR' AND NOT (
    v_state IN ('FAILED', 'ABORTED')
    OR (v_state = 'OPEN' AND v_operation.expires_at_ms <= p_deleted_at_ms)
  ) THEN
    RETURN FALSE;
  END IF;
  IF v_state = 'OPEN' AND p_reason <> 'REPAIR' THEN
    RAISE EXCEPTION 'storage_operation_open' USING ERRCODE = '55000';
  END IF;

  INSERT INTO data.storage_tombstones (operation_id, deleted_at_ms, reason)
  VALUES (p_operation_id, p_deleted_at_ms, p_reason)
  ON CONFLICT (operation_id) DO NOTHING;
  UPDATE data.storage_operations
  SET state = 'DELETED', finished_at_ms = COALESCE(finished_at_ms, p_deleted_at_ms)
  WHERE operation_id = p_operation_id;
  UPDATE data.storage_objects
  SET state = 'DELETED', deleted_at_ms = p_deleted_at_ms
  WHERE operation_id = p_operation_id;
  UPDATE data.storage_replicas AS replica
  SET state = 'DELETING',
      updated_at_ms = p_deleted_at_ms
  FROM data.storage_targets AS target
  WHERE replica.operation_id = p_operation_id
    AND target.name = replica.target_name
    AND replica.state <> 'DELETED';
  UPDATE data.storage_replication_jobs
  SET state = 'CANCELLED', lease_expires_at_ms = NULL, updated_at_ms = p_deleted_at_ms
  WHERE operation_id = p_operation_id
    AND action IN ('REPLICATE', 'REPAIR')
    AND state IN ('PENDING', 'RETRY', 'RUNNING');
  DELETE FROM data.storage_read_capabilities WHERE operation_id = p_operation_id;
  -- 本地目标也入队，进程崩溃或文件删除失败不能丢失重试意图。
  FOR v_target IN
    SELECT target.name FROM data.storage_targets AS target
    WHERE target.kind = 'LOCAL' OR EXISTS (
      SELECT 1 FROM data.storage_replicas AS replica
      WHERE replica.operation_id = p_operation_id AND replica.target_name = target.name
    ) OR EXISTS (
      SELECT 1 FROM data.storage_replication_jobs AS job
      WHERE job.operation_id = p_operation_id AND job.target_name = target.name
    )
  LOOP
    PERFORM api.enqueue_storage_replication_job(
      gen_random_uuid(), p_operation_id, v_target.name, 'DELETE',
      (SELECT max_retries FROM data.storage_policies WHERE name = v_operation.policy_name),
      p_deleted_at_ms, FALSE
    );
  END LOOP;
  PERFORM audit.append_audit_event(
    gen_random_uuid(), 'storage.object.deleted', 'storage_object', p_operation_id::TEXT,
    jsonb_build_object('reason', p_reason, 'policy', v_operation.policy_name, 'result', 'delete_queued'),
    p_deleted_at_ms
  );
  RETURN TRUE;
END;
$$;

-- 保留旧函数签名，外部显式删除与系统清理共用一个状态机。
CREATE OR REPLACE FUNCTION api.delete_storage_operation(p_operation_id UUID, p_deleted_at_ms BIGINT)
RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$ SELECT api.tombstone_storage_operation(p_operation_id, p_deleted_at_ms, 'REQUESTED'); $$;

-- 运行角色无表 UPDATE 权限；行锁只在安全定义函数内取得，并持续到调用方事务结束。
CREATE OR REPLACE FUNCTION api.lock_storage_operation(p_key TEXT, p_by_capability BOOLEAN)
RETURNS SETOF data.storage_operations
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
  SELECT * FROM data.storage_operations
  WHERE (p_by_capability AND capability_hash = p_key)
    OR (NOT p_by_capability AND operation_id::TEXT = p_key)
  FOR UPDATE;
$$;

CREATE OR REPLACE FUNCTION api.cleanup_storage_operations(p_now_ms BIGINT, p_batch INT)
RETURNS TABLE(operation_id UUID, capability_hash CHAR(64), reason TEXT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_row RECORD;
  v_reason TEXT;
BEGIN
  IF p_now_ms IS NULL OR p_now_ms < 0 OR p_batch IS NULL OR p_batch NOT BETWEEN 1 AND 64 THEN
    RAISE EXCEPTION 'invalid_storage_cleanup' USING ERRCODE = '22023';
  END IF;
  DELETE FROM data.storage_read_capabilities WHERE expires_at_ms <= p_now_ms;
  FOR v_row IN
    SELECT operation.*, object.retention_expires_at_ms
    FROM data.storage_operations AS operation
    JOIN data.storage_objects AS object ON object.operation_id = operation.operation_id
    WHERE ((operation.state = 'OPEN' AND operation.expires_at_ms <= p_now_ms)
      OR operation.state IN ('ABORTED', 'FAILED')
      OR (object.state IN ('COMPLETED', 'PENDING_REPLICATION') AND object.namespace IN ('export',
          'recording_raw', 'recording_context', 'recording_preview', 'recording_export',
          'recording_checkpoint', 'audit_command', 'audit_clipboard', 'audit_file_metadata')
        AND object.retention_expires_at_ms <= p_now_ms))
      AND NOT EXISTS (
        SELECT 1
        FROM data.storage_tombstones AS tombstone
        WHERE tombstone.operation_id = operation.operation_id
      )
    ORDER BY operation.created_at_ms
    LIMIT p_batch
    FOR UPDATE OF operation SKIP LOCKED
  LOOP
    v_reason := CASE WHEN v_row.state IN ('OPEN', 'ABORTED', 'FAILED') THEN 'REPAIR' ELSE 'RETENTION' END;
    IF api.tombstone_storage_operation(v_row.operation_id, p_now_ms, v_reason) THEN
      operation_id := v_row.operation_id;
      capability_hash := v_row.capability_hash;
      reason := v_reason;
      RETURN NEXT;
    END IF;
  END LOOP;
  -- 删除耗尽普通重试预算仍保持墓碑，并由清理周期重新排队，绝不恢复可写状态。
  UPDATE data.storage_replication_jobs AS job
  SET state = 'RETRY', attempts = 0, available_at_ms = p_now_ms,
      lease_expires_at_ms = NULL, updated_at_ms = p_now_ms
  WHERE job.job_id IN (
    SELECT failed.job_id FROM data.storage_replication_jobs AS failed
    WHERE failed.action = 'DELETE' AND failed.state = 'FAILED'
      AND failed.updated_at_ms < p_now_ms - 60000
    ORDER BY failed.updated_at_ms LIMIT p_batch FOR UPDATE SKIP LOCKED
  );
END;
$$;

CREATE OR REPLACE FUNCTION api.claim_storage_replication_job(
  p_now_ms BIGINT,
  p_lease_expires_at_ms BIGINT
)
RETURNS TABLE (
  job_id UUID,
  operation_id UUID,
  target_name VARCHAR(64),
  target_kind VARCHAR(16),
  action VARCHAR(16),
  attempts INT,
  max_retries INT,
  retry_base_seconds INT,
  object_digest CHAR(64),
  target_endpoint VARCHAR(512),
  target_base_path VARCHAR(512),
  credential_ref VARCHAR(128)
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_now_ms IS NULL
    OR p_now_ms < 0
    OR p_lease_expires_at_ms IS NULL
    OR p_lease_expires_at_ms <= p_now_ms
    OR p_lease_expires_at_ms - p_now_ms > 3600000
  THEN
    RAISE EXCEPTION 'invalid_storage_job_claim' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  WITH candidate AS (
    SELECT job.job_id
    FROM data.storage_replication_jobs AS job
    WHERE (
      (job.state IN ('PENDING', 'RETRY') AND job.available_at_ms <= p_now_ms)
      OR (job.state = 'RUNNING' AND job.lease_expires_at_ms < p_now_ms)
    )
    AND (
      job.action = 'DELETE'
      OR (NOT EXISTS (SELECT FROM data.storage_replicas r WHERE r.operation_id=job.operation_id AND r.target_name=job.target_name AND r.format_requested) AND NOT EXISTS (
        SELECT 1 FROM data.storage_tombstones AS tombstone WHERE tombstone.operation_id = job.operation_id
      ))
    )
    ORDER BY job.available_at_ms, job.created_at_ms
    LIMIT 1
    FOR UPDATE SKIP LOCKED
  )
  UPDATE data.storage_replication_jobs AS job
  SET state = 'RUNNING',
      attempts = job.attempts + 1,
      lease_expires_at_ms = p_lease_expires_at_ms,
      updated_at_ms = p_now_ms
  FROM candidate
  WHERE job.job_id = candidate.job_id
  RETURNING job.job_id, job.operation_id, job.target_name,
    COALESCE((SELECT target.kind FROM data.storage_targets AS target WHERE target.name = job.target_name), 'UNKNOWN'),
    job.action, job.attempts, job.max_retries,
    COALESCE((
      SELECT policy.retry_base_seconds
      FROM data.storage_objects AS object
      INNER JOIN data.storage_policies AS policy ON policy.name = object.policy_name
      WHERE object.operation_id = job.operation_id
    ), 30),
    (SELECT object.ciphertext_sha256 FROM data.storage_objects AS object WHERE object.operation_id = job.operation_id),
    (SELECT target.endpoint FROM data.storage_targets AS target WHERE target.name = job.target_name),
    COALESCE((SELECT CASE WHEN target.scoped_directory AND target.kind IN ('S3','SFTP','WEBDAV') THEN target.base_path || '/' || target.name ELSE target.base_path END FROM data.storage_targets AS target WHERE target.name = job.target_name), '')::varchar(512),
    (SELECT target.credential_ref FROM data.storage_targets AS target WHERE target.name = job.target_name);
END;
$$;

CREATE OR REPLACE FUNCTION api.complete_storage_replication_job(
  p_job_id UUID,
  p_operation_id UUID,
  p_target_name TEXT,
  p_action TEXT,
  p_attempts INT,
  p_now_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_tombstoned BOOLEAN;
  v_missing_required BOOLEAN;
BEGIN
  IF p_job_id IS NULL
    OR p_operation_id IS NULL
    OR NOT audit.is_safe_token(p_target_name, 64)
    OR p_action IS NULL OR p_action NOT IN ('REPLICATE', 'DELETE', 'REPAIR')
    OR p_attempts IS NULL OR p_attempts NOT BETWEEN 1 AND 1024
    OR p_now_ms IS NULL
    OR p_now_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_storage_job_completion' USING ERRCODE = '22023';
  END IF;
  -- 与墓碑状态转换共用对象行锁，避免先检查无墓碑、后被删除的竞态。
  PERFORM 1 FROM data.storage_operations WHERE operation_id = p_operation_id FOR UPDATE;
  SELECT EXISTS (
    SELECT 1 FROM data.storage_tombstones WHERE operation_id = p_operation_id
  ) OR EXISTS (SELECT FROM data.storage_replicas WHERE operation_id=p_operation_id AND target_name=p_target_name AND format_requested) INTO v_tombstoned;
  IF v_tombstoned AND p_action <> 'DELETE' THEN
    UPDATE data.storage_replication_jobs
    SET state = 'CANCELLED', lease_expires_at_ms = NULL, updated_at_ms = p_now_ms
    WHERE job_id = p_job_id
      AND operation_id = p_operation_id
      AND target_name = p_target_name
      AND action = p_action
      AND attempts = p_attempts
      AND state IN ('RUNNING', 'CANCELLED');
    IF NOT FOUND THEN
      RETURN FALSE;
    END IF;
    -- 任务可能早已被墓碑取消，但其网络 PUT 仍在执行；结束后必须重新安排删除。
    PERFORM api.enqueue_storage_replication_job(
      gen_random_uuid(), p_operation_id, p_target_name, 'DELETE',
      (SELECT max_retries FROM data.storage_policies WHERE name =
        (SELECT policy_name FROM data.storage_operations WHERE operation_id = p_operation_id)),
      p_now_ms, TRUE
    );
    UPDATE data.storage_replicas
    SET state = 'DELETING', updated_at_ms = p_now_ms
    WHERE operation_id = p_operation_id
      AND target_name = p_target_name
      AND state <> 'DELETED';
    RETURN TRUE;
  END IF;

  UPDATE data.storage_replication_jobs
  SET state = 'COMPLETED', lease_expires_at_ms = NULL,
      last_error_code = NULL, updated_at_ms = p_now_ms
  WHERE job_id = p_job_id
    AND operation_id = p_operation_id
    AND target_name = p_target_name
    AND action = p_action
    AND attempts = p_attempts
    AND state = 'RUNNING';
  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;
  UPDATE data.storage_replicas
  SET state = CASE WHEN p_action = 'DELETE' THEN 'DELETED' ELSE 'ACTIVE' END,
      last_error_code = NULL,
      updated_at_ms = p_now_ms
  WHERE operation_id = p_operation_id AND target_name = p_target_name;

  -- 保留分块清单供远端删除重试及迟到 PUT 补偿；本地删除不能先移除远端寻址信息。

  IF p_action <> 'DELETE' THEN
    SELECT EXISTS (
      SELECT 1
      FROM data.storage_objects AS object
      INNER JOIN data.storage_policy_targets AS selection
        ON selection.policy_name = object.policy_name
      LEFT JOIN data.storage_replicas AS replica
        ON replica.operation_id = object.operation_id
       AND replica.target_name = selection.target_name
      WHERE object.operation_id = p_operation_id
        AND selection.required
        AND COALESCE(replica.state, 'PENDING') <> 'ACTIVE'
    ) INTO v_missing_required;
    UPDATE data.storage_objects
    SET state = CASE WHEN v_missing_required THEN 'PENDING_REPLICATION' ELSE 'COMPLETED' END
    WHERE operation_id = p_operation_id
      AND state IN ('PENDING_REPLICATION', 'COMPLETED');
  END IF;
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.fail_storage_replication_job(
  p_job_id UUID,
  p_operation_id UUID,
  p_target_name TEXT,
  p_error_code TEXT,
  p_available_at_ms BIGINT,
  p_terminal BOOLEAN,
  p_attempts INT,
  p_now_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
DECLARE
  v_required BOOLEAN;
BEGIN
  IF p_job_id IS NULL
    OR p_operation_id IS NULL
    OR NOT audit.is_safe_token(p_target_name, 64)
    OR NOT audit.is_safe_token(p_error_code, 64)
    OR p_available_at_ms IS NULL
    OR p_available_at_ms < 0
    OR p_terminal IS NULL
    OR p_attempts IS NULL OR p_attempts NOT BETWEEN 1 AND 1024
    OR p_now_ms IS NULL
    OR p_now_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_storage_job_failure' USING ERRCODE = '22023';
  END IF;
  PERFORM 1 FROM data.storage_operations WHERE operation_id = p_operation_id FOR UPDATE;
  IF (EXISTS (SELECT FROM data.storage_tombstones WHERE operation_id=p_operation_id) OR EXISTS (SELECT FROM data.storage_replicas WHERE operation_id=p_operation_id AND target_name=p_target_name AND format_requested)) AND EXISTS (
    SELECT 1 FROM data.storage_replication_jobs
    WHERE job_id = p_job_id AND operation_id = p_operation_id
      AND target_name = p_target_name AND action <> 'DELETE'
  ) THEN
    -- 超时也可能已写入远端；失败的迟到复制同样需要补偿删除。
    UPDATE data.storage_replication_jobs
    SET state = 'CANCELLED', lease_expires_at_ms = NULL, updated_at_ms = p_now_ms
    WHERE job_id = p_job_id
      AND operation_id = p_operation_id
      AND target_name = p_target_name
      AND attempts = p_attempts
      AND state IN ('RUNNING', 'CANCELLED');
    IF NOT FOUND THEN
      RETURN FALSE;
    END IF;
    PERFORM api.enqueue_storage_replication_job(
      gen_random_uuid(), p_operation_id, p_target_name, 'DELETE',
      (SELECT max_retries FROM data.storage_policies WHERE name =
        (SELECT policy_name FROM data.storage_operations WHERE operation_id = p_operation_id)),
      p_now_ms, TRUE
    );
    UPDATE data.storage_replicas
    SET state = 'DELETING', updated_at_ms = p_now_ms
    WHERE operation_id = p_operation_id AND target_name = p_target_name
      AND state <> 'DELETED';
    RETURN TRUE;
  END IF;
  UPDATE data.storage_replication_jobs
  SET state = CASE WHEN p_terminal THEN 'FAILED' ELSE 'RETRY' END,
      available_at_ms = p_available_at_ms,
      lease_expires_at_ms = NULL,
      last_error_code = p_error_code,
      updated_at_ms = p_now_ms
  WHERE job_id = p_job_id
    AND operation_id = p_operation_id
    AND target_name = p_target_name
    AND attempts = p_attempts
    AND state = 'RUNNING';
  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;
  IF p_terminal THEN
    UPDATE data.storage_replicas
    SET state = 'FAILED',
        attempts = attempts + 1,
        last_error_code = p_error_code,
        updated_at_ms = p_now_ms
    WHERE operation_id = p_operation_id AND target_name = p_target_name;
    SELECT COALESCE(selection.required, FALSE)
    INTO v_required
    FROM data.storage_objects AS object
    INNER JOIN data.storage_policy_targets AS selection
      ON selection.policy_name = object.policy_name
    WHERE object.operation_id = p_operation_id
      AND selection.target_name = p_target_name;
    IF v_required AND NOT EXISTS (SELECT FROM data.storage_replication_jobs WHERE job_id=p_job_id AND action='DELETE') THEN
      UPDATE data.storage_objects
      SET state = 'FAILED'
      WHERE operation_id = p_operation_id AND state <> 'DELETED';
    END IF;
  END IF;
  RETURN TRUE;
END;
$$;

-- 与 append/cleanup 使用相同的行锁，过期能力不可复活。
CREATE OR REPLACE FUNCTION api.renew_recording_operation(
  p_capability_hash TEXT, p_now_ms BIGINT, p_expires_at_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF p_capability_hash IS NULL OR p_capability_hash !~ '^[0-9a-f]{64}$'
    OR p_now_ms IS NULL OR p_now_ms < 0 OR p_expires_at_ms IS NULL
    OR p_expires_at_ms <= p_now_ms OR p_expires_at_ms - p_now_ms > 3600000
  THEN
    RAISE EXCEPTION 'invalid_recording_lease' USING ERRCODE = '22023';
  END IF;
  UPDATE data.storage_operations
  SET expires_at_ms = GREATEST(expires_at_ms, p_expires_at_ms)
  WHERE capability_hash = p_capability_hash AND namespace IN ('recording_raw', 'recording_context', 'recording_preview', 'recording_export', 'recording_checkpoint', 'audit_command', 'audit_clipboard', 'audit_file_metadata')
    AND state = 'OPEN' AND expires_at_ms >= p_now_ms;
  RETURN FOUND;
END;
$$;

-- 对快照中的封存副本排队，不扫描或清空整个远端目录。状态随删除回执更新。
CREATE OR REPLACE FUNCTION api.format_policy_replica(p_policy text,p_target text,p_now bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
DECLARE v_namespace text; v_retry int; v_op uuid; v_total bigint:=0;
BEGIN
  SELECT p.namespace,p.max_retries INTO v_namespace,v_retry FROM data.storage_policies p
    JOIN data.storage_policy_targets s ON s.policy_name=p.name JOIN data.storage_targets t ON t.name=s.target_name
    WHERE p.name=p_policy AND s.target_name=p_target AND t.kind<>'BACKUP_NODE' FOR UPDATE OF p;
  IF NOT FOUND OR v_namespace IN ('avatar','site_logo') OR p_policy IN ('avatar-default','site-logo-default') THEN
    RAISE EXCEPTION 'protected_replica' USING ERRCODE='22023';
  END IF;
  -- 旧配置可给同一远端目录起两个名字；无法隔离时拒绝物理删除。
  IF EXISTS (SELECT FROM data.storage_targets t JOIN data.storage_targets other
      ON other.kind=t.kind AND other.name<>t.name AND rtrim(other.endpoint,'/')=rtrim(t.endpoint,'/')
      AND other.base_path || CASE WHEN other.scoped_directory THEN '/'||other.name ELSE '' END
        = t.base_path || CASE WHEN t.scoped_directory THEN '/'||t.name ELSE '' END
      WHERE t.name=p_target AND t.kind IN ('S3','SFTP','WEBDAV')) THEN
    RAISE EXCEPTION 'shared_replica_directory' USING ERRCODE='22023';
  END IF;
  FOR v_op IN SELECT o.operation_id FROM data.storage_operations o JOIN data.storage_replicas r USING(operation_id)
    WHERE o.policy_name=p_policy AND o.namespace=v_namespace AND o.state='COMPLETED' AND r.target_name=p_target
      AND r.state NOT IN ('DELETED','DELETING') ORDER BY o.operation_id FOR UPDATE OF o,r LOOP
    IF EXISTS (SELECT FROM data.storage_replication_jobs j WHERE j.operation_id=v_op AND j.action<>'DELETE'
        AND (p_target='local-encrypted' OR j.target_name=p_target) AND j.state IN ('RUNNING','PENDING','RETRY')) THEN
      RAISE EXCEPTION 'replication_busy' USING ERRCODE='55006';
    END IF;
    UPDATE data.storage_replicas SET format_requested=TRUE,state='DELETING',updated_at_ms=p_now WHERE operation_id=v_op AND target_name=p_target;
    UPDATE data.storage_objects SET state='PENDING_REPLICATION' WHERE operation_id=v_op AND state='COMPLETED'
      AND EXISTS (SELECT FROM data.storage_policy_targets WHERE policy_name=p_policy AND target_name=p_target AND required);
    PERFORM api.enqueue_storage_replication_job(gen_random_uuid(),v_op,p_target,'DELETE',v_retry,p_now,true);
    v_total:=v_total+1;
  END LOOP;
  RETURN v_total;
END; $$;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;
