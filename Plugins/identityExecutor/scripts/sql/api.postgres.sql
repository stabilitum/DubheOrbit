-- IdentityExecutor 运行时接口。所有函数由 adms_auth_owner 拥有，调用方仅有 EXECUTE。

CREATE OR REPLACE FUNCTION auth_audit.is_session_digest(p_value TEXT)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
  SELECT p_value IS NOT NULL
    AND octet_length(p_value) = 43
    AND p_value ~ '^[A-Za-z0-9_-]{43}$'
$$;

CREATE OR REPLACE FUNCTION identity.register_request_nonce(p_nonce TEXT, p_expires_at BIGINT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
BEGIN
  IF NOT auth_audit.is_safe_token(p_nonce, 128) OR p_expires_at IS NULL OR p_expires_at < 0 THEN
    RAISE EXCEPTION 'invalid_nonce' USING ERRCODE = '22023';
  END IF;
  INSERT INTO auth.auth_request_nonce (nonce, expires_at)
  VALUES (p_nonce, p_expires_at)
  ON CONFLICT (nonce) DO NOTHING;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION identity.reserve_idempotent_request(
  p_request_id TEXT,
  p_action TEXT,
  p_request_hash BYTEA,
  p_now_ms BIGINT,
  p_expires_at BIGINT
)
RETURNS TABLE (accepted BOOLEAN, response_json JSONB)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
BEGIN
  IF NOT auth_audit.is_safe_token(p_request_id, 128)
    OR NOT auth_audit.is_safe_token(p_action, 64)
    OR p_request_hash IS NULL OR octet_length(p_request_hash) <> 32
    OR p_now_ms IS NULL OR p_now_ms < 0
    OR p_expires_at IS NULL OR p_expires_at <= p_now_ms
    OR p_expires_at - p_now_ms > 300000
  THEN
    RAISE EXCEPTION 'invalid_idempotency_reservation' USING ERRCODE = '22023';
  END IF;
  DELETE FROM auth.auth_request_idempotency
  WHERE request_id = p_request_id AND expires_at <= p_now_ms;
  INSERT INTO auth.auth_request_idempotency (
    request_id, action, request_hash, status, response_json, expires_at, created_at
  ) VALUES (
    p_request_id, p_action, p_request_hash, 'PROCESSING', NULL, p_expires_at, p_now_ms
  ) ON CONFLICT (request_id) DO NOTHING;
  IF FOUND THEN
    RETURN QUERY SELECT TRUE, NULL::JSONB;
    RETURN;
  END IF;
  RETURN QUERY
  SELECT FALSE, request.response_json
  FROM auth.auth_request_idempotency AS request
  WHERE request.request_id = p_request_id
    AND request.action = p_action
    AND request.request_hash = p_request_hash
    AND request.expires_at > p_now_ms;
END;
$$;

CREATE OR REPLACE FUNCTION identity.complete_idempotent_request(
  p_request_id TEXT,
  p_action TEXT,
  p_response JSONB,
  p_completed_at BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
BEGIN
  IF NOT auth_audit.is_safe_token(p_request_id, 128)
    OR NOT auth_audit.is_safe_token(p_action, 64)
    OR p_response IS NOT NULL AND (
      jsonb_typeof(p_response) <> 'object'
      OR pg_column_size(p_response) > 262144
      OR NOT auth_audit.payload_is_safe(p_response)
    )
    OR p_completed_at IS NULL OR p_completed_at < 0
  THEN
    RAISE EXCEPTION 'invalid_idempotent_response' USING ERRCODE = '22023';
  END IF;
  UPDATE auth.auth_request_idempotency
  SET status = 'COMPLETED', response_json = p_response, completed_at = p_completed_at
  WHERE request_id = p_request_id AND action = p_action AND status = 'PROCESSING';
  RETURN FOUND;
END;
$$;

-- 仅当前批次仍有效的租约可确认。失败时整批退避，由既有死信接口重放。
CREATE OR REPLACE FUNCTION identity.finish_identity_delivery(p_owner text,p_events uuid[],p_success boolean,p_now bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE item record; completed integer := 0;
BEGIN
  IF cardinality(p_events) NOT BETWEEN 1 AND 64 OR p_success IS NULL THEN RETURN false; END IF;
  FOR item IN SELECT event_id,attempt_count FROM auth_audit.outbox_event
      WHERE event_id=ANY(p_events) AND lease_owner=p_owner AND status='PROCESSING' AND lease_until_ms>p_now
      ORDER BY event_id FOR UPDATE LOOP
    IF p_success THEN
      PERFORM identity.mark_outbox_published(item.event_id,p_owner,p_now);
    ELSE
      PERFORM identity.reschedule_outbox_event(item.event_id,p_owner,
        p_now+1000*(1 << least(item.attempt_count::integer,8)),'identity_inbox_failed',item.attempt_count>=10);
    END IF;
    completed := completed+1;
  END LOOP;
  IF completed <> cardinality(p_events) THEN RAISE invalid_parameter_value; END IF;
  RETURN true;
END $$;

CREATE OR REPLACE FUNCTION auth_audit.append_auth_event(
  p_action TEXT,
  p_aggregate_type TEXT,
  p_aggregate_id TEXT,
  p_detail JSONB,
  p_created_at_ms BIGINT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
DECLARE
  v_operation_id UUID := gen_random_uuid();
  v_event_id UUID := gen_random_uuid();
BEGIN
  IF NOT auth_audit.is_safe_token(p_action, 128)
    OR NOT auth_audit.is_safe_token(p_aggregate_type, 64)
    OR NOT auth_audit.is_safe_token(p_aggregate_id, 128)
    OR NOT auth_audit.payload_is_safe(p_detail)
    OR pg_column_size(p_detail) > 65536
    OR p_created_at_ms IS NULL OR p_created_at_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_auth_event' USING ERRCODE = '22023';
  END IF;
  PERFORM auth_audit.append_audit_event(
    v_event_id, p_action, p_aggregate_type, p_aggregate_id, p_detail, p_created_at_ms
  );
  PERFORM auth_audit.append_outbox_event(
    gen_random_uuid(), v_operation_id, p_action, 1::SMALLINT, p_aggregate_type, p_aggregate_id,
    p_detail, p_created_at_ms, p_created_at_ms
  );
  RETURN v_event_id;
END;
$$;

CREATE OR REPLACE FUNCTION auth.create_credential(
  p_principal_id TEXT,
  p_username TEXT,
  p_normalized_username TEXT,
  p_password_hash TEXT,
  p_enabled BOOLEAN,
  p_credential_version BIGINT,
  p_now_ms BIGINT, p_tenant UUID
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
DECLARE
  v_constraint_name TEXT;
BEGIN
  IF NOT auth_audit.is_safe_token(p_principal_id, 64)
    OR NOT auth_audit.is_bounded_text(p_username, 128)
    OR p_tenant IS NULL OR p_tenant='00000000-0000-0000-0000-000000000000'::uuid
    OR NOT auth_audit.is_bounded_text(p_normalized_username, 128)
    OR p_normalized_username <> btrim(p_normalized_username, E' \t\n\r\x0B\f')
    OR p_normalized_username ~ '[A-Z]'
    OR p_normalized_username <> translate(
      btrim(p_username, E' \t\n\r\x0B\f'),
      'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
      'abcdefghijklmnopqrstuvwxyz'
    )
    OR p_username <> btrim(p_username, E' \t\n\r\x0B\f')
    OR NOT auth_audit.is_bounded_text(p_password_hash, 255)
    OR p_password_hash !~ '^\$argon2id\$'
    OR p_enabled IS NULL
    OR p_credential_version IS NULL OR p_credential_version < 0
    OR p_now_ms IS NULL OR p_now_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_auth_credential' USING ERRCODE = '22023';
  END IF;

  INSERT INTO auth.auth_credentials (
    principal_id, username, normalized_username, password_hash, enabled,
    tenant_id, credential_version, updated_at, revoked_at
  ) VALUES (
    p_principal_id, p_username, p_normalized_username, p_password_hash, p_enabled,
    p_tenant, p_credential_version, p_now_ms, CASE WHEN p_enabled THEN NULL ELSE p_now_ms END
  );

  IF NOT p_enabled THEN
    UPDATE auth.auth_login_proofs
    SET revoked_at = p_now_ms
    WHERE principal_id = p_principal_id AND consumed_at IS NULL AND revoked_at IS NULL;
    UPDATE auth.auth_sessions
    SET revoked_at = p_now_ms
    WHERE principal_id = p_principal_id AND revoked_at IS NULL;
    UPDATE auth.auth_tickets
    SET revoked_at = p_now_ms
    WHERE principal_id = p_principal_id AND consumed_at IS NULL AND revoked_at IS NULL;
  END IF;

  PERFORM auth_audit.append_auth_event(
    'auth.credential.created', 'principal', p_principal_id,
    jsonb_build_object('enabled', p_enabled, 'credentialVersion', p_credential_version), p_now_ms
  );
  RETURN 'created';
EXCEPTION
  WHEN unique_violation THEN
    GET STACKED DIAGNOSTICS v_constraint_name = CONSTRAINT_NAME;
    IF v_constraint_name = 'uk_auth_credentials_normalized_username' THEN
      RETURN 'username_conflict';
    END IF;
    IF v_constraint_name = 'pk_auth_credentials' THEN
      RETURN 'principal_conflict';
    END IF;
    RAISE;
END;
$$;

-- 部署引导仅在空库中创建固定管理员，禁止与运行时写入并行。
CREATE OR REPLACE FUNCTION identity.bootstrap_credential(p_hash TEXT, p_now BIGINT, p_system_tenant UUID)
RETURNS TEXT LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, auth, auth_audit AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('auth:credential-change', 0));
  IF EXISTS(SELECT 1 FROM auth.auth_credentials) OR EXISTS(SELECT 1 FROM auth.prepared_passwords) THEN
    RETURN 'bootstrap_conflict';
  END IF;
  RETURN auth.create_credential('user-bootstrap-admin', 'admin', 'admin', p_hash, true, 1, p_now, p_system_tenant);
END;
$$;

CREATE OR REPLACE FUNCTION auth.advance_credential(
  p_principal_id TEXT,
  p_username TEXT,
  p_normalized_username TEXT,
  p_password_hash TEXT,
  p_enabled BOOLEAN,
  p_expected_credential_version BIGINT,
  p_credential_version BIGINT,
  p_now_ms BIGINT
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
DECLARE
  v_current_version BIGINT;
BEGIN
  IF NOT auth_audit.is_safe_token(p_principal_id, 64)
    OR NOT auth_audit.is_bounded_text(p_username, 128)
    OR NOT auth_audit.is_bounded_text(p_normalized_username, 128)
    OR p_normalized_username <> btrim(p_normalized_username, E' \t\n\r\x0B\f')
    OR p_normalized_username ~ '[A-Z]'
    OR p_normalized_username <> translate(
      btrim(p_username, E' \t\n\r\x0B\f'),
      'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
      'abcdefghijklmnopqrstuvwxyz'
    )
    OR p_username <> btrim(p_username, E' \t\n\r\x0B\f')
    OR p_password_hash IS NOT NULL AND (
      NOT auth_audit.is_bounded_text(p_password_hash, 255) OR p_password_hash !~ '^\$argon2id\$'
    )
    OR p_enabled IS NULL
    OR p_expected_credential_version IS NULL OR p_expected_credential_version < 0
    OR p_credential_version IS NULL OR p_credential_version <> p_expected_credential_version + 1
    OR p_now_ms IS NULL OR p_now_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_auth_credential' USING ERRCODE = '22023';
  END IF;

  SELECT credential_version INTO v_current_version
  FROM auth.auth_credentials
  WHERE principal_id = p_principal_id
  FOR UPDATE;
  IF v_current_version IS NULL THEN
    RETURN 'not_found';
  END IF;
  IF v_current_version <> p_expected_credential_version THEN
    RETURN 'version_conflict';
  END IF;
  IF EXISTS (
    SELECT 1 FROM auth.auth_credentials
    WHERE normalized_username = p_normalized_username AND principal_id <> p_principal_id
  ) THEN
    RETURN 'username_conflict';
  END IF;

  UPDATE auth.auth_credentials
  SET username = p_username,
      normalized_username = p_normalized_username,
      password_hash = COALESCE(p_password_hash, password_hash),
      enabled = p_enabled,
      credential_version = p_credential_version,
      updated_at = p_now_ms,
      revoked_at = CASE WHEN p_enabled THEN NULL ELSE p_now_ms END
  WHERE principal_id = p_principal_id AND credential_version = p_expected_credential_version;

  UPDATE auth.auth_login_proofs
  SET revoked_at = p_now_ms
  WHERE principal_id = p_principal_id AND consumed_at IS NULL AND revoked_at IS NULL;
  UPDATE auth.auth_sessions
  SET revoked_at = p_now_ms
  WHERE principal_id = p_principal_id AND revoked_at IS NULL;
  UPDATE auth.auth_tickets
  SET revoked_at = p_now_ms
  WHERE principal_id = p_principal_id AND consumed_at IS NULL AND revoked_at IS NULL;
  PERFORM auth_audit.append_auth_event(
    'auth.credential.advanced', 'principal', p_principal_id,
    jsonb_build_object('enabled', p_enabled, 'credentialVersion', p_credential_version), p_now_ms
  );
  RETURN 'advanced';
END;
$$;

-- 登录目录只返回当前租户已生效的主体标识。
CREATE OR REPLACE FUNCTION identity.login_identity(p_tenant uuid, p_normalized text)
RETURNS text LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT c.principal_id::text FROM auth.auth_credentials c
  WHERE c.tenant_id=p_tenant AND c.normalized_username=p_normalized
    AND c.enabled AND c.revoked_at IS NULL
$$;

-- 未找到登录主体时返回零行，执行器仍按相同路径校验诱饵密码。
CREATE OR REPLACE FUNCTION identity.find_principal_credential(p_principal text, p_normalized text)
RETURNS TABLE(principal_id text, username text, password_hash text, credential_version bigint, enabled boolean)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT c.principal_id::text, c.username::text, c.password_hash::text, c.credential_version, c.enabled
  FROM auth.auth_credentials AS c
  WHERE c.principal_id = p_principal AND c.normalized_username = p_normalized;
$$;

CREATE OR REPLACE FUNCTION identity.record_login_failure(
  p_key_hash BYTEA,
  p_dimension TEXT,
  p_now_ms BIGINT,
  p_window_ms BIGINT,
  p_lock_ms BIGINT,
  p_max_failed_attempts INT
)
RETURNS TABLE (failed_count INT, locked_until BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
DECLARE
  v_failed_count INT;
  v_locked_until BIGINT;
BEGIN
  IF p_key_hash IS NULL OR octet_length(p_key_hash) <> 32
    OR p_dimension NOT IN ('username', 'client_ip')
    OR p_now_ms IS NULL OR p_now_ms < 0
    OR p_window_ms IS NULL OR p_window_ms NOT BETWEEN 1000 AND 86400000
    OR p_lock_ms IS NULL OR p_lock_ms NOT BETWEEN 1000 AND 86400000
    OR p_max_failed_attempts IS NULL OR p_max_failed_attempts NOT BETWEEN 1 AND 100
  THEN
    RAISE EXCEPTION 'invalid_login_failure' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(pg_catalog.encode(p_key_hash, 'hex'), 1380013137)
  );

  INSERT INTO auth.auth_login_attempts AS attempt (
    key_hash, dimension, failed_count, first_failed_at, last_failed_at, locked_until
  ) VALUES (
    p_key_hash, p_dimension, 1, p_now_ms, p_now_ms,
    CASE WHEN p_max_failed_attempts = 1 THEN p_now_ms + p_lock_ms ELSE 0 END
  ) ON CONFLICT (key_hash) DO UPDATE SET
    dimension = EXCLUDED.dimension,
    failed_count = CASE
      WHEN p_now_ms - attempt.first_failed_at <= p_window_ms
        THEN attempt.failed_count + 1
      ELSE 1
    END,
    first_failed_at = CASE
      WHEN p_now_ms - attempt.first_failed_at <= p_window_ms
        THEN attempt.first_failed_at
      ELSE p_now_ms
    END,
    last_failed_at = EXCLUDED.last_failed_at,
    locked_until = CASE
      WHEN (
        CASE
          WHEN p_now_ms - attempt.first_failed_at <= p_window_ms
            THEN attempt.failed_count + 1
          ELSE 1
        END
      ) >= p_max_failed_attempts
        THEN p_now_ms + p_lock_ms
      ELSE 0
    END
  RETURNING attempt.failed_count, attempt.locked_until
  INTO v_failed_count, v_locked_until;
  PERFORM auth_audit.append_auth_event(
    'auth.login.failed', 'login_attempt', encode(p_key_hash, 'hex'),
    jsonb_build_object(
      'dimension', p_dimension,
      'failedCount', v_failed_count,
      'locked', v_locked_until > p_now_ms
    ), p_now_ms
  );
  RETURN QUERY SELECT v_failed_count, v_locked_until;
END;
$$;

CREATE OR REPLACE FUNCTION identity.get_login_lock(p_key_hash BYTEA, p_now_ms BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
DECLARE
  v_locked_until BIGINT;
BEGIN
  IF p_key_hash IS NULL OR octet_length(p_key_hash) <> 32
    OR p_now_ms IS NULL OR p_now_ms < 0
  THEN
    RAISE EXCEPTION 'invalid_login_key' USING ERRCODE = '22023';
  END IF;
  -- 同一 HMAC 限流键的检查、失败计数和成功清理必须覆盖不存在记录的场景并串行到事务提交。
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(pg_catalog.encode(p_key_hash, 'hex'), 1380013137)
  );
  SELECT locked_until INTO v_locked_until
  FROM auth.auth_login_attempts
  WHERE key_hash = p_key_hash AND locked_until > p_now_ms;
  RETURN v_locked_until;
END;
$$;

CREATE OR REPLACE FUNCTION identity.record_client_rate_limit_failure(
  p_key_hash BYTEA,
  p_scope TEXT,
  p_now_ms BIGINT,
  p_window_ms BIGINT,
  p_lock_ms BIGINT,
  p_max_failed_attempts INT
)
RETURNS TABLE (failed_count INT, locked_until BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
DECLARE
  v_failure RECORD;
BEGIN
  IF p_scope NOT IN ('username_probe', 'registration') THEN
    RAISE EXCEPTION 'invalid_client_rate_limit_scope' USING ERRCODE = '22023';
  END IF;
  SELECT failure.failed_count, failure.locked_until
  INTO v_failure
  FROM identity.record_login_failure(
    p_key_hash, 'client_ip', p_now_ms, p_window_ms, p_lock_ms, p_max_failed_attempts
  ) AS failure;
  PERFORM auth_audit.append_auth_event(
    'auth.client_rate_limit.failed', 'client_rate_limit', encode(p_key_hash, 'hex'),
    jsonb_build_object(
      'scope', p_scope,
      'failedCount', v_failure.failed_count,
      'locked', v_failure.locked_until > p_now_ms
    ), p_now_ms
  );
  RETURN QUERY SELECT v_failure.failed_count, v_failure.locked_until;
END;
$$;

CREATE OR REPLACE FUNCTION identity.clear_login_attempts(p_key_hashes BYTEA[])
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
DECLARE
  v_count INT;
BEGIN
  IF p_key_hashes IS NULL OR cardinality(p_key_hashes) NOT BETWEEN 1 AND 2
    OR EXISTS (
      SELECT 1 FROM unnest(p_key_hashes) AS key(value)
      WHERE key.value IS NULL OR octet_length(key.value) <> 32
    )
  THEN
    RAISE EXCEPTION 'invalid_login_keys' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(pg_catalog.encode(ordered.value, 'hex'), 1380013137)
  )
  FROM (
    SELECT DISTINCT key.value
    FROM pg_catalog.unnest(p_key_hashes) AS key(value)
    ORDER BY key.value
  ) AS ordered;
  DELETE FROM auth.auth_login_attempts WHERE key_hash = ANY(p_key_hashes);
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;

CREATE OR REPLACE FUNCTION identity.issue_login_proof(
  p_proof_hash BYTEA,
  p_principal_id TEXT,
  p_credential_version BIGINT,
  p_expires_at BIGINT,
  p_now_ms BIGINT,
  p_login_ip inet DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
BEGIN
  IF p_proof_hash IS NULL OR octet_length(p_proof_hash) <> 32
    OR NOT auth_audit.is_safe_token(p_principal_id, 64)
    OR p_credential_version IS NULL OR p_credential_version < 0
    OR p_now_ms IS NULL OR p_now_ms < 0
    OR p_expires_at IS NULL OR p_expires_at <= p_now_ms
    OR p_expires_at - p_now_ms > 120000
  THEN
    RAISE EXCEPTION 'invalid_login_proof' USING ERRCODE = '22023';
  END IF;
  INSERT INTO auth.auth_login_proofs (
    proof_hash, principal_id, credential_version, expires_at, created_at, login_ip
  )
  SELECT p_proof_hash, p_principal_id, p_credential_version, p_expires_at, p_now_ms, p_login_ip
  FROM auth.auth_credentials AS credential
  WHERE credential.principal_id = p_principal_id
    AND credential.enabled
    AND credential.revoked_at IS NULL
    AND credential.credential_version = p_credential_version
  FOR SHARE OF credential;
  IF FOUND THEN
    PERFORM auth_audit.append_auth_event(
      'auth.login.succeeded', 'principal', p_principal_id,
      jsonb_build_object('credentialVersion', p_credential_version), p_now_ms
    );
  END IF;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION identity.issue_session(
  p_session_id TEXT,
  p_login_proof_hash BYTEA,
  p_principal_id TEXT,
  p_authz_version_snapshot BIGINT,
  p_created_at BIGINT,
  p_expires_at BIGINT,
  p_absolute_expires_at BIGINT,
  p_session_epoch BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
BEGIN
  IF NOT auth_audit.is_session_digest(p_session_id)
    OR p_login_proof_hash IS NULL OR octet_length(p_login_proof_hash) <> 32
    OR NOT auth_audit.is_safe_token(p_principal_id, 64)
    OR p_authz_version_snapshot IS NULL OR p_authz_version_snapshot < 0
    OR p_session_epoch IS NULL OR p_session_epoch < 0
    OR p_created_at IS NULL OR p_created_at < 0
    OR p_expires_at IS NULL OR p_expires_at <= p_created_at
    OR p_absolute_expires_at IS NULL OR p_absolute_expires_at < p_expires_at
  THEN
    RAISE EXCEPTION 'invalid_session' USING ERRCODE = '22023';
  END IF;
  -- 与改密和停用保持相同锁顺序，防止撤销扫描结束后才写入旧版本会话。
  PERFORM FROM auth.auth_credentials c WHERE c.principal_id=p_principal_id AND c.enabled
    AND c.revoked_at IS NULL AND c.credential_version=p_authz_version_snapshot FOR SHARE;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  WITH consumed AS (
    UPDATE auth.auth_login_proofs AS proof
    SET consumed_at = p_created_at
    FROM auth.auth_credentials AS credential
    WHERE proof.proof_hash = p_login_proof_hash
      AND proof.principal_id = p_principal_id
      AND proof.consumed_at IS NULL
      AND proof.revoked_at IS NULL
      AND proof.expires_at > p_created_at
      AND credential.principal_id = proof.principal_id
      AND credential.enabled
      AND credential.revoked_at IS NULL
      AND credential.credential_version = proof.credential_version
      AND proof.credential_version = p_authz_version_snapshot
    RETURNING proof.login_ip
  )
  INSERT INTO auth.auth_sessions (
    session_id, principal_id, authz_version_snapshot, created_at,
    last_seen_at, expires_at, absolute_expires_at, session_epoch, login_ip
  )
  SELECT p_session_id, p_principal_id, p_authz_version_snapshot, p_created_at,
         p_created_at, p_expires_at, p_absolute_expires_at, p_session_epoch, consumed.login_ip
  FROM consumed;
  IF FOUND THEN
    PERFORM auth_audit.append_auth_event(
      'auth.session.issued', 'principal', p_principal_id,
      jsonb_build_object('authzVersionSnapshot', p_authz_version_snapshot), p_created_at
    );
  END IF;
  RETURN FOUND;
END;
$$;

-- 旧安装从迁移时起计算首次有效期，角色和资料变更不重置密码时钟。
ALTER TABLE auth.auth_credentials ADD COLUMN IF NOT EXISTS password_changed_at bigint NOT NULL
  DEFAULT ((extract(epoch FROM statement_timestamp()) * 1000)::bigint);
CREATE TABLE IF NOT EXISTS auth.password_history (
  principal_id varchar(64) NOT NULL REFERENCES auth.auth_credentials(principal_id) ON DELETE CASCADE,
  credential_version bigint NOT NULL,
  password_hash varchar(255) NOT NULL,
  PRIMARY KEY (principal_id, credential_version)
);
CREATE OR REPLACE FUNCTION auth.remember_password() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, auth AS $$
BEGIN
  INSERT INTO auth.password_history VALUES (OLD.principal_id, OLD.credential_version, OLD.password_hash);
  DELETE FROM auth.password_history WHERE principal_id=OLD.principal_id AND credential_version IN
    (SELECT credential_version FROM auth.password_history WHERE principal_id=OLD.principal_id
     ORDER BY credential_version DESC OFFSET 31);
  NEW.password_changed_at := (extract(epoch FROM statement_timestamp()) * 1000)::bigint;
  RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER remember_password BEFORE UPDATE OF password_hash ON auth.auth_credentials
FOR EACH ROW WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash) EXECUTE FUNCTION auth.remember_password();

-- 只在认证执行器内部读取，历史哈希不进入 IPC 响应。
CREATE OR REPLACE FUNCTION identity.recent_password_hashes(p_id text, p_count int) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,auth AS $$
  SELECT h FROM (
    SELECT password_hash::text AS h, credential_version AS version FROM auth.auth_credentials WHERE principal_id=p_id
    UNION ALL SELECT password_hash::text, credential_version FROM auth.password_history WHERE principal_id=p_id
  ) AS previous ORDER BY version DESC LIMIT greatest(0, least(32, p_count))
$$;

CREATE OR REPLACE FUNCTION identity.password_changed_at(p_id text) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,auth AS $$
  SELECT password_changed_at FROM auth.auth_credentials WHERE principal_id=p_id
$$;

CREATE OR REPLACE FUNCTION identity.validate_session(p_session_id TEXT, p_now_ms BIGINT)
RETURNS TABLE (
  session_id TEXT,
  principal_id TEXT,
  authz_version_snapshot BIGINT,
  session_epoch BIGINT,
  created_at BIGINT,
  expires_at BIGINT,
  absolute_expires_at BIGINT,
  login_ip TEXT,
  lock_password_set BOOLEAN,
  screen_lock_id TEXT,
  tenant_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
BEGIN
  IF NOT auth_audit.is_session_digest(p_session_id) OR p_now_ms IS NULL OR p_now_ms < 0 THEN
    RAISE EXCEPTION 'invalid_session' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  SELECT session.session_id::TEXT, session.principal_id::TEXT,
         session.authz_version_snapshot, session.session_epoch, session.created_at,
         session.expires_at, session.absolute_expires_at, host(session.login_ip),
         credential.screen_lock_hash IS NOT NULL, session.screen_lock_id::text, credential.tenant_id
  FROM auth.auth_sessions AS session
  JOIN auth.auth_credentials AS credential ON credential.principal_id = session.principal_id
    AND credential.credential_version = session.authz_version_snapshot
    AND credential.enabled AND credential.revoked_at IS NULL
  WHERE session.session_id = p_session_id
    AND session.revoked_at IS NULL
    AND session.expires_at > p_now_ms
    AND session.absolute_expires_at > p_now_ms;
END;
$$;

-- 身份库和业务库必须同时认可同一绑定。主库提交失败留下的孤立记录随父会话清理。
CREATE OR REPLACE FUNCTION identity.manage_shadow_session(p_action text,p_parent text,p_sid uuid,
  p_tenant uuid,p_subject text,p_version bigint,p_now bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE deadline bigint;
BEGIN
  IF NOT auth_audit.is_session_digest(p_parent) OR p_sid IS NULL OR p_now IS NULL OR p_now<0 THEN
    RAISE invalid_parameter_value;
  END IF;
  IF p_action='end' THEN
    UPDATE auth.auth_shadow_sessions SET ended_at=p_now
      WHERE shadow_id=p_sid AND parent_id=p_parent AND ended_at IS NULL;
    IF FOUND THEN
      PERFORM auth_audit.append_auth_event('auth.shadow.ended','shadow',p_sid::text,'{}',p_now);
    END IF;
    RETURN EXISTS(SELECT FROM auth.auth_shadow_sessions WHERE shadow_id=p_sid AND parent_id=p_parent);
  END IF;
  SELECT s.expires_at INTO deadline FROM identity.validate_session(p_parent,p_now) s
    JOIN auth.auth_credentials c ON c.tenant_id=p_tenant AND c.principal_id=p_subject
    AND c.credential_version=p_version AND c.enabled AND c.revoked_at IS NULL
    WHERE s.screen_lock_id IS NULL AND s.tenant_id<>p_tenant;
  IF NOT FOUND THEN RETURN false; END IF;
  IF p_action='start' THEN
    INSERT INTO auth.auth_shadow_sessions(shadow_id,parent_id,tenant_id,subject_id,subject_version,expires_at)
      VALUES(p_sid,p_parent,p_tenant,p_subject,p_version,deadline) ON CONFLICT DO NOTHING;
    IF FOUND THEN
      PERFORM auth_audit.append_auth_event('auth.shadow.started','shadow',p_sid::text,
          jsonb_build_object('tenantId',p_tenant,'subjectId',p_subject),p_now);
    END IF;
  ELSIF p_action IS DISTINCT FROM 'check' THEN
    RAISE invalid_parameter_value;
  END IF;
  RETURN EXISTS(SELECT FROM auth.auth_shadow_sessions WHERE shadow_id=p_sid AND parent_id=p_parent
    AND tenant_id=p_tenant AND subject_id=p_subject AND subject_version=p_version
    AND ended_at IS NULL AND expires_at>p_now);
END $$;

-- 仅认证执行器可读取密码材料；验证完成时再次检查会话、凭据版本及哈希。
CREATE OR REPLACE FUNCTION identity.screen_lock_secrets(p_session text, p_now bigint)
RETURNS TABLE(principal_id text, password_hash text, lock_hash text, authz_version_snapshot bigint)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,auth AS $$
  SELECT c.principal_id::text, c.password_hash::text, c.screen_lock_hash::text, s.authz_version_snapshot
  FROM auth.auth_sessions s JOIN auth.auth_credentials c ON c.principal_id=s.principal_id
  WHERE s.session_id=p_session AND c.enabled AND c.revoked_at IS NULL AND s.revoked_at IS NULL
    AND c.credential_version=s.authz_version_snapshot AND least(s.expires_at,s.absolute_expires_at)>p_now
  FOR UPDATE OF c,s
$$;

CREATE OR REPLACE FUNCTION identity.set_screen_lock(p_session text, p_now bigint, p_expected text, p_hash text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,auth AS $$
DECLARE actor text;
BEGIN
  SELECT s.principal_id INTO actor FROM identity.screen_lock_secrets(p_session,p_now) s
    WHERE s.password_hash=p_expected;
  IF actor IS NULL OR p_hash IS NULL OR p_hash NOT LIKE '$argon2id$%' THEN RETURN false; END IF;
  UPDATE auth.auth_credentials SET screen_lock_hash=p_hash WHERE principal_id=actor;
  PERFORM auth_audit.append_auth_event('auth.screen_lock.updated','principal',actor,'{}'::jsonb,p_now);
  RETURN true;
END;
$$;

-- 重复锁定同一会话沿用同一次标记，多个标签页及丢失响应后的重试均可恢复。
CREATE OR REPLACE FUNCTION identity.lock_screen_session(p_session text,p_now bigint,p_marker uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE marker uuid;
BEGIN
  PERFORM FROM identity.screen_lock_secrets(p_session,p_now) WHERE lock_hash IS NOT NULL;
  IF NOT FOUND OR p_marker IS NULL THEN RETURN NULL; END IF;
  UPDATE auth.auth_sessions SET screen_lock_id=coalesce(screen_lock_id,p_marker)
    WHERE session_id=p_session RETURNING screen_lock_id INTO marker;
  RETURN marker::text;
END $$;

CREATE OR REPLACE FUNCTION identity.confirm_screen_unlock(p_session text, p_now bigint, p_expected text,p_marker uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,auth AS $$
DECLARE actor text;
BEGIN
  SELECT s.principal_id INTO actor FROM identity.screen_lock_secrets(p_session,p_now) s
    WHERE s.lock_hash=p_expected;
  IF actor IS NULL THEN RETURN false; END IF;
  UPDATE auth.auth_sessions SET screen_lock_id=NULL WHERE session_id=p_session AND screen_lock_id=p_marker;
  IF NOT FOUND THEN RETURN false; END IF;
  PERFORM auth_audit.append_auth_event('auth.screen_lock.unlocked','principal',actor,'{}'::jsonb,p_now);
  RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION identity.refresh_session(
  p_session_id TEXT,
  p_authz_version_snapshot BIGINT,
  p_now_ms BIGINT,
  p_expires_at BIGINT
)
RETURNS TABLE (principal_id TEXT, expires_at BIGINT, absolute_expires_at BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
BEGIN
  IF NOT auth_audit.is_session_digest(p_session_id)
    OR p_authz_version_snapshot IS NULL OR p_authz_version_snapshot < 0
    OR p_now_ms IS NULL OR p_now_ms < 0
    OR p_expires_at IS NULL OR p_expires_at <= p_now_ms
  THEN
    RAISE EXCEPTION 'invalid_session' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  UPDATE auth.auth_sessions AS session
  SET last_seen_at = LEAST(p_now_ms, session.absolute_expires_at - 1),
      expires_at = LEAST(p_expires_at, session.absolute_expires_at)
  WHERE session.session_id = p_session_id
    AND session.authz_version_snapshot = p_authz_version_snapshot
    AND session.screen_lock_id IS NULL
    AND session.revoked_at IS NULL
    AND session.expires_at > p_now_ms
    AND session.absolute_expires_at > p_now_ms
  RETURNING session.principal_id::TEXT, session.expires_at, session.absolute_expires_at;
END;
$$;

CREATE OR REPLACE FUNCTION identity.revoke_session(p_session_id TEXT, p_revoked_at BIGINT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
DECLARE
  v_principal_id TEXT;
BEGIN
  IF NOT auth_audit.is_session_digest(p_session_id) OR p_revoked_at IS NULL OR p_revoked_at < 0 THEN
    RAISE EXCEPTION 'invalid_session' USING ERRCODE = '22023';
  END IF;
  UPDATE auth.auth_sessions
  SET revoked_at = p_revoked_at
  WHERE session_id = p_session_id AND revoked_at IS NULL
  RETURNING principal_id INTO v_principal_id;
  UPDATE auth.auth_tickets
  SET revoked_at = p_revoked_at
  WHERE session_id = p_session_id AND consumed_at IS NULL AND revoked_at IS NULL;
  IF v_principal_id IS NOT NULL THEN
    PERFORM auth_audit.append_auth_event(
      'auth.session.revoked', 'principal', v_principal_id, '{}'::JSONB, p_revoked_at
    );
    RETURN TRUE;
  END IF;
  RETURN FALSE;
END;
$$;

CREATE OR REPLACE FUNCTION identity.issue_ticket(
  p_ticket_hash BYTEA,
  p_session_id TEXT,
  p_principal_id TEXT,
  p_device_id TEXT,
  p_protocol TEXT,
  p_source_session_id TEXT,
  p_expires_at BIGINT,
  p_now_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
BEGIN
  IF p_ticket_hash IS NULL OR octet_length(p_ticket_hash) <> 32
    OR NOT auth_audit.is_session_digest(p_session_id)
    OR NOT auth_audit.is_safe_token(p_principal_id, 64)
    OR NOT auth_audit.is_safe_token(p_device_id, 64)
    OR NOT auth_audit.is_safe_token(p_protocol, 32)
    OR NOT auth_audit.is_safe_token(p_source_session_id, 128)
    OR p_now_ms IS NULL OR p_now_ms < 0
    OR p_expires_at IS NULL OR p_expires_at <= p_now_ms
    OR p_expires_at - p_now_ms > 300000
  THEN
    RAISE EXCEPTION 'invalid_ticket' USING ERRCODE = '22023';
  END IF;
  INSERT INTO auth.auth_tickets (
    ticket_hash, session_id, principal_id, authz_version_snapshot, device_id,
    protocol, source_session_id, expires_at, created_at
  )
  SELECT p_ticket_hash, session.session_id, session.principal_id,
         session.authz_version_snapshot, p_device_id, p_protocol,
         p_source_session_id, p_expires_at, p_now_ms
  FROM auth.auth_sessions AS session
  WHERE session.session_id = p_session_id
    AND session.principal_id = p_principal_id
    AND session.screen_lock_id IS NULL
    AND session.revoked_at IS NULL
    AND session.expires_at > p_now_ms
    AND session.absolute_expires_at > p_now_ms
  FOR SHARE OF session;
  IF FOUND THEN
    PERFORM auth_audit.append_auth_event(
      'auth.ticket.issued', 'principal', p_principal_id,
      jsonb_build_object('deviceId', p_device_id, 'protocol', p_protocol), p_now_ms
    );
  END IF;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION identity.consume_ticket(
  p_ticket_hash BYTEA,
  p_receipt_hash BYTEA,
  p_consumed_at BIGINT,
  p_session_id TEXT,
  p_device_id TEXT,
  p_protocol TEXT,
  p_source_session_id TEXT
)
RETURNS TABLE (
  session_id TEXT,
  principal_id TEXT,
  authz_version_snapshot BIGINT,
  device_id TEXT,
  protocol TEXT,
  expires_at BIGINT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
BEGIN
  IF p_ticket_hash IS NULL OR octet_length(p_ticket_hash) <> 32
    OR p_receipt_hash IS NULL OR octet_length(p_receipt_hash) <> 32
    OR p_consumed_at IS NULL OR p_consumed_at < 0
    OR NOT auth_audit.is_session_digest(p_session_id)
    OR NOT auth_audit.is_safe_token(p_device_id, 64)
    OR NOT auth_audit.is_safe_token(p_protocol, 32)
    OR NOT auth_audit.is_safe_token(p_source_session_id, 128)
  THEN
    RAISE EXCEPTION 'invalid_ticket' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  WITH consumed AS (
    UPDATE auth.auth_tickets AS ticket
    SET consumed_at = p_consumed_at, receipt_hash = p_receipt_hash
    FROM auth.auth_sessions AS session
    WHERE ticket.ticket_hash = p_ticket_hash
      AND ticket.consumed_at IS NULL
      AND ticket.revoked_at IS NULL
      AND ticket.expires_at > p_consumed_at
      AND ticket.session_id = p_session_id
      AND ticket.device_id = p_device_id
      AND ticket.protocol = p_protocol
      AND ticket.source_session_id = p_source_session_id
      AND session.session_id = ticket.session_id
      AND session.principal_id = ticket.principal_id
      AND session.authz_version_snapshot = ticket.authz_version_snapshot
      AND session.absolute_expires_at > p_consumed_at
      AND session.screen_lock_id IS NULL
      AND session.revoked_at IS NULL
      AND session.expires_at > p_consumed_at
    RETURNING ticket.session_id, ticket.principal_id, ticket.authz_version_snapshot,
              ticket.device_id, ticket.protocol, ticket.expires_at
  ), audited AS (
    SELECT auth_audit.append_auth_event(
      'auth.ticket.consumed', 'principal', consumed.principal_id,
      jsonb_build_object('deviceId', consumed.device_id, 'protocol', consumed.protocol),
      p_consumed_at
    )
    FROM consumed
  )
  SELECT consumed.session_id::TEXT, consumed.principal_id::TEXT,
         consumed.authz_version_snapshot, consumed.device_id::TEXT,
         consumed.protocol::TEXT, consumed.expires_at
  FROM consumed CROSS JOIN audited;
END;
$$;

-- Gateway 无权请求连接计划。RDaemon 复验当前主会话后独占核销短期回执。
CREATE OR REPLACE FUNCTION identity.redeem_ticket_receipt(
  p_receipt_hash BYTEA, p_now BIGINT, p_session TEXT, p_device TEXT, p_protocol TEXT, p_remote TEXT
)
RETURNS TABLE (session_id TEXT, principal_id TEXT, authz_version_snapshot BIGINT,
               device_id TEXT, protocol TEXT, expires_at BIGINT)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
  UPDATE auth.auth_tickets AS t SET receipt_hash = NULL
  FROM auth.auth_sessions AS s
  WHERE t.receipt_hash = p_receipt_hash AND t.session_id = p_session
    AND t.device_id = p_device AND t.protocol = p_protocol AND t.source_session_id = p_remote
    AND t.consumed_at BETWEEN p_now - 10000 AND p_now AND t.expires_at > p_now AND t.revoked_at IS NULL
    AND s.session_id = t.session_id AND s.principal_id = t.principal_id
    AND s.authz_version_snapshot = t.authz_version_snapshot AND s.screen_lock_id IS NULL
    AND s.expires_at > p_now AND s.absolute_expires_at > p_now AND s.revoked_at IS NULL
  RETURNING t.session_id::TEXT, t.principal_id::TEXT, t.authz_version_snapshot,
            t.device_id::TEXT, t.protocol::TEXT, t.expires_at
$$;

CREATE OR REPLACE FUNCTION identity.revoke_ticket(p_ticket_hash BYTEA, p_revoked_at BIGINT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
DECLARE
  v_principal_id TEXT;
BEGIN
  IF p_ticket_hash IS NULL OR octet_length(p_ticket_hash) <> 32
    OR p_revoked_at IS NULL OR p_revoked_at < 0
  THEN
    RAISE EXCEPTION 'invalid_ticket' USING ERRCODE = '22023';
  END IF;
  UPDATE auth.auth_tickets
  SET revoked_at = p_revoked_at
  WHERE ticket_hash = p_ticket_hash AND revoked_at IS NULL
  RETURNING principal_id INTO v_principal_id;
  IF v_principal_id IS NULL THEN
    RETURN FALSE;
  END IF;
  PERFORM auth_audit.append_auth_event(
    'auth.ticket.revoked', 'principal', v_principal_id, '{}'::JSONB, p_revoked_at
  );
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION identity.cleanup_expired(p_now_ms BIGINT, p_retention_ms BIGINT)
RETURNS TABLE (
  deleted_proofs BIGINT,
  deleted_sessions BIGINT,
  deleted_tickets BIGINT,
  deleted_nonces BIGINT,
  deleted_idempotency BIGINT,
  deleted_attempts BIGINT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, auth_audit
AS $$
DECLARE
  v_cutoff BIGINT;
BEGIN
  IF p_now_ms IS NULL OR p_now_ms < 0
    OR p_retention_ms IS NULL OR p_retention_ms NOT BETWEEN 0 AND 2592000000
  THEN
    RAISE EXCEPTION 'invalid_cleanup_window' USING ERRCODE = '22023';
  END IF;
  v_cutoff := p_now_ms - p_retention_ms;
  DELETE FROM auth.prepared_passwords WHERE expires_at<=clock_timestamp();
  DELETE FROM auth.auth_login_proofs
  WHERE expires_at <= v_cutoff OR consumed_at <= v_cutoff OR revoked_at <= v_cutoff;
  GET DIAGNOSTICS deleted_proofs = ROW_COUNT;
  DELETE FROM auth.auth_tickets
  WHERE expires_at <= v_cutoff OR consumed_at <= v_cutoff OR revoked_at <= v_cutoff;
  GET DIAGNOSTICS deleted_tickets = ROW_COUNT;
  DELETE FROM auth.auth_sessions
  WHERE absolute_expires_at <= v_cutoff OR revoked_at <= v_cutoff;
  GET DIAGNOSTICS deleted_sessions = ROW_COUNT;
  DELETE FROM auth.auth_request_nonce WHERE expires_at <= p_now_ms;
  GET DIAGNOSTICS deleted_nonces = ROW_COUNT;
  DELETE FROM auth.auth_request_idempotency WHERE expires_at <= p_now_ms;
  GET DIAGNOSTICS deleted_idempotency = ROW_COUNT;
  DELETE FROM auth.auth_login_attempts
  WHERE last_failed_at <= v_cutoff AND locked_until <= p_now_ms;
  GET DIAGNOSTICS deleted_attempts = ROW_COUNT;
  RETURN NEXT;
END;
$$;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA identity, auth, auth_audit FROM PUBLIC;
