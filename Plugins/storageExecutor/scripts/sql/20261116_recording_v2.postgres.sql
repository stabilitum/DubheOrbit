-- V2 namespace 及分层保留；只由安装生命周期执行，不重写历史对象的到期时间。
INSERT INTO data.storage_namespaces (name, created_at_ms)
SELECT name, 0 FROM (VALUES
  ('recording_raw'), ('recording_context'), ('recording_preview'), ('recording_export'),
  ('recording_checkpoint'), ('audit_command'), ('audit_clipboard'), ('audit_file_metadata')) AS names(name)
ON CONFLICT (name) DO NOTHING;

INSERT INTO data.storage_policies (name, namespace, retention_days, max_retries, retry_base_seconds, created_at_ms)
SELECT name || '-default', name, days, 8, 30, 0 FROM (VALUES
  ('recording_raw', 7), ('recording_context', 7), ('recording_preview', 30), ('recording_export', 1),
  ('recording_checkpoint', 7), ('audit_command', 7), ('audit_clipboard', 365), ('audit_file_metadata', 7)
) AS policies(name, days)
ON CONFLICT (name) DO NOTHING;

INSERT INTO data.storage_policy_targets (policy_name, target_name, required, priority)
SELECT name || '-default', 'local-encrypted', TRUE, 0 FROM (VALUES
  ('recording_raw'), ('recording_context'), ('recording_preview'), ('recording_export'),
  ('recording_checkpoint'), ('audit_command'), ('audit_clipboard'), ('audit_file_metadata')) AS names(name)
ON CONFLICT (policy_name, target_name) DO NOTHING;

-- 由控制面提供固定锚点到期日；后续读取、续租和重试均不能修改该日期。
CREATE OR REPLACE FUNCTION api.hold_recording_raw(p_operation UUID,p_until BIGINT,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_operation IS NULL OR p_until IS NULL OR p_now IS NULL OR p_now<0
    OR p_until<=p_now OR p_until-p_now>30::BIGINT*86400000 THEN RETURN FALSE; END IF;
  UPDATE data.storage_objects SET retention_expires_at_ms=GREATEST(retention_expires_at_ms,p_until)
    WHERE operation_id=p_operation AND namespace='recording_raw'
      AND state IN ('COMPLETED','PENDING_REPLICATION') AND retention_expires_at_ms>p_now
      AND NOT EXISTS(SELECT 1 FROM data.storage_tombstones WHERE operation_id=p_operation);
  RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION api.hold_recording_raw(UUID,BIGINT,BIGINT) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recording_object_expiry(p_operation UUID, p_expiry BIGINT, p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data AS $$
BEGIN
  IF p_operation IS NULL OR p_expiry IS NULL OR p_now IS NULL OR p_expiry <= p_now
        OR (p_expiry<>9223372036854775807 AND p_expiry - p_now > 36501::BIGINT * 86400000) THEN RETURN FALSE; END IF;
  UPDATE data.storage_objects SET retention_expires_at_ms = p_expiry
  WHERE operation_id = p_operation AND namespace IN (
    'recording_raw','recording_context','recording_preview','recording_export',
    'recording_checkpoint','audit_command','audit_clipboard','audit_file_metadata')
    AND state IN ('WRITING','COMPLETED','PENDING_REPLICATION')
    AND NOT EXISTS (SELECT 1 FROM data.storage_tombstones WHERE operation_id = p_operation)
    AND (retention_expires_at_ms IS NULL OR retention_expires_at_ms >= p_expiry);
  RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION api.recording_object_expiry(UUID, BIGINT, BIGINT) FROM PUBLIC;

CREATE TABLE IF NOT EXISTS data.recording_raw_watermarks (
  operation_id UUID NOT NULL REFERENCES data.storage_operations(operation_id) ON DELETE CASCADE,
  sequence BIGINT NOT NULL CHECK(sequence>=0),
  first_frame BIGINT NOT NULL CHECK(first_frame>=0),
  next_frame BIGINT NOT NULL CHECK(next_frame>first_frame),
  plaintext_sha256 CHAR(64) NOT NULL CHECK(plaintext_sha256 ~ '^[0-9a-f]{64}$'),
  PRIMARY KEY(operation_id,sequence)
);
CREATE OR REPLACE FUNCTION api.recording_raw_watermark(p_operation UUID,p_sequence BIGINT,p_first BIGINT,p_next BIGINT,p_digest TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_operation IS NULL OR p_sequence IS NULL OR p_first IS NULL OR p_next IS NULL
    OR p_sequence<0 OR p_first<0 OR p_next<=p_first OR p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$' THEN RETURN FALSE; END IF;
  IF NOT EXISTS(SELECT 1 FROM data.storage_chunks WHERE operation_id=p_operation AND sequence=p_sequence)
    OR (p_sequence=0 AND p_first<>0)
    OR (p_sequence>0 AND NOT EXISTS(SELECT 1 FROM data.recording_raw_watermarks
      WHERE operation_id=p_operation AND sequence=p_sequence-1 AND next_frame=p_first)) THEN RETURN FALSE; END IF;
  INSERT INTO data.recording_raw_watermarks VALUES(p_operation,p_sequence,p_first,p_next,p_digest);
  RETURN TRUE;
END;
$$;
REVOKE ALL ON FUNCTION api.recording_raw_watermark(UUID,BIGINT,BIGINT,BIGINT,TEXT) FROM PUBLIC;

INSERT INTO audit.schema_migrations (filename, applied_at)
VALUES ('20261116_recording_v2.postgres.sql', (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT)
ON CONFLICT (filename) DO NOTHING;
