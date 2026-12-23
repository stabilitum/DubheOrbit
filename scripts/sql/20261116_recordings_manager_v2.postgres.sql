-- 录像 V2 控制面：只保存定位、租约与 wrapped DEK；媒体/审计正文永不进入主库。
CREATE OR REPLACE FUNCTION api.recordings_v2_reconcile_sealed(p_recording TEXT,p_finished BIGINT,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_finished IS NULL OR p_now IS NULL OR p_finished<0 OR p_finished>p_now THEN RETURN FALSE; END IF;
  UPDATE data.remote_recordings SET state='PENDING_REPLICATION',finished_at=p_finished
    WHERE recording_id=p_recording AND state IN ('STARTING','RECORDING') AND finished_at IS NULL
      AND created_at<=p_finished;
  RETURN FOUND;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

CREATE TABLE data.recording_generations (
  generation_id UUID PRIMARY KEY,
  recording_id VARCHAR(128) NOT NULL REFERENCES data.remote_recordings(recording_id),
  profile_version INTEGER NOT NULL CHECK (profile_version > 0),
  encoder VARCHAR(32) CHECK (encoder IN ('nvenc', 'qsv', 'vaapi', 'openh264')),
  video_codec VARCHAR(32),
  state VARCHAR(32) NOT NULL CHECK (state IN ('QUEUED', 'RUNNING', 'READY', 'FAILED', 'SOURCE_EXPIRED', 'DELETED')),
  source_expires_at_ms BIGINT NOT NULL,
  preview_expires_at_ms BIGINT NOT NULL,
  durable_next_frame BIGINT NOT NULL DEFAULT 0 CHECK (durable_next_frame >= 0),
  processed_next_frame BIGINT NOT NULL DEFAULT 0 CHECK (processed_next_frame >= 0),
  next_raw_chunk BIGINT NOT NULL DEFAULT 0 CHECK (next_raw_chunk >= 0),
  target_ms BIGINT NOT NULL DEFAULT 6000 CHECK (target_ms >= 0),
  generated_ms BIGINT NOT NULL DEFAULT 0 CHECK (generated_ms >= 0),
  source_finished BOOLEAN NOT NULL DEFAULT FALSE,
  video_finished BOOLEAN NOT NULL DEFAULT FALSE,
  audit_finished BOOLEAN NOT NULL DEFAULT FALSE,
  slice_finished BOOLEAN NOT NULL DEFAULT FALSE,
  tombstoned_at_ms BIGINT,
  superseded_by UUID REFERENCES data.recording_generations(generation_id) DEFERRABLE INITIALLY DEFERRED,
  expiry_warned BOOLEAN NOT NULL DEFAULT FALSE,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
);
CREATE UNIQUE INDEX recording_generations_active_idx ON data.recording_generations(recording_id,profile_version)
  WHERE superseded_by IS NULL;

CREATE TABLE data.recording_jobs (
  job_id UUID PRIMARY KEY,
  generation_id UUID NOT NULL REFERENCES data.recording_generations(generation_id),
  owner_id VARCHAR(64) NOT NULL,
  kind VARCHAR(16) NOT NULL CHECK (kind IN ('PARSE', 'PREVIEW', 'EXPORT')),
  priority SMALLINT NOT NULL CHECK (priority BETWEEN 0 AND 2),
  state VARCHAR(24) NOT NULL CHECK (state IN ('PENDING', 'RUNNING', 'RETRY', 'COMPLETED', 'CANCELLED', 'FAILED', 'SOURCE_EXPIRED')),
  lease_token UUID,
  lease_expires_at_ms BIGINT,
  attempts INTEGER NOT NULL DEFAULT 0,
  available_at_ms BIGINT NOT NULL,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL,
  error_code VARCHAR(64),
  UNIQUE (generation_id, kind)
);
CREATE INDEX recording_jobs_ready_idx ON data.recording_jobs(state, available_at_ms, priority);

CREATE TABLE data.recording_owner_schedule (
  owner_id VARCHAR(64) NOT NULL,
  kind VARCHAR(16) NOT NULL CHECK(kind IN ('PARSE','PREVIEW','EXPORT')),
  last_claim_at_ms BIGINT NOT NULL,
  PRIMARY KEY(owner_id,kind)
);

CREATE TABLE data.recording_retention_holds (
  request_id UUID PRIMARY KEY,
  recording_id VARCHAR(128) NOT NULL REFERENCES data.remote_recordings(recording_id),
  operation_id UUID NOT NULL,
  until_ms BIGINT NOT NULL,
  requested_at_ms BIGINT NOT NULL,
  applied_at_ms BIGINT,
  cancelled_at_ms BIGINT
);
CREATE INDEX recording_retention_holds_pending_idx ON data.recording_retention_holds(requested_at_ms)
  WHERE applied_at_ms IS NULL AND cancelled_at_ms IS NULL;

CREATE OR REPLACE FUNCTION api.recordings_v2_request_hold(p_request UUID,p_recording TEXT,p_owner TEXT,p_until BIGINT,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
DECLARE v_operation UUID;
BEGIN
  IF p_request IS NULL OR p_until IS NULL OR p_now IS NULL OR p_now<0 OR p_until<=p_now
    OR p_until-p_now>30::BIGINT*86400000 THEN RETURN FALSE; END IF;
  SELECT storage_operation_id INTO v_operation FROM data.remote_recordings AS recording
    WHERE recording_id=p_recording AND user_id=p_owner AND state IN ('COMPLETED','PENDING_REPLICATION')
      AND NOT EXISTS(SELECT 1 FROM data.recording_tombstones WHERE recording_id=p_recording)
      AND EXISTS(SELECT 1 FROM data.recording_generations WHERE recording_id=p_recording
        AND source_expires_at_ms>p_now+60000 AND source_expires_at_ms<p_until) FOR UPDATE;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  INSERT INTO data.recording_retention_holds(request_id,recording_id,operation_id,until_ms,requested_at_ms)
    VALUES(p_request,p_recording,v_operation,p_until,p_now);
  RETURN TRUE;
END;
$$;
CREATE OR REPLACE FUNCTION api.recordings_v2_apply_hold(p_request UUID,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
DECLARE v_hold data.recording_retention_holds;
BEGIN
  SELECT * INTO v_hold FROM data.recording_retention_holds WHERE request_id=p_request
    AND applied_at_ms IS NULL AND cancelled_at_ms IS NULL AND until_ms>p_now FOR UPDATE;
  IF NOT FOUND OR EXISTS(SELECT 1 FROM data.recording_tombstones WHERE recording_id=v_hold.recording_id)
    THEN RETURN FALSE; END IF;
  PERFORM 1 FROM data.remote_recordings WHERE recording_id=v_hold.recording_id FOR UPDATE;
  UPDATE data.recording_generations SET source_expires_at_ms=GREATEST(source_expires_at_ms,v_hold.until_ms),
    expiry_warned=FALSE WHERE recording_id=v_hold.recording_id AND tombstoned_at_ms IS NULL;
  UPDATE data.recording_retention_holds SET applied_at_ms=p_now WHERE request_id=p_request;
  RETURN TRUE;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

CREATE TABLE data.recording_media_objects (
  object_id UUID PRIMARY KEY,
  generation_id UUID NOT NULL REFERENCES data.recording_generations(generation_id),
  storage_operation_id UUID NOT NULL UNIQUE,
  wrapped_dek TEXT NOT NULL,
  kind VARCHAR(24) NOT NULL CHECK (kind IN ('INIT', 'SEGMENT', 'EXPORT', 'AUDIT_COMMAND', 'AUDIT_CLIPBOARD', 'AUDIT_FILE', 'CHECKPOINT','PARSER_CHECKPOINT')),
  sequence BIGINT NOT NULL CHECK (sequence >= 0),
  first_frame BIGINT NOT NULL CHECK (first_frame >= 0),
  end_frame_exclusive BIGINT NOT NULL CHECK (end_frame_exclusive > first_frame),
  start_ms BIGINT NOT NULL CHECK (start_ms >= 0),
  duration_ms BIGINT NOT NULL CHECK (duration_ms >= 0),
  state VARCHAR(16) NOT NULL CHECK (state IN ('WRITING', 'COMMITTED', 'DELETED')),
  expires_at_ms BIGINT NOT NULL,
  created_at_ms BIGINT NOT NULL
);
CREATE UNIQUE INDEX recording_media_objects_live_idx ON data.recording_media_objects(generation_id,kind,sequence)
  WHERE state<>'DELETED';

CREATE TABLE data.recording_audit_events (
  object_id UUID NOT NULL REFERENCES data.recording_media_objects(object_id),
  ordinal INTEGER NOT NULL CHECK(ordinal>=0),
  kind VARCHAR(24) NOT NULL CHECK(kind IN ('INPUT','PASTE','COMMAND_CANDIDATE','CLIPBOARD','SOURCE_GAP','FILE')),
  direction VARCHAR(24) NOT NULL CHECK(direction IN ('client_to_server','server_to_client')),
  first_frame BIGINT NOT NULL CHECK(first_frame>=0),
  end_frame_exclusive BIGINT NOT NULL CHECK(end_frame_exclusive>first_frame),
  event_at_ms BIGINT NOT NULL,
  completeness VARCHAR(16) NOT NULL CHECK(completeness IN ('complete','partial','unsupported','oversized','invalid')),
  reason VARCHAR(64),
  metadata_expires_at_ms BIGINT NOT NULL,
  body_available BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY(object_id,ordinal)
);
CREATE INDEX recording_audit_events_expiry_idx ON data.recording_audit_events(metadata_expires_at_ms);

CREATE TABLE data.recording_deletions (
  operation_id UUID PRIMARY KEY,
  created_at_ms BIGINT NOT NULL,
  completed_at_ms BIGINT
);

CREATE TABLE data.recording_tombstones (
  recording_id VARCHAR(128) PRIMARY KEY REFERENCES data.remote_recordings(recording_id),
  deleted_at_ms BIGINT NOT NULL
);

CREATE TABLE data.recording_tap_cursors (
  session_id VARCHAR(128) PRIMARY KEY,
  source_epoch UUID NOT NULL,
  next_chunk BIGINT NOT NULL CHECK(next_chunk>=0),
  next_frame BIGINT NOT NULL CHECK(next_frame>=0),
  connected BOOLEAN NOT NULL,
  gap_first BIGINT,
  gap_end_exclusive BIGINT,
  updated_at_ms BIGINT NOT NULL
);

CREATE TABLE data.recording_consumer_cursors (
  generation_id UUID NOT NULL REFERENCES data.recording_generations(generation_id),
  kind VARCHAR(16) NOT NULL CHECK(kind IN ('PARSE','PREVIEW','EXPORT')),
  next_chunk BIGINT NOT NULL CHECK(next_chunk>=0),
  next_frame BIGINT NOT NULL CHECK(next_frame>=0),
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY(generation_id,kind)
);

CREATE OR REPLACE FUNCTION api.recordings_v2_tap_cursor(
  p_session TEXT,p_epoch UUID,p_chunk BIGINT,p_frame BIGINT,p_connected BOOLEAN,p_now BIGINT
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_session IS NULL OR p_epoch IS NULL OR p_chunk IS NULL OR p_chunk<0
    OR p_frame IS NULL OR p_frame<0 OR ((p_chunk=0)<>(p_frame=0))
    OR p_connected IS NULL OR p_now IS NULL OR p_now<0 THEN RETURN FALSE; END IF;
  INSERT INTO data.recording_tap_cursors VALUES(p_session,p_epoch,p_chunk,p_frame,p_connected,
    CASE WHEN p_frame>1 THEN 1 END,CASE WHEN p_frame>1 THEN p_frame END,p_now)
  ON CONFLICT(session_id) DO UPDATE SET next_chunk=p_chunk,next_frame=p_frame,connected=p_connected,
    gap_first=CASE WHEN p_connected AND NOT data.recording_tap_cursors.connected
      AND p_frame>data.recording_tap_cursors.next_frame THEN
        LEAST(COALESCE(data.recording_tap_cursors.gap_first,data.recording_tap_cursors.next_frame),data.recording_tap_cursors.next_frame)
      ELSE data.recording_tap_cursors.gap_first END,
    gap_end_exclusive=CASE WHEN p_connected AND NOT data.recording_tap_cursors.connected
      AND p_frame>data.recording_tap_cursors.next_frame THEN p_frame ELSE data.recording_tap_cursors.gap_end_exclusive END,
    updated_at_ms=p_now
  WHERE data.recording_tap_cursors.source_epoch=p_epoch AND data.recording_tap_cursors.next_chunk<=p_chunk
    AND data.recording_tap_cursors.next_frame<=p_frame;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.recordings_v2_consumer_progress(p_job UUID,p_lease UUID,p_chunk BIGINT,p_frame BIGINT,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
DECLARE v_job data.recording_jobs;
BEGIN
  IF p_chunk IS NULL OR p_chunk<0 OR p_frame IS NULL OR p_frame<0
    OR NOT api.recordings_v2_renew(p_job,p_lease,p_now) THEN RETURN FALSE; END IF;
  SELECT * INTO v_job FROM data.recording_jobs WHERE job_id=p_job;
  IF NOT EXISTS(SELECT 1 FROM data.recording_generations WHERE generation_id=v_job.generation_id
    AND durable_next_frame>=p_frame AND next_raw_chunk>=p_chunk) THEN RETURN FALSE; END IF;
  INSERT INTO data.recording_consumer_cursors VALUES(v_job.generation_id,v_job.kind,p_chunk,p_frame,p_now)
    ON CONFLICT(generation_id,kind) DO UPDATE SET next_chunk=GREATEST(data.recording_consumer_cursors.next_chunk,p_chunk),
      next_frame=GREATEST(data.recording_consumer_cursors.next_frame,p_frame),updated_at_ms=p_now;
  IF v_job.kind='PARSE' THEN
    UPDATE data.recording_tap_cursors AS cursor SET gap_first=NULL,gap_end_exclusive=NULL
      FROM data.remote_recordings AS recording JOIN data.recording_generations AS generation USING(recording_id)
      WHERE generation.generation_id=v_job.generation_id AND recording.session_id=cursor.session_id
        AND cursor.gap_end_exclusive<=p_frame;
  END IF;
  RETURN TRUE;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

-- 只延长仍有效的播放授权；不修改任何对象保留期，不允许过期票据复活。
CREATE OR REPLACE FUNCTION api.recordings_v2_authorize_playback(
  p_recording TEXT,p_hash TEXT,p_session TEXT,p_user TEXT,p_now BIGINT,p_max BIGINT,p_idle BIGINT
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_now IS NULL OR p_now<0 OR p_max IS NULL OR p_max NOT BETWEEN 60000 AND 86400000
    OR p_idle IS NULL OR p_idle NOT BETWEEN 1000 AND 3600000 THEN RETURN FALSE; END IF;
  UPDATE data.recording_playback_tokens AS token SET expires_at=LEAST(
      token.created_at+p_max,GREATEST(token.expires_at,p_now+p_idle))
    FROM data.remote_recordings AS recording
    WHERE token.tenant_id=data.session_tenant() AND recording.tenant_id=token.tenant_id
      AND p_user=nullif(current_setting('adms.actor_id',true),'') AND token.recording_id=p_recording AND token.token_hash=p_hash AND token.main_session_id=p_session
      AND token.user_id=p_user AND recording.user_id=p_user AND recording.recording_id=p_recording
      AND EXISTS (SELECT FROM data.user_resources g WHERE (g.tenant_id,g.user_id,g.device_id)=(recording.tenant_id,recording.user_id,recording.device_id))
      AND token.expires_at>p_now AND token.created_at+p_max>p_now
      AND NOT EXISTS(SELECT 1 FROM data.recording_tombstones WHERE recording_id=p_recording);
  RETURN FOUND;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recordings_v2_source_incomplete(p_recording TEXT,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_recording IS NULL OR p_now IS NULL OR p_now<0 THEN RETURN FALSE; END IF;
  UPDATE data.remote_recordings AS recording SET state='FAILED',finished_at=p_now,failure_reason='SOURCE_INCOMPLETE'
    WHERE recording_id=p_recording AND state IN ('STARTING','RECORDING')
      AND NOT EXISTS(SELECT 1 FROM data.remote_sessions AS session WHERE (session.tenant_id,session.session_id)=(recording.tenant_id,recording.session_id)
        AND session.state NOT IN ('CLOSED','FAILED') AND session.expires_at>=p_now);
  IF NOT FOUND THEN RETURN FALSE; END IF;
  PERFORM 1 FROM data.recording_generations WHERE recording_id=p_recording
    ORDER BY generation_id FOR UPDATE;
  UPDATE data.recording_jobs AS job SET state='FAILED',error_code='SOURCE_INCOMPLETE',
    lease_token=NULL,lease_expires_at_ms=NULL,updated_at_ms=p_now
    FROM data.recording_generations AS generation WHERE generation.recording_id=p_recording
      AND generation.generation_id=job.generation_id;
  UPDATE data.recording_generations SET state='FAILED',audit_finished=FALSE,updated_at_ms=p_now
    WHERE recording_id=p_recording;
  RETURN TRUE;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recordings_v2_enqueue(
  p_generation UUID, p_recording TEXT, p_now BIGINT, p_raw_days INT, p_preview_days INT, p_source_expiry BIGINT
) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data AS $$
DECLARE v_owner TEXT; v_finished BIGINT;
BEGIN
  IF p_generation IS NULL OR p_recording IS NULL OR p_now IS NULL OR p_now < 0
      OR (p_raw_days IS NOT NULL AND p_raw_days NOT BETWEEN 1 AND 36500)
      OR (p_preview_days IS NOT NULL AND p_preview_days NOT BETWEEN 1 AND 36500) THEN
    RAISE EXCEPTION 'invalid_recording_task' USING ERRCODE = '22023';
  END IF;
  SELECT user_id, finished_at INTO v_owner, v_finished FROM data.remote_recordings
    WHERE recording_id = p_recording AND state IN ('RECORDING','PENDING_REPLICATION', 'COMPLETED')
      AND NOT EXISTS(SELECT 1 FROM data.recording_tombstones WHERE recording_id=p_recording);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'recording_not_sealed' USING ERRCODE = '55000';
  END IF;
  INSERT INTO data.recording_generations (generation_id, recording_id, profile_version, state,
    source_expires_at_ms, preview_expires_at_ms, source_finished, created_at_ms, updated_at_ms)
  VALUES (p_generation, p_recording, 1, 'QUEUED', COALESCE(p_source_expiry,COALESCE(v_finished,p_now+86400000) + p_raw_days::BIGINT * 86400000,9223372036854775807),
    COALESCE(COALESCE(v_finished,p_now+86400000) + p_preview_days::BIGINT * 86400000,9223372036854775807), v_finished IS NOT NULL, p_now, p_now)
  ON CONFLICT (recording_id, profile_version) WHERE superseded_by IS NULL DO UPDATE SET
    source_finished=data.recording_generations.source_finished OR v_finished IS NOT NULL,
    source_expires_at_ms=CASE WHEN NOT data.recording_generations.source_finished AND v_finished IS NOT NULL
      THEN COALESCE(p_source_expiry,v_finished+p_raw_days::BIGINT*86400000,9223372036854775807) ELSE data.recording_generations.source_expires_at_ms END,
    preview_expires_at_ms=CASE WHEN NOT data.recording_generations.source_finished AND v_finished IS NOT NULL
      THEN COALESCE(v_finished+p_preview_days::BIGINT*86400000,9223372036854775807) ELSE data.recording_generations.preview_expires_at_ms END;
  INSERT INTO data.recording_jobs (job_id, generation_id, owner_id, kind, priority, state,
      available_at_ms, created_at_ms, updated_at_ms)
  SELECT gen_random_uuid(), generation.generation_id, v_owner, kind, 1, 'PENDING', p_now, p_now, p_now
  FROM data.recording_generations AS generation CROSS JOIN (VALUES ('PARSE'), ('PREVIEW')) AS kinds(kind)
  WHERE generation.recording_id = p_recording AND profile_version = 1 AND superseded_by IS NULL
    -- 媒体代次切换不重建来源审计，避免重复正文与覆盖状态丢失。
    AND (kind <> 'PARSE' OR NOT EXISTS (
      SELECT 1 FROM data.recording_jobs AS existing JOIN data.recording_generations AS previous USING(generation_id)
      WHERE previous.recording_id=p_recording AND existing.kind='PARSE'))
  ON CONFLICT (generation_id, kind) DO NOTHING;
END;
$$;

-- fencing token 每次领取更新，旧 worker 不能凭过期租约提交或复活删除对象。
CREATE OR REPLACE FUNCTION api.recordings_v2_release(p_job UUID,p_lease UUID,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_job IS NULL OR p_lease IS NULL OR p_now IS NULL OR p_now<0 THEN RETURN FALSE; END IF;
  UPDATE data.recording_jobs AS job SET state='PENDING',lease_token=NULL,lease_expires_at_ms=NULL,
    available_at_ms=p_now,updated_at_ms=p_now,attempts=GREATEST(attempts-1,0)
    FROM data.recording_generations AS generation
    WHERE job.job_id=p_job AND job.lease_token=p_lease AND job.state='RUNNING'
      AND job.lease_expires_at_ms>p_now AND generation.generation_id=job.generation_id
      AND generation.tombstoned_at_ms IS NULL
      AND CASE WHEN job.kind='EXPORT' THEN generation.preview_expires_at_ms
        ELSE generation.source_expires_at_ms END>p_now;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.recordings_v2_claim(p_now BIGINT, p_lease UUID, p_kind TEXT)
RETURNS SETOF data.recording_jobs LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, data AS $$
DECLARE v_generation UUID;
BEGIN
  IF p_now IS NULL OR p_now < 0 OR p_lease IS NULL OR p_kind IS NULL
      OR p_kind NOT IN ('PARSE', 'PREVIEW', 'EXPORT') THEN
    RAISE EXCEPTION 'invalid_recording_claim' USING ERRCODE = '22023';
  END IF;
  -- 领取事务很短；按任务类别串行更新轮转位置，避免并发领取绕过拥有者公平性。
  PERFORM pg_advisory_xact_lock(74621,CASE p_kind WHEN 'PARSE' THEN 1 WHEN 'PREVIEW' THEN 2 ELSE 3 END);
  -- 包括领取前维护也必须先锁代次；跳过忙代次且限制批量，不能先更新 job 再回写 generation。
  FOR v_generation IN
    SELECT generation.generation_id FROM data.recording_generations AS generation
    WHERE EXISTS(SELECT 1 FROM data.recording_jobs AS job WHERE job.generation_id=generation.generation_id
      AND ((job.state IN ('PENDING','RETRY','RUNNING') AND CASE WHEN job.kind='EXPORT'
        THEN generation.preview_expires_at_ms ELSE generation.source_expires_at_ms END<=p_now)
        OR (job.kind=p_kind AND job.state='RUNNING' AND job.attempts>=8 AND job.lease_expires_at_ms<=p_now)
        OR (job.kind='PREVIEW' AND job.state='FAILED' AND NOT generation.video_finished
          AND generation.state IN ('QUEUED','RUNNING','READY'))))
    ORDER BY generation.generation_id LIMIT 64 FOR UPDATE OF generation SKIP LOCKED
  LOOP
    UPDATE data.recording_jobs AS job SET state='SOURCE_EXPIRED',lease_token=NULL,
      lease_expires_at_ms=NULL,error_code='SOURCE_EXPIRED',updated_at_ms=p_now
      FROM data.recording_generations AS generation
      WHERE generation.generation_id=v_generation AND job.generation_id=v_generation
        AND CASE WHEN job.kind='EXPORT' THEN generation.preview_expires_at_ms
          ELSE generation.source_expires_at_ms END<=p_now AND job.state IN ('PENDING','RETRY','RUNNING');
    UPDATE data.recording_jobs SET state='FAILED',error_code='LEASE_ATTEMPTS_EXHAUSTED',
      lease_token=NULL,lease_expires_at_ms=NULL,updated_at_ms=p_now
      WHERE generation_id=v_generation AND kind=p_kind AND attempts>=8
        AND state='RUNNING' AND lease_expires_at_ms<=p_now;
    UPDATE data.recording_generations AS generation SET state='FAILED',updated_at_ms=p_now
      WHERE generation_id=v_generation AND tombstoned_at_ms IS NULL
        AND state IN ('QUEUED','RUNNING','READY') AND NOT video_finished
        AND EXISTS(SELECT 1 FROM data.recording_jobs AS job WHERE job.generation_id=v_generation
          AND job.kind='PREVIEW' AND job.state='FAILED');
  END LOOP;
  RETURN QUERY WITH candidate AS (
    SELECT job.job_id FROM data.recording_jobs AS job
    JOIN data.recording_generations AS generation USING (generation_id)
    WHERE job.kind = p_kind AND job.attempts < 8 AND generation.tombstoned_at_ms IS NULL
      AND CASE WHEN job.kind = 'EXPORT' THEN generation.preview_expires_at_ms ELSE generation.source_expires_at_ms END > p_now
      AND (job.kind <> 'PREVIEW' OR NOT generation.slice_finished)
      AND (job.kind <> 'PREVIEW' OR generation.source_finished)
      AND (job.kind <> 'EXPORT' OR generation.video_finished)
      AND (job.kind <> 'PARSE' OR NOT generation.audit_finished)
      AND ((job.state IN ('PENDING', 'RETRY') AND job.available_at_ms <= p_now)
        OR (job.state = 'RUNNING' AND job.lease_expires_at_ms <= p_now))
    ORDER BY (SELECT count(*) FROM data.recording_jobs AS busy
        WHERE busy.owner_id = job.owner_id AND busy.state = 'RUNNING' AND busy.lease_expires_at_ms > p_now),
      COALESCE((SELECT last_claim_at_ms FROM data.recording_owner_schedule
        WHERE owner_id=job.owner_id AND kind=p_kind),0),
      CASE WHEN p_now - job.created_at_ms >= 60000 THEN 0 ELSE job.priority END,
      job.created_at_ms
    LIMIT 1 FOR UPDATE OF generation SKIP LOCKED
  ), picked AS (UPDATE data.recording_jobs AS job SET state = 'RUNNING', lease_token = p_lease,
      lease_expires_at_ms = p_now + 120000, attempts = attempts + 1, updated_at_ms = p_now
    FROM candidate WHERE job.job_id = candidate.job_id RETURNING job.*), scheduled AS (
      INSERT INTO data.recording_owner_schedule SELECT owner_id,kind,p_now FROM picked
        ON CONFLICT(tenant_id,owner_id,kind) DO UPDATE SET last_claim_at_ms=EXCLUDED.last_claim_at_ms RETURNING 1
    ) SELECT picked.* FROM picked CROSS JOIN (SELECT count(*) FROM scheduled) AS applied;
END;
$$;

CREATE OR REPLACE FUNCTION api.recordings_v2_renew(p_job UUID, p_lease UUID, p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data AS $$
BEGIN
  -- 全部租约写操作的锁入口：generation → job → object。不能由 renew 先锁 job。
  PERFORM 1 FROM data.recording_generations AS generation
    JOIN data.recording_jobs AS job USING(generation_id)
    WHERE job.job_id=p_job FOR UPDATE OF generation;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  UPDATE data.recording_jobs AS job SET lease_expires_at_ms = p_now + 120000, updated_at_ms = p_now
  FROM data.recording_generations AS generation
  WHERE job.job_id = p_job AND job.lease_token = p_lease AND job.state = 'RUNNING'
    AND job.lease_expires_at_ms > p_now AND generation.generation_id = job.generation_id
    AND generation.tombstoned_at_ms IS NULL
    AND CASE WHEN job.kind = 'EXPORT' THEN generation.preview_expires_at_ms ELSE generation.source_expires_at_ms END > p_now;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.recordings_v2_progress(
  p_job UUID, p_lease UUID, p_chunk BIGINT, p_frame BIGINT, p_now BIGINT
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data AS $$
DECLARE v_generation UUID;
BEGIN
  IF p_chunk < 0 OR p_frame < 0 OR NOT api.recordings_v2_renew(p_job, p_lease, p_now) THEN RETURN FALSE; END IF;
  SELECT generation_id INTO v_generation FROM data.recording_jobs WHERE job_id = p_job;
  UPDATE data.recording_generations SET next_raw_chunk = GREATEST(next_raw_chunk, p_chunk),
      processed_next_frame = GREATEST(processed_next_frame, p_frame),
      durable_next_frame = GREATEST(durable_next_frame, p_frame), updated_at_ms = p_now
  WHERE generation_id = v_generation;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.recordings_v2_finish_job(
  p_job UUID, p_lease UUID, p_error TEXT, p_now BIGINT
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data AS $$
BEGIN
  IF p_error IS NOT NULL AND p_error !~ '^[A-Z_]{1,64}$' THEN RETURN FALSE; END IF;
  IF NOT api.recordings_v2_renew(p_job, p_lease, p_now) THEN RETURN FALSE; END IF;
  UPDATE data.recording_jobs AS job SET state = CASE
      WHEN p_error IS NULL AND kind = 'PARSE' AND EXISTS (
        SELECT 1 FROM data.recording_generations WHERE generation_id=job.generation_id AND NOT audit_finished
      ) THEN 'PENDING'
      WHEN p_error IS NULL AND kind = 'PREVIEW' AND EXISTS (
        SELECT 1 FROM data.recording_generations AS generation
        WHERE generation.generation_id = job.generation_id
          AND NOT generation.video_finished AND NOT generation.slice_finished
      ) THEN 'PENDING'
      WHEN p_error IS NULL THEN 'COMPLETED'
      WHEN attempts >= 8 THEN 'FAILED' ELSE 'RETRY' END,
    available_at_ms = p_now + 5000, attempts=CASE WHEN p_error IS NULL THEN 0 ELSE attempts END,
    error_code = p_error, lease_token = NULL,
    lease_expires_at_ms = NULL, updated_at_ms = p_now WHERE job_id = p_job;
  UPDATE data.recording_generations AS generation SET state='FAILED',updated_at_ms=p_now
    FROM data.recording_jobs AS job WHERE job.job_id=p_job AND job.generation_id=generation.generation_id
      AND job.kind='PREVIEW' AND job.state='FAILED' AND NOT generation.video_finished
      AND generation.tombstoned_at_ms IS NULL;
  RETURN TRUE;
END;
$$;

-- 运维显式重排单个耗尽任务；不修改来源期限、媒体对象、审计游标或编码代次。
CREATE OR REPLACE FUNCTION api.recordings_v2_requeue(p_job UUID,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
DECLARE v_generation UUID; v_kind TEXT;
BEGIN
  IF p_job IS NULL OR p_now IS NULL OR p_now<0 THEN RETURN FALSE; END IF;
  PERFORM 1 FROM data.recording_generations AS generation
    JOIN data.recording_jobs AS job USING(generation_id)
    WHERE job.job_id=p_job FOR UPDATE OF generation;
  SELECT job.generation_id,job.kind INTO v_generation,v_kind FROM data.recording_jobs AS job
    JOIN data.recording_generations AS generation USING(generation_id)
    WHERE job.job_id=p_job AND job.state='FAILED' AND generation.tombstoned_at_ms IS NULL
      AND generation.superseded_by IS NULL AND generation.source_finished
      AND CASE WHEN job.kind='EXPORT' THEN generation.preview_expires_at_ms ELSE generation.source_expires_at_ms END>p_now
    FOR UPDATE OF job;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  UPDATE data.recording_jobs SET state='PENDING',attempts=0,error_code=NULL,lease_token=NULL,
    lease_expires_at_ms=NULL,available_at_ms=p_now,updated_at_ms=p_now WHERE job_id=p_job;
  IF v_kind='PREVIEW' THEN
    UPDATE data.recording_generations SET state='QUEUED',slice_finished=FALSE,updated_at_ms=p_now
      WHERE generation_id=v_generation AND NOT video_finished;
  END IF;
  RETURN TRUE;
END;
$$;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recordings_v2_parser_progress(p_job UUID,p_lease UUID,p_complete BOOLEAN,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_complete IS NULL OR NOT api.recordings_v2_renew(p_job,p_lease,p_now) THEN RETURN FALSE; END IF;
  UPDATE data.recording_generations AS generation SET audit_finished=p_complete
    FROM data.recording_jobs AS job WHERE job.job_id=p_job AND job.kind='PARSE'
      AND job.generation_id=generation.generation_id AND (NOT p_complete OR generation.source_finished);
  RETURN FOUND;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recordings_v2_audit_index(
  p_job UUID,p_lease UUID,p_object UUID,p_entries JSONB,p_days INT,p_now BIGINT
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
DECLARE v_object data.recording_media_objects; v_entry JSONB;
BEGIN
  IF p_days IS NULL OR p_days NOT BETWEEN 1 AND 3650 OR p_entries IS NULL
    OR jsonb_typeof(p_entries)<>'array' OR jsonb_array_length(p_entries) NOT BETWEEN 1 AND 32
    OR NOT api.recordings_v2_renew(p_job,p_lease,p_now) THEN RETURN FALSE; END IF;
  SELECT object.* INTO v_object FROM data.recording_media_objects AS object
    JOIN data.recording_jobs AS job USING(generation_id)
    WHERE job.job_id=p_job AND job.kind='PARSE' AND object.object_id=p_object
      AND object.kind IN ('AUDIT_COMMAND','AUDIT_CLIPBOARD','AUDIT_FILE') AND object.state='COMMITTED';
  IF NOT FOUND THEN RETURN FALSE; END IF;
  FOR v_entry IN SELECT value FROM jsonb_array_elements(p_entries) LOOP
    IF jsonb_typeof(v_entry)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(v_entry))<>9
      OR NOT (v_entry ?& ARRAY['ordinal','kind','direction','firstFrame','endFrameExclusive','timestampMs','completeness','reason','bodyAvailable'])
      OR jsonb_typeof(v_entry->'bodyAvailable') IS DISTINCT FROM 'boolean'
      OR v_entry->>'ordinal' IS NULL OR (v_entry->>'ordinal')::BIGINT NOT BETWEEN 0 AND 100000
      OR v_entry->>'kind' IS NULL OR v_entry->>'kind' NOT IN ('INPUT','PASTE','COMMAND_CANDIDATE','CLIPBOARD','SOURCE_GAP','FILE')
      OR (v_entry->>'kind'='CLIPBOARD')<>(v_object.kind='AUDIT_CLIPBOARD')
      OR (v_entry->>'kind'='FILE')<>(v_object.kind='AUDIT_FILE')
      OR v_entry->>'direction' IS NULL OR v_entry->>'direction' NOT IN ('client_to_server','server_to_client')
      OR v_entry->>'firstFrame' IS NULL OR (v_entry->>'firstFrame')::BIGINT<v_object.first_frame
      OR v_entry->>'endFrameExclusive' IS NULL OR (v_entry->>'endFrameExclusive')::BIGINT>v_object.end_frame_exclusive
      OR (v_entry->>'endFrameExclusive')::BIGINT<=(v_entry->>'firstFrame')::BIGINT
      OR v_entry->>'timestampMs' IS NULL OR (v_entry->>'timestampMs')::BIGINT NOT BETWEEN 0 AND p_now+30000
      OR v_entry->>'completeness' IS NULL OR v_entry->>'completeness' NOT IN ('complete','partial','unsupported','oversized','invalid')
      OR (v_entry->>'reason' IS NOT NULL AND v_entry->>'reason' !~ '^[a-z_]{1,64}$')
      THEN RAISE EXCEPTION 'invalid_recording_audit_index' USING ERRCODE='22023'; END IF;
    INSERT INTO data.recording_audit_events VALUES(p_object,(v_entry->>'ordinal')::INT,
      v_entry->>'kind',v_entry->>'direction',(v_entry->>'firstFrame')::BIGINT,
      (v_entry->>'endFrameExclusive')::BIGINT,(v_entry->>'timestampMs')::BIGINT,
      v_entry->>'completeness',v_entry->>'reason',(v_entry->>'timestampMs')::BIGINT+p_days::BIGINT*86400000,COALESCE((v_entry->>'bodyAvailable')::BOOLEAN,FALSE))
      ON CONFLICT(object_id,ordinal) DO NOTHING;
  END LOOP;
  RETURN TRUE;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recordings_v2_media_progress(p_job UUID,p_lease UUID,p_complete BOOLEAN,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data AS $$
BEGIN
  IF p_complete IS NULL OR NOT api.recordings_v2_renew(p_job,p_lease,p_now) THEN RETURN FALSE; END IF;
  UPDATE data.recording_generations AS generation SET slice_finished=(p_complete OR generated_ms >= target_ms),
      video_finished=p_complete,updated_at_ms=p_now
    FROM data.recording_jobs AS job WHERE job.job_id=p_job AND job.kind='PREVIEW'
      AND job.generation_id=generation.generation_id;
  RETURN FOUND;
END;
$$;

-- 低水位触发、高水位停止。同一 generation 去重，不为每个观看者创建作业。
CREATE OR REPLACE FUNCTION api.recordings_v2_watch(p_recording TEXT,p_now BIGINT,p_position BIGINT,p_low BIGINT,p_high BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog,data AS $$
DECLARE v_generation UUID; v_generated BIGINT; v_finished BOOLEAN;
BEGIN
  IF p_recording IS NULL OR p_now IS NULL OR p_position IS NULL OR p_position < 0
    OR p_position > 86400000 OR p_low NOT BETWEEN 1000 AND 120000
    OR p_high <= p_low OR p_high > 120000 THEN RETURN FALSE; END IF;
  SELECT generation_id,generated_ms,video_finished INTO v_generation,v_generated,v_finished
    FROM data.recording_generations WHERE recording_id=p_recording AND tombstoned_at_ms IS NULL AND superseded_by IS NULL
      AND source_expires_at_ms>p_now FOR UPDATE;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  IF NOT v_finished AND v_generated < p_position+p_low THEN
    UPDATE data.recording_generations SET target_ms=GREATEST(target_ms,p_position+p_high),
      slice_finished=FALSE,updated_at_ms=p_now WHERE generation_id=v_generation;
    UPDATE data.recording_jobs SET state=CASE WHEN state='COMPLETED' THEN 'PENDING' ELSE state END,
      priority=0,attempts=CASE WHEN state='COMPLETED' THEN 0 ELSE attempts END,
      available_at_ms=p_now,updated_at_ms=p_now WHERE generation_id=v_generation AND kind='PREVIEW'
      AND state NOT IN ('CANCELLED','FAILED','SOURCE_EXPIRED');
  END IF;
  RETURN TRUE;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

-- 立即请求导出会推进整片生成；只有视频完整后才能领取 EXPORT，不拼接残片。
CREATE OR REPLACE FUNCTION api.recordings_v2_export(p_recording TEXT, p_owner TEXT, p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data AS $$
DECLARE v_generation UUID; v_finished BOOLEAN; v_source_expiry BIGINT;
BEGIN
  IF p_recording IS NULL OR p_owner IS NULL OR p_now IS NULL OR p_now<0 THEN RETURN FALSE; END IF;
  SELECT generation.generation_id,generation.video_finished,generation.source_expires_at_ms
    INTO v_generation,v_finished,v_source_expiry FROM data.recording_generations AS generation
    JOIN data.remote_recordings AS recording USING (recording_id)
    WHERE recording.recording_id = p_recording AND recording.user_id = p_owner
      AND generation.tombstoned_at_ms IS NULL
      AND generation.superseded_by IS NULL
      AND generation.preview_expires_at_ms > p_now FOR UPDATE OF generation;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  IF NOT v_finished THEN
    IF v_source_expiry<=p_now THEN RETURN FALSE; END IF;
    UPDATE data.recording_generations SET target_ms=86400000,slice_finished=FALSE,updated_at_ms=p_now
      WHERE generation_id=v_generation;
    UPDATE data.recording_jobs SET state=CASE WHEN state='COMPLETED' THEN 'PENDING' ELSE state END,
      priority=0,available_at_ms=p_now,updated_at_ms=p_now
      WHERE generation_id=v_generation AND kind='PREVIEW'
        AND state NOT IN ('CANCELLED','FAILED','SOURCE_EXPIRED');
    IF NOT FOUND THEN RETURN FALSE; END IF;
  END IF;
  UPDATE data.recording_media_objects SET state='DELETED'
    WHERE generation_id=v_generation AND kind='EXPORT' AND expires_at_ms<=p_now;
  INSERT INTO data.recording_jobs(job_id,generation_id,owner_id,kind,priority,state,
    available_at_ms,created_at_ms,updated_at_ms)
    VALUES(gen_random_uuid(),v_generation,p_owner,'EXPORT',0,'PENDING',p_now,p_now,p_now)
    ON CONFLICT(generation_id,kind) DO UPDATE SET state='PENDING',attempts=0,
      available_at_ms=p_now,updated_at_ms=p_now,error_code=NULL
    WHERE data.recording_jobs.state='COMPLETED' AND NOT EXISTS(
      SELECT 1 FROM data.recording_media_objects WHERE generation_id=v_generation
        AND kind='EXPORT' AND state='COMMITTED' AND expires_at_ms>p_now);
  RETURN TRUE;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

-- 软件恢复使用独立代次，旧已提交媒体保留至新代次首段可用，不混合初始化段。
CREATE OR REPLACE FUNCTION api.recordings_v2_encoder_failed(p_job UUID,p_lease UUID,p_next UUID,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
DECLARE v_previous data.recording_generations; v_owner TEXT; v_export BOOLEAN;
BEGIN
  IF p_next IS NULL OR NOT api.recordings_v2_renew(p_job,p_lease,p_now) THEN RETURN FALSE; END IF;
  SELECT generation.* INTO v_previous FROM data.recording_generations AS generation
    JOIN data.recording_jobs AS job USING(generation_id)
    WHERE job.job_id=p_job AND job.kind='PREVIEW' AND generation.superseded_by IS NULL
      AND generation.encoder IN ('nvenc','qsv','vaapi') FOR UPDATE OF generation;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  SELECT owner_id INTO v_owner FROM data.recording_jobs WHERE job_id=p_job;
  SELECT EXISTS(SELECT 1 FROM data.recording_jobs WHERE generation_id=v_previous.generation_id
    AND kind='EXPORT' AND state NOT IN ('CANCELLED','FAILED')) INTO v_export;
  UPDATE data.recording_generations SET superseded_by=p_next,updated_at_ms=p_now
    WHERE generation_id=v_previous.generation_id;
  INSERT INTO data.recording_generations(generation_id,recording_id,profile_version,encoder,state,
    source_expires_at_ms,preview_expires_at_ms,durable_next_frame,processed_next_frame,next_raw_chunk,
    target_ms,source_finished,created_at_ms,updated_at_ms)
  VALUES(p_next,v_previous.recording_id,v_previous.profile_version,'openh264','QUEUED',
    v_previous.source_expires_at_ms,v_previous.preview_expires_at_ms,v_previous.durable_next_frame,
    v_previous.processed_next_frame,v_previous.next_raw_chunk,v_previous.target_ms,
    v_previous.source_finished,p_now,p_now);
  UPDATE data.recording_jobs SET state='CANCELLED',lease_token=NULL,lease_expires_at_ms=NULL,
    error_code='ENCODER_FAILED',updated_at_ms=p_now
    WHERE generation_id=v_previous.generation_id AND kind IN ('PREVIEW','EXPORT');
  INSERT INTO data.recording_jobs(job_id,generation_id,owner_id,kind,priority,state,
    available_at_ms,created_at_ms,updated_at_ms)
    SELECT gen_random_uuid(),p_next,v_owner,kind,0,'PENDING',p_now,p_now,p_now
    FROM (VALUES('PREVIEW'),('EXPORT')) AS kinds(kind) WHERE kind='PREVIEW' OR v_export;
  RETURN TRUE;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recordings_v2_export_expiry(p_job UUID,p_lease UUID,p_object UUID,p_expiry BIGINT,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_expiry IS NULL OR p_expiry<=p_now OR NOT api.recordings_v2_renew(p_job,p_lease,p_now)
    THEN RETURN FALSE; END IF;
  UPDATE data.recording_media_objects AS object SET expires_at_ms=p_expiry
    FROM data.recording_jobs AS job WHERE job.job_id=p_job AND job.kind='EXPORT'
      AND object.generation_id=job.generation_id AND object.object_id=p_object
      AND object.kind='EXPORT' AND object.state='WRITING' AND object.expires_at_ms>=p_expiry;
  RETURN FOUND;
END;
$$;

-- 固定批次维护；来源到期不受观看或重试影响，原件到期前一天仅提升任务优先级。
CREATE OR REPLACE FUNCTION api.recordings_v2_housekeeping(p_now BIGINT)
RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
DECLARE v_warned BIGINT=0; v_changed BIGINT; v_generation UUID;
BEGIN
  IF p_now IS NULL OR p_now<0 THEN RAISE EXCEPTION 'invalid_recording_time'; END IF;
  FOR v_generation IN
    SELECT generation.generation_id FROM data.recording_generations AS generation
    WHERE (NOT expiry_warned AND source_expires_at_ms>p_now AND source_expires_at_ms<=p_now+86400000
      AND tombstoned_at_ms IS NULL)
      OR (source_expires_at_ms<=p_now AND NOT video_finished AND state NOT IN ('SOURCE_EXPIRED','DELETED'))
      OR EXISTS(SELECT 1 FROM data.recording_jobs AS job WHERE job.generation_id=generation.generation_id
        AND job.state IN ('PENDING','RETRY','RUNNING') AND CASE WHEN job.kind='EXPORT'
          THEN generation.preview_expires_at_ms ELSE generation.source_expires_at_ms END<=p_now)
    ORDER BY generation.generation_id LIMIT 64 FOR UPDATE OF generation SKIP LOCKED
  LOOP
    UPDATE data.recording_generations SET expiry_warned=TRUE WHERE generation_id=v_generation
      AND NOT expiry_warned AND source_expires_at_ms>p_now AND source_expires_at_ms<=p_now+86400000
      AND tombstoned_at_ms IS NULL;
    IF FOUND THEN
      UPDATE data.recording_jobs SET priority=0,available_at_ms=LEAST(available_at_ms,p_now)
        WHERE generation_id=v_generation AND state IN ('PENDING','RETRY');
      GET DIAGNOSTICS v_changed=ROW_COUNT;
      v_warned=v_warned+v_changed;
    END IF;
    UPDATE data.recording_generations SET state='SOURCE_EXPIRED',updated_at_ms=p_now
      WHERE generation_id=v_generation AND source_expires_at_ms<=p_now AND NOT video_finished
        AND state NOT IN ('SOURCE_EXPIRED','DELETED');
    UPDATE data.recording_jobs AS job SET state='SOURCE_EXPIRED',error_code='SOURCE_EXPIRED',
      lease_token=NULL,lease_expires_at_ms=NULL,updated_at_ms=p_now
      FROM data.recording_generations AS generation
      WHERE generation.generation_id=v_generation AND job.generation_id=v_generation
        AND job.state IN ('PENDING','RETRY','RUNNING') AND CASE WHEN job.kind='EXPORT'
          THEN generation.preview_expires_at_ms ELSE generation.source_expires_at_ms END<=p_now;
  END LOOP;
  UPDATE data.recording_retention_holds SET cancelled_at_ms=p_now
    WHERE applied_at_ms IS NULL AND cancelled_at_ms IS NULL AND (until_ms<=p_now
      OR EXISTS(SELECT 1 FROM data.recording_tombstones WHERE recording_id=recording_retention_holds.recording_id));
  DELETE FROM data.recording_audit_events WHERE (object_id,ordinal) IN (
    SELECT object_id,ordinal FROM data.recording_audit_events WHERE metadata_expires_at_ms<=p_now
      ORDER BY metadata_expires_at_ms LIMIT 256);
  DELETE FROM data.recording_deletions WHERE operation_id IN (
    SELECT operation_id FROM data.recording_deletions WHERE completed_at_ms<p_now-86400000 LIMIT 64);
  RETURN v_warned;
END;
$$;

CREATE OR REPLACE FUNCTION api.recordings_v2_delete(p_recording TEXT,p_owner TEXT,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_recording IS NULL OR p_owner IS NULL OR p_now IS NULL OR p_now<0 THEN RETURN FALSE; END IF;
  PERFORM 1 FROM data.remote_recordings WHERE recording_id=p_recording AND user_id=p_owner
    AND state IN ('COMPLETED','PENDING_REPLICATION','FAILED') FOR UPDATE;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  PERFORM 1 FROM data.recording_generations WHERE recording_id=p_recording
    ORDER BY generation_id FOR UPDATE;
  INSERT INTO data.recording_tombstones(recording_id,deleted_at_ms) VALUES(p_recording,p_now)
    ON CONFLICT(recording_id) DO NOTHING;
  UPDATE data.recording_generations SET tombstoned_at_ms=COALESCE(tombstoned_at_ms,p_now),
    state='DELETED',updated_at_ms=p_now WHERE recording_id=p_recording;
  UPDATE data.recording_jobs SET state='CANCELLED',lease_token=NULL,lease_expires_at_ms=NULL,
    updated_at_ms=p_now WHERE generation_id IN (SELECT generation_id FROM data.recording_generations
      WHERE recording_id=p_recording);
  DELETE FROM data.recording_playback_tokens WHERE recording_id=p_recording;
  INSERT INTO data.recording_deletions(operation_id,created_at_ms)
    SELECT storage_operation_id,p_now FROM data.remote_recordings WHERE recording_id=p_recording
    UNION SELECT object.storage_operation_id,p_now FROM data.recording_media_objects AS object
      JOIN data.recording_generations AS generation USING(generation_id) WHERE generation.recording_id=p_recording
    ON CONFLICT(operation_id) DO NOTHING;
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.recordings_v2_deleted(p_operation UUID,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_operation IS NULL OR p_now IS NULL OR p_now<0 THEN RETURN FALSE; END IF;
  UPDATE data.recording_deletions SET completed_at_ms=p_now
    WHERE operation_id=p_operation AND completed_at_ms IS NULL;
  RETURN FOUND;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recordings_v2_encoder(p_generation UUID, p_job UUID, p_lease UUID, p_encoder TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data AS $$
BEGIN
  IF p_encoder NOT IN ('nvenc', 'qsv', 'vaapi', 'openh264')
    OR NOT api.recordings_v2_renew(p_job, p_lease, (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT)
  THEN RETURN FALSE; END IF;
  UPDATE data.recording_generations SET encoder = p_encoder, state = 'RUNNING'
  WHERE generation_id = p_generation AND tombstoned_at_ms IS NULL
    AND (encoder IS NULL OR encoder = p_encoder)
    AND EXISTS (SELECT 1 FROM data.recording_jobs WHERE job_id = p_job AND generation_id = p_generation);
  RETURN FOUND;
END;
$$;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recordings_v2_object(
  p_job UUID, p_lease UUID, p_object UUID, p_operation UUID, p_wrapped TEXT,
  p_kind TEXT, p_sequence BIGINT, p_first BIGINT, p_end BIGINT,
  p_start BIGINT, p_duration BIGINT, p_expiry BIGINT, p_now BIGINT
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data AS $$
DECLARE v_generation UUID;
BEGIN
  IF p_object IS NULL OR p_operation IS NULL OR p_wrapped IS NULL OR length(p_wrapped) > 4096
    OR p_kind NOT IN ('INIT', 'SEGMENT', 'EXPORT', 'AUDIT_COMMAND', 'AUDIT_CLIPBOARD', 'AUDIT_FILE', 'CHECKPOINT','PARSER_CHECKPOINT')
    OR p_sequence < 0 OR p_first < 0 OR p_end <= p_first OR p_start < 0 OR p_duration < 0
    OR p_expiry <= p_now OR NOT api.recordings_v2_renew(p_job, p_lease, p_now) THEN RETURN FALSE; END IF;
  SELECT generation_id INTO v_generation FROM data.recording_jobs WHERE job_id = p_job;
  INSERT INTO data.recording_media_objects(object_id, generation_id, storage_operation_id, wrapped_dek,
    kind, sequence, first_frame, end_frame_exclusive, start_ms, duration_ms, state, expires_at_ms, created_at_ms)
  VALUES (p_object, v_generation, p_operation, p_wrapped, p_kind, p_sequence, p_first, p_end,
    p_start, p_duration, 'WRITING', p_expiry, p_now)
  ON CONFLICT (generation_id, kind, sequence) WHERE state<>'DELETED' DO UPDATE SET
    object_id = EXCLUDED.object_id, storage_operation_id = EXCLUDED.storage_operation_id,
    wrapped_dek = EXCLUDED.wrapped_dek, first_frame = EXCLUDED.first_frame,
    end_frame_exclusive = EXCLUDED.end_frame_exclusive, start_ms = EXCLUDED.start_ms,
    duration_ms = EXCLUDED.duration_ms
  WHERE data.recording_media_objects.state = 'WRITING';
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION api.recordings_v2_commit(p_job UUID, p_lease UUID, p_object UUID, p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, data AS $$
DECLARE v_generation UUID; v_kind TEXT; v_end BIGINT;
BEGIN
  IF NOT api.recordings_v2_renew(p_job, p_lease, p_now) THEN RETURN FALSE; END IF;
  SELECT generation_id INTO v_generation FROM data.recording_jobs WHERE job_id = p_job;
  UPDATE data.recording_media_objects AS object SET state = 'COMMITTED'
  FROM data.recording_generations AS generation
  WHERE object.object_id = p_object AND object.generation_id = v_generation AND object.state = 'WRITING'
    AND generation.generation_id = v_generation AND generation.tombstoned_at_ms IS NULL
    AND object.end_frame_exclusive <= generation.durable_next_frame
    AND object.expires_at_ms > p_now
  RETURNING object.kind, object.start_ms + object.duration_ms INTO v_kind, v_end;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  IF v_kind = 'SEGMENT' THEN
    UPDATE data.recording_generations SET state = 'READY', generated_ms = GREATEST(generated_ms, v_end),
      updated_at_ms = p_now WHERE generation_id = v_generation;
  END IF;
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION api.recordings_v2_codec(p_job UUID,p_lease UUID,p_codec TEXT,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_codec IS NULL OR p_codec !~ '^avc1\.[0-9A-Fa-f]{6}$'
    OR NOT api.recordings_v2_renew(p_job,p_lease,p_now) THEN RETURN FALSE; END IF;
  UPDATE data.recording_generations AS generation SET video_codec=p_codec
    FROM data.recording_jobs AS job WHERE job.job_id=p_job AND job.kind='PREVIEW'
      AND job.generation_id=generation.generation_id
      AND (generation.video_codec IS NULL OR generation.video_codec=p_codec);
  RETURN FOUND;
END;
$$;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;
