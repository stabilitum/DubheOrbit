-- 空库安装：录像归属持续到保留期结束，不随设备、用户或远程会话删除。
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['remote_recordings','recording_playback_tokens','recording_generations',
    'recording_jobs','recording_owner_schedule','recording_media_objects','recording_retention_holds',
    'recording_audit_events','recording_deletions','recording_tombstones','recording_tap_cursors',
    'recording_consumer_cursors'] LOOP
    EXECUTE format('ALTER TABLE data.%I ADD tenant_id uuid NOT NULL DEFAULT data.session_tenant() REFERENCES data.tenants(id)',t);
    EXECUTE format('ALTER TABLE data.%I ENABLE ROW LEVEL SECURITY',t);
    EXECUTE format('ALTER TABLE data.%I FORCE ROW LEVEL SECURITY',t);
    EXECUTE format('CREATE POLICY recording_realm ON data.%I USING (tenant_id=data.session_tenant()) WITH CHECK (tenant_id=data.session_tenant())',t);
  END LOOP;
END $$;
ALTER TABLE data.remote_recordings ADD UNIQUE(tenant_id,recording_id), ADD UNIQUE(tenant_id,session_id);
ALTER TABLE data.recording_playback_tokens ADD FOREIGN KEY(tenant_id,recording_id) REFERENCES data.remote_recordings(tenant_id,recording_id) ON DELETE CASCADE;
ALTER TABLE data.recording_generations ADD UNIQUE(tenant_id,generation_id), ADD FOREIGN KEY(tenant_id,recording_id) REFERENCES data.remote_recordings(tenant_id,recording_id),
  ADD FOREIGN KEY(tenant_id,superseded_by) REFERENCES data.recording_generations(tenant_id,generation_id) DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE data.recording_jobs ADD UNIQUE(tenant_id,job_id), ADD FOREIGN KEY(tenant_id,generation_id) REFERENCES data.recording_generations(tenant_id,generation_id);
ALTER TABLE data.recording_media_objects ADD UNIQUE(tenant_id,object_id), ADD FOREIGN KEY(tenant_id,generation_id) REFERENCES data.recording_generations(tenant_id,generation_id);
ALTER TABLE data.recording_audit_events ADD FOREIGN KEY(tenant_id,object_id) REFERENCES data.recording_media_objects(tenant_id,object_id);
ALTER TABLE data.recording_tap_cursors ADD FOREIGN KEY(tenant_id,session_id) REFERENCES data.remote_recordings(tenant_id,session_id);
ALTER TABLE data.recording_consumer_cursors ADD FOREIGN KEY(tenant_id,generation_id) REFERENCES data.recording_generations(tenant_id,generation_id);
ALTER TABLE data.recording_retention_holds ADD FOREIGN KEY(tenant_id,recording_id) REFERENCES data.remote_recordings(tenant_id,recording_id);
ALTER TABLE data.recording_tombstones ADD FOREIGN KEY(tenant_id,recording_id) REFERENCES data.remote_recordings(tenant_id,recording_id);
ALTER TABLE data.recording_owner_schedule DROP CONSTRAINT recording_owner_schedule_pkey, ADD PRIMARY KEY(tenant_id,owner_id,kind);
CREATE INDEX recording_recent_by_owner ON data.remote_recordings(tenant_id,user_id,created_at DESC);
CREATE INDEX recording_queue_by_tenant ON data.recording_jobs(tenant_id,kind,state,available_at_ms);

-- 路由索引不授予业务账号读取权；仅包含持久记录的标识和归属，不含密钥或媒体状态。
CREATE SCHEMA recording_internal;
REVOKE ALL ON SCHEMA recording_internal FROM PUBLIC;
CREATE TABLE recording_internal.jobs(job_id uuid PRIMARY KEY,tenant_id uuid NOT NULL,
  FOREIGN KEY(tenant_id,job_id) REFERENCES data.recording_jobs(tenant_id,job_id) ON DELETE CASCADE);
CREATE TABLE recording_internal.sessions(session_id text PRIMARY KEY,tenant_id uuid NOT NULL,
  FOREIGN KEY(tenant_id,session_id) REFERENCES data.remote_recordings(tenant_id,session_id) ON DELETE CASCADE);
CREATE FUNCTION recording_internal.route_insert() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
  IF TG_RELID='data.recording_jobs'::regclass THEN
    INSERT INTO recording_internal.jobs VALUES(NEW.job_id,NEW.tenant_id);
  ELSE
    INSERT INTO recording_internal.sessions VALUES(NEW.session_id,NEW.tenant_id);
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER route_job AFTER INSERT ON data.recording_jobs FOR EACH ROW EXECUTE FUNCTION recording_internal.route_insert();
CREATE TRIGGER route_session AFTER INSERT ON data.remote_recordings FOR EACH ROW EXECUTE FUNCTION recording_internal.route_insert();
CREATE FUNCTION api.recording_worker_realm(p_job uuid,p_lease uuid,p_session text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid;
BEGIN
  IF data.session_tenant() IS NOT NULL OR nullif(current_setting('adms.actor_id',true),'') IS NOT NULL OR (p_job IS NULL)<>(p_lease IS NULL)
      OR (p_job IS NULL)=(p_session IS NULL) THEN RETURN NULL; END IF;
  IF p_job IS NOT NULL THEN
    SELECT tenant_id INTO realm FROM recording_internal.jobs WHERE job_id=p_job;
  ELSE
    SELECT tenant_id INTO realm FROM recording_internal.sessions WHERE session_id=p_session;
  END IF;
  IF NOT EXISTS(SELECT FROM data.tenants WHERE id=realm AND enabled) THEN RETURN NULL; END IF;
  PERFORM set_config('adms.tenant_id',realm::text,true);
  IF p_job IS NOT NULL AND NOT EXISTS(SELECT FROM data.recording_jobs WHERE tenant_id=realm AND job_id=p_job
    AND lease_token=p_lease AND state='RUNNING' AND lease_expires_at_ms>(extract(epoch FROM clock_timestamp())*1000)::bigint) THEN realm:=NULL; END IF;
  PERFORM set_config('adms.tenant_id','',true);
  RETURN realm;
END $$;
REVOKE ALL ON FUNCTION api.recording_worker_realm(uuid,uuid,text) FROM PUBLIC;
