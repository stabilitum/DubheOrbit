-- 写入保留请求或删除标记前锁定当前授权，防止与设备转交、角色或套餐撤销交错。
CREATE FUNCTION api.lock_owned_recording_management(p_recording text,p_owner text,p_hold boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE feature constant text := 'feature.remote-connection.recording.manage';
  endpoint text := CASE WHEN p_hold THEN 'POST:/api/v1/remote/recordings/{recordingId}/hold' ELSE 'DELETE:/api/v1/remote/recordings/{recordingId}' END;
BEGIN
  PERFORM FROM data.remote_recordings rec JOIN data.devices d ON (d.tenant_id,d.id)=(rec.tenant_id,rec.device_id)
    JOIN data.user_resources a ON (a.tenant_id,a.device_id)=(d.tenant_id,d.id)
    JOIN data.iam_users u ON (u.tenant_id,u.id)=(a.tenant_id,a.user_id) AND u.status
    JOIN data.iam_user_role_bindings b ON b.user_id=u.id AND b.tenant_id=u.tenant_id
    JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id) AND r.status
    JOIN data.iam_user_groups dept ON (dept.tenant_id,dept.id)=(b.tenant_id,b.group_id) AND dept.status
    JOIN data.iam_role_feature_grants g ON g.role_id=r.id AND g.feature_key=feature
    JOIN data.iam_role_effective_api_grants e ON e.role_id=r.id AND e.api_code=endpoint
    JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(g.feature_key,e.api_code)
    JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
    JOIN data.tenant_package_features f ON f.package_id=t.package_id AND f.feature_key=g.feature_key
    WHERE rec.recording_id=p_recording AND rec.user_id=p_owner AND u.id=p_owner AND d.tenant_id=data.session_tenant() AND u.id=nullif(current_setting('adms.actor_id',true),'')
    ORDER BY r.id,dept.id LIMIT 1 FOR SHARE OF d,a,u,b,r,dept,g,e,l,t,f;
  RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION api.lock_owned_recording_management(text,text,boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recordings_v2_request_hold(p_request UUID,p_recording TEXT,p_owner TEXT,p_until BIGINT,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
DECLARE v_operation UUID;
BEGIN
  IF p_request IS NULL OR p_until IS NULL OR p_now IS NULL OR p_now<0 OR p_until<=p_now
    OR p_until-p_now>30::BIGINT*86400000 THEN RETURN FALSE; END IF;
  IF NOT api.lock_owned_recording_management(p_recording,p_owner,true) THEN RETURN FALSE; END IF;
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

CREATE OR REPLACE FUNCTION api.recordings_v2_delete(p_recording TEXT,p_owner TEXT,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
BEGIN
  IF p_recording IS NULL OR p_owner IS NULL OR p_now IS NULL OR p_now<0 THEN RETURN FALSE; END IF;
  IF NOT api.lock_owned_recording_management(p_recording,p_owner,false) THEN RETURN FALSE; END IF;
  PERFORM 1 FROM data.remote_recordings WHERE recording_id=p_recording AND user_id=p_owner
    AND state IN ('COMPLETED','PENDING_REPLICATION','FAILED') FOR UPDATE;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  IF EXISTS (SELECT FROM data.recording_tombstones WHERE recording_id=p_recording) THEN RETURN FALSE; END IF;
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

-- 只从持久化请求取所有者和存储操作号。锁跨越本地存储 IPC 及结算，撤权与下发有确定顺序。
CREATE FUNCTION api.prepare_recording_hold(p_request uuid,p_now bigint)
RETURNS TABLE(operation_id uuid,until_ms bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE item record; allowed boolean;
BEGIN
  IF current_setting('adms.actor_id',true) IS DISTINCT FROM 'recordings-manager' OR p_now IS NULL THEN RETURN; END IF;
  SELECT r.user_id,r.recording_id,h.operation_id,h.until_ms INTO item
    FROM data.recording_retention_holds h JOIN data.remote_recordings r USING(tenant_id,recording_id)
    WHERE h.tenant_id=data.session_tenant() AND h.request_id=p_request AND h.applied_at_ms IS NULL AND h.cancelled_at_ms IS NULL;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM set_config('adms.actor_id',item.user_id,true);
  allowed:=api.lock_owned_recording_management(item.recording_id,item.user_id,true);
  PERFORM set_config('adms.actor_id','recordings-manager',true);
  PERFORM FROM data.remote_recordings WHERE recording_id=item.recording_id AND tenant_id=data.session_tenant() FOR UPDATE;
  PERFORM FROM data.recording_retention_holds h WHERE h.request_id=p_request AND h.applied_at_ms IS NULL AND h.cancelled_at_ms IS NULL FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  IF NOT allowed OR item.until_ms<=p_now OR EXISTS (SELECT FROM data.recording_tombstones WHERE recording_id=item.recording_id) THEN
    UPDATE data.recording_retention_holds SET cancelled_at_ms=p_now WHERE request_id=p_request;
    RETURN;
  END IF;
  RETURN QUERY SELECT item.operation_id,item.until_ms;
END $$;
REVOKE ALL ON FUNCTION api.prepare_recording_hold(uuid,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.recordings_v2_apply_hold(p_request UUID,p_now BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,data AS $$
DECLARE v_hold data.recording_retention_holds;
BEGIN
  IF NOT EXISTS (SELECT FROM api.prepare_recording_hold(p_request,p_now)) THEN RETURN FALSE; END IF;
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
