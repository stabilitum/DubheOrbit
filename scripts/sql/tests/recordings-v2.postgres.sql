-- 仅临时 CI 数据库执行：租约隔离、幂等登记、固定到期和删除防复活。
BEGIN;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true),set_config('adms.actor_id','owner-test',true);
DO $$
DECLARE v_generation UUID=gen_random_uuid(); v_job UUID; v_lease UUID=gen_random_uuid();
  v_now BIGINT=(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;
BEGIN
  INSERT INTO data.remote_recordings(recording_id,session_id,user_id,device_id,protocol,
    storage_operation_id,wrapped_dek,state,created_at,started_at,finished_at)
    VALUES('rr-retry-contract','rs-retry-contract','owner-retry','dev-retry','ssh',gen_random_uuid(),
      'wrapped','COMPLETED',v_now-10000,v_now-9000,v_now-1000);
  PERFORM api.recordings_v2_enqueue(v_generation,'rr-retry-contract',v_now,7,30,v_now+604800000);
  SELECT job_id INTO v_job FROM api.recordings_v2_claim(v_now,v_lease,'PREVIEW');
  UPDATE data.recording_jobs SET attempts=8 WHERE job_id=v_job;
  PERFORM api.recordings_v2_finish_job(v_job,v_lease,'MEDIA_BROKEN_PIPE',v_now);
  IF (SELECT state FROM data.recording_jobs WHERE job_id=v_job)<>'FAILED'
    OR (SELECT state FROM data.recording_generations WHERE generation_id=v_generation)<>'FAILED'
    THEN RAISE EXCEPTION '耗尽任务与媒体代次状态未同步'; END IF;
  IF NOT api.recordings_v2_requeue(v_job,v_now+1)
    THEN RAISE EXCEPTION '有效失败任务无法重排'; END IF;
  IF api.recordings_v2_requeue(v_job,v_now+1)
    THEN RAISE EXCEPTION '单任务重排缺少状态门禁'; END IF;
  SELECT job_id INTO v_job FROM api.recordings_v2_claim(v_now+1,v_lease,'PREVIEW');
  UPDATE data.recording_jobs SET attempts=8 WHERE job_id=v_job;
  IF NOT api.recordings_v2_release(v_job,v_lease,v_now+1)
    THEN RAISE EXCEPTION '正常停止无法归还租约'; END IF;
  -- 分开 SQL 语句，避免子查询 InitPlan 在有副作用的函数调用前读取旧快照。
  IF (SELECT attempts FROM data.recording_jobs WHERE job_id=v_job)<>7
    THEN RAISE EXCEPTION '正常停止消耗最后一次重试机会'; END IF;
  SELECT job_id INTO v_job FROM api.recordings_v2_claim(v_now+1,v_lease,'PREVIEW');
  UPDATE data.recording_jobs SET attempts=8,lease_expires_at_ms=v_now+2 WHERE job_id=v_job;
  PERFORM api.recordings_v2_claim(v_now+3,gen_random_uuid(),'PREVIEW');
  IF (SELECT state FROM data.recording_jobs WHERE job_id=v_job)<>'FAILED'
    THEN RAISE EXCEPTION '最后一次租约崩溃后任务永久运行'; END IF;
  IF api.recordings_v2_requeue(v_job,v_now+604800001)
    THEN RAISE EXCEPTION '过期来源被重排复活'; END IF;
  IF (SELECT source_expires_at_ms FROM data.recording_generations WHERE generation_id=v_generation)<>v_now+604800000
    THEN RAISE EXCEPTION '重排隐式延长来源期限'; END IF;
  DELETE FROM data.recording_jobs WHERE generation_id=v_generation;
  DELETE FROM data.recording_generations WHERE generation_id=v_generation;
  DELETE FROM data.remote_recordings WHERE recording_id='rr-retry-contract';
END;
$$;
DO $$
DECLARE v_generation UUID=gen_random_uuid();
  v_now BIGINT=(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;
BEGIN
  PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
  INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES('owner-incomplete','owner-incomplete',0,0);
  INSERT INTO data.iam_user_groups(id,code,name,path,depth,created_at,updated_at) VALUES('rec-dept','rec-dept','录像部门','/rec-dept',0,0,0);
  INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES('owner-incomplete','rec-dept',0);
  PERFORM set_config('adms.actor_id','owner-incomplete',true);
  INSERT INTO data.devices(id,name,type,status) VALUES('device-incomplete','device-incomplete','server','online');
  INSERT INTO data.remote_sessions(session_id,main_session_id,user_id,device_id,protocol,state,created_at,expires_at)
    VALUES('rs-incomplete','main-incomplete','owner-incomplete','device-incomplete','ssh','ACTIVE',v_now-1000,v_now+1000);
  INSERT INTO data.remote_recordings(recording_id,session_id,user_id,device_id,protocol,
      storage_operation_id,wrapped_dek,state,created_at,started_at)
    VALUES('rr-incomplete','rs-incomplete','owner-incomplete','device-incomplete','ssh',
      gen_random_uuid(),'wrapped-test','RECORDING',v_now-1000,v_now-900);
  PERFORM api.recordings_v2_enqueue(v_generation,'rr-incomplete',v_now,7,30,v_now+200000);
  IF (SELECT source_expires_at_ms FROM data.recording_generations WHERE generation_id=v_generation)<>v_now+200000
    THEN RAISE EXCEPTION '控制面没有沿用存储已固定的来源期限'; END IF;
  IF api.recordings_v2_source_incomplete('rr-incomplete',v_now)
    THEN RAISE EXCEPTION '仍有效会话被误标为不完整'; END IF;
  UPDATE data.remote_sessions SET state='CLOSED' WHERE session_id='rs-incomplete';
  IF NOT api.recordings_v2_source_incomplete('rr-incomplete',v_now)
    THEN RAISE EXCEPTION '不可恢复来源没有明确终结'; END IF;
  IF EXISTS(SELECT 1 FROM data.recording_jobs WHERE generation_id=v_generation AND
      (state<>'FAILED' OR error_code<>'SOURCE_INCOMPLETE'))
    OR api.recordings_v2_source_incomplete('rr-incomplete',v_now+1)
    THEN RAISE EXCEPTION '不完整来源任务复活或未保留失败原因'; END IF;
  DELETE FROM data.recording_jobs WHERE generation_id=v_generation;
  DELETE FROM data.recording_generations WHERE generation_id=v_generation;
  DELETE FROM data.remote_recordings WHERE recording_id='rr-incomplete';
  DELETE FROM data.remote_sessions WHERE session_id='rs-incomplete';
  PERFORM set_config('adms.actor_id','owner-test',true);
END;
$$;
DO $$
DECLARE v_generation UUID=gen_random_uuid(); v_job UUID; v_lease UUID=gen_random_uuid();
  v_now BIGINT=(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;
BEGIN
  INSERT INTO data.remote_recordings(recording_id,session_id,user_id,device_id,protocol,
    storage_operation_id,wrapped_dek,state,created_at,started_at)
  VALUES('rr-live','rs-live','live-owner','live-device','ssh',gen_random_uuid(),
    'test-wrapped','RECORDING',v_now-10000,v_now-9000);
  PERFORM api.recordings_v2_enqueue(v_generation,'rr-live',v_now,7,30,NULL);
  IF EXISTS(SELECT 1 FROM api.recordings_v2_claim(v_now,gen_random_uuid(),'PREVIEW'))
    THEN RAISE EXCEPTION '活跃来源被提前转码'; END IF;
  FOR counter IN 0..9 LOOP
    SELECT job_id INTO v_job FROM api.recordings_v2_claim(v_now+counter*5000,v_lease,'PARSE');
    IF v_job IS NULL THEN RAISE EXCEPTION '持续解析切片无法领取'; END IF;
    IF NOT api.recordings_v2_parser_progress(v_job,v_lease,FALSE,v_now+counter*5000)
      THEN RAISE EXCEPTION '持续解析进度提交失败'; END IF;
    PERFORM api.recordings_v2_finish_job(v_job,v_lease,NULL,v_now+counter*5000);
    IF (SELECT attempts FROM data.recording_jobs WHERE job_id=v_job)<>0
      THEN RAISE EXCEPTION '成功切片耗尽重试预算'; END IF;
  END LOOP;
  UPDATE data.remote_recordings SET state='COMPLETED',finished_at=v_now+50000 WHERE recording_id='rr-live';
  PERFORM api.recordings_v2_enqueue(gen_random_uuid(),'rr-live',v_now+50000,7,30,NULL);
  IF (SELECT source_expires_at_ms FROM data.recording_generations WHERE generation_id=v_generation)
    <>v_now+50000+7::BIGINT*86400000 THEN RAISE EXCEPTION '结束后未固定来源期限'; END IF;
  SELECT job_id INTO v_job FROM api.recordings_v2_claim(v_now+50000,v_lease,'PARSE');
  IF NOT api.recordings_v2_parser_progress(v_job,v_lease,TRUE,v_now+50000)
    THEN RAISE EXCEPTION '最终解析完成被拒绝'; END IF;
  PERFORM api.recordings_v2_finish_job(v_job,v_lease,NULL,v_now+50000);
  IF (SELECT state FROM data.recording_jobs WHERE job_id=v_job)<>'COMPLETED'
    THEN RAISE EXCEPTION '最终解析仍被重复排队'; END IF;
  DELETE FROM data.recording_jobs WHERE generation_id=v_generation;
  DELETE FROM data.recording_generations WHERE generation_id=v_generation;
  DELETE FROM data.remote_recordings WHERE recording_id='rr-live';
END;
$$;
DO $$
DECLARE v_generation UUID=gen_random_uuid(); v_job UUID; v_lease UUID=gen_random_uuid();
  v_operation UUID=gen_random_uuid(); v_object UUID=gen_random_uuid();
  v_now BIGINT=(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;
BEGIN
  INSERT INTO data.remote_recordings(recording_id,session_id,user_id,device_id,protocol,
    storage_operation_id,wrapped_dek,state,created_at,started_at,finished_at)
  VALUES('rr-v2-test','rs-v2-test','owner-test','device-test','ssh',gen_random_uuid(),
    'test-wrapped','COMPLETED',v_now-10000,v_now-9000,v_now-1000);
  PERFORM api.recordings_v2_enqueue(v_generation,'rr-v2-test',v_now,7,30,NULL);
  PERFORM api.recordings_v2_enqueue(gen_random_uuid(),'rr-v2-test',v_now,7,30,NULL);
  IF api.recordings_v2_request_hold(gen_random_uuid(),'rr-v2-test','wrong-owner',v_now+8::BIGINT*86400000,v_now)
    OR api.recordings_v2_request_hold(gen_random_uuid(),'rr-v2-test','owner-test',v_now+31::BIGINT*86400000,v_now)
    THEN RAISE EXCEPTION '保留授权归属或上限未拒绝'; END IF;
  INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES('owner-test','owner-test',0,0);
  INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES('owner-test','rec-dept',0);
  INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at) VALUES('rec-role','录像管理','rec-role','rec-dept',0,0);
  INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES('owner-test','rec-role','rec-dept',0);
  INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES('rec-role','feature.remote-connection.recording.manage',0);
  INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES
    ('rec-role','POST:/api/v1/remote/recordings/{recordingId}/hold',0),('rec-role','DELETE:/api/v1/remote/recordings/{recordingId}',0);
  INSERT INTO data.devices(id,name,type,status) VALUES('device-test','录像设备','server','online');
  INSERT INTO data.user_resources(user_id,resource_id,device_id) VALUES('owner-test','device-test','device-test');
  PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE is_system),true);
  IF api.recordings_v2_delete('rr-v2-test','owner-test',v_now) OR api.recordings_v2_request_hold(gen_random_uuid(),'rr-v2-test','owner-test',v_now+8::bigint*86400000,v_now)
    THEN RAISE EXCEPTION '其他租户上下文可管理录像'; END IF;
  PERFORM set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
  IF NOT api.recordings_v2_request_hold(gen_random_uuid(),'rr-v2-test','owner-test',v_now+8::BIGINT*86400000,v_now)
    THEN RAISE EXCEPTION '当前授权不能提出保留申请'; END IF;
  INSERT INTO data.device_access_rules(user_id,device_id,action,effect) VALUES('owner-test','device-test','manage','deny');
  IF api.recordings_v2_request_hold(gen_random_uuid(),'rr-v2-test','owner-test',v_now+8::BIGINT*86400000,v_now)
    OR api.recordings_v2_delete('rr-v2-test','owner-test',v_now) THEN RAISE EXCEPTION '撤回设备授权后仍能管理录像'; END IF;
  PERFORM set_config('adms.actor_id','recordings-manager',true);
  IF EXISTS(SELECT FROM api.prepare_recording_hold((SELECT request_id FROM data.recording_retention_holds WHERE recording_id='rr-v2-test'),v_now))
    OR current_setting('adms.actor_id')<>'recordings-manager' THEN RAISE EXCEPTION '排队后撤权仍可下发或残留身份'; END IF;
  IF NOT EXISTS(SELECT FROM data.recording_retention_holds WHERE recording_id='rr-v2-test' AND cancelled_at_ms=v_now AND applied_at_ms IS NULL)
    THEN RAISE EXCEPTION '撤权没有持久化取消保留请求'; END IF;
  PERFORM set_config('adms.actor_id','owner-test',true);
  DELETE FROM data.device_access_rules WHERE user_id='owner-test' AND device_id='device-test' AND action='manage' AND effect='deny';
  PERFORM set_config('adms.actor_id','owner-incomplete',true);
  IF api.recordings_v2_delete('rr-v2-test','owner-test',v_now) THEN RAISE EXCEPTION '允许代替录像所有者删除'; END IF;
  PERFORM set_config('adms.actor_id','owner-test',true);
  IF NOT api.recordings_v2_request_hold(gen_random_uuid(),'rr-v2-test','owner-test',v_now+8::bigint*86400000,v_now) THEN RAISE EXCEPTION '重新授权后不能提交新申请'; END IF;
  PERFORM set_config('adms.actor_id','recordings-manager',true);
  IF NOT api.recordings_v2_apply_hold((SELECT request_id FROM data.recording_retention_holds WHERE recording_id='rr-v2-test' AND cancelled_at_ms IS NULL),v_now)
    THEN RAISE EXCEPTION '执行器无法完成已授权的保留申请'; END IF;
  PERFORM set_config('adms.actor_id','owner-test',true);
  IF (SELECT count(*) FROM data.recording_jobs WHERE generation_id=v_generation)<>2
    THEN RAISE EXCEPTION '任务去重失败'; END IF;
  SELECT job_id INTO v_job FROM api.recordings_v2_claim(v_now,v_lease,'PREVIEW');
  IF v_job IS NULL OR api.recordings_v2_renew(v_job,gen_random_uuid(),v_now)
    THEN RAISE EXCEPTION '错误租约未拒绝'; END IF;
  IF NOT api.recordings_v2_progress(v_job,v_lease,1,12,v_now)
    THEN RAISE EXCEPTION '持久进度失败'; END IF;
  IF NOT api.recordings_v2_consumer_progress(v_job,v_lease,1,12,v_now)
    THEN RAISE EXCEPTION '独立消费者游标未提交'; END IF;
  IF api.recordings_v2_consumer_progress(v_job,v_lease,1,13,v_now)
    THEN RAISE EXCEPTION '消费者越过持久水位'; END IF;
  IF NOT api.recordings_v2_object(v_job,v_lease,v_object,v_operation,'wrapped','SEGMENT',0,0,13,0,2000,v_now+100000,v_now)
    THEN RAISE EXCEPTION '对象登记失败'; END IF;
  IF api.recordings_v2_commit(v_job,v_lease,v_object,v_now)
    THEN RAISE EXCEPTION '超水位对象被发布'; END IF;
  PERFORM api.recordings_v2_progress(v_job,v_lease,2,13,v_now);
  IF NOT api.recordings_v2_commit(v_job,v_lease,v_object,v_now)
    THEN RAISE EXCEPTION '有效对象未发布'; END IF;
  -- 观看请求在 worker 完成本次预热前扩大目标，不能被 media_progress/finish 覆盖。
  PERFORM api.recordings_v2_watch('rr-v2-test',v_now,2000,10000,30000);
  PERFORM api.recordings_v2_media_progress(v_job,v_lease,FALSE,v_now);
  PERFORM api.recordings_v2_finish_job(v_job,v_lease,NULL,v_now);
  IF (SELECT state FROM data.recording_jobs WHERE job_id=v_job)<>'PENDING'
    OR (SELECT slice_finished FROM data.recording_generations WHERE generation_id=v_generation)
    THEN RAISE EXCEPTION '观看扩大目标后续转任务丢失'; END IF;
  SELECT job_id INTO v_job FROM api.recordings_v2_claim(v_now+5000,v_lease,'PREVIEW');
  IF v_job IS NULL THEN RAISE EXCEPTION '续转任务无法再次领取'; END IF;
  -- 首次控制面屏障必须接受零水位，之后才要求持久 raw 水位。
  IF NOT api.recordings_v2_tap_cursor('rs-v2-test',v_generation,0,0,TRUE,v_now)
    THEN RAISE EXCEPTION 'Tap 零水位握手失败'; END IF;
  IF NOT api.recordings_v2_tap_cursor('rs-v2-test',v_generation,0,0,TRUE,v_now)
    THEN RAISE EXCEPTION 'Tap 零水位重报不幂等'; END IF;
  IF api.recordings_v2_tap_cursor('rs-v2-test',v_generation,0,1,TRUE,v_now)
    OR api.recordings_v2_tap_cursor('rs-v2-test',v_generation,1,0,TRUE,v_now)
    THEN RAISE EXCEPTION 'Tap 不一致水位被接受'; END IF;
  IF NOT api.recordings_v2_tap_cursor('rs-v2-test',v_generation,1,1,TRUE,v_now)
    THEN RAISE EXCEPTION 'Tap 初始屏障失败'; END IF;
  IF api.recordings_v2_tap_cursor('rs-v2-test',v_generation,0,0,TRUE,v_now)
    OR api.recordings_v2_tap_cursor('rs-v2-test',gen_random_uuid(),1,1,TRUE,v_now)
    THEN RAISE EXCEPTION 'Tap 倒退或错误代次被接受'; END IF;
  PERFORM api.recordings_v2_tap_cursor('rs-v2-test',v_generation,1,1,FALSE,v_now);
  PERFORM api.recordings_v2_tap_cursor('rs-v2-test',v_generation,2,13,TRUE,v_now);
  IF NOT EXISTS(SELECT 1 FROM data.recording_tap_cursors WHERE session_id='rs-v2-test'
    AND gap_first=1 AND gap_end_exclusive=13) THEN RAISE EXCEPTION 'Tap 缺口未持久化'; END IF;
  IF NOT api.recordings_v2_export('rr-v2-test','owner-test',v_now+5000)
    THEN RAISE EXCEPTION '立即导出请求被拒绝'; END IF;
  -- 副作用函数与结果读取分为两条语句，避免表达式子查询先于函数执行。
  IF (SELECT target_ms FROM data.recording_generations WHERE generation_id=v_generation)<>86400000
    THEN RAISE EXCEPTION '立即导出未推进整片生成'; END IF;
  IF EXISTS(SELECT 1 FROM api.recordings_v2_claim(v_now+5000,gen_random_uuid(),'EXPORT'))
    THEN RAISE EXCEPTION '未完成视频被导出'; END IF;
  UPDATE data.recording_generations SET tombstoned_at_ms=v_now WHERE generation_id=v_generation;
  IF api.recordings_v2_renew(v_job,v_lease,v_now)
    THEN RAISE EXCEPTION '删除后租约复活'; END IF;
  IF api.recordings_v2_release(v_job,v_lease,v_now+5000)
    THEN RAISE EXCEPTION '删除后释放租约复活'; END IF;
END;
$$;
DO $$
DECLARE v_generation UUID; v_next UUID=gen_random_uuid(); v_job UUID; v_lease UUID=gen_random_uuid();
  v_now BIGINT=(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;
BEGIN
  SELECT generation_id INTO v_generation FROM data.recording_generations WHERE recording_id='rr-v2-test';
  UPDATE data.recording_generations SET tombstoned_at_ms=NULL,encoder='nvenc' WHERE generation_id=v_generation;
  SELECT job_id INTO v_job FROM data.recording_jobs WHERE generation_id=v_generation AND kind='PREVIEW';
  UPDATE data.recording_jobs SET state='RUNNING',lease_token=v_lease,lease_expires_at_ms=v_now+120000
    WHERE job_id=v_job;
  IF NOT api.recordings_v2_encoder_failed(v_job,v_lease,v_next,v_now)
    THEN RAISE EXCEPTION '硬件失败未生成独立软件代次'; END IF;
  IF api.recordings_v2_renew(v_job,v_lease,v_now)
    OR (SELECT encoder FROM data.recording_generations WHERE generation_id=v_next)<>'openh264'
    OR (SELECT superseded_by FROM data.recording_generations WHERE generation_id=v_generation)<>v_next
    OR NOT EXISTS(SELECT 1 FROM data.recording_media_objects WHERE generation_id=v_generation AND state='COMMITTED')
    THEN RAISE EXCEPTION '软件切换破坏隔离或删除已提交旧媒体'; END IF;
  IF api.recordings_v2_encoder_failed(v_job,v_lease,gen_random_uuid(),v_now)
    THEN RAISE EXCEPTION '编码恢复重复生成代次'; END IF;
  UPDATE data.recording_generations SET audit_finished=TRUE WHERE generation_id=v_generation;
  PERFORM api.recordings_v2_enqueue(gen_random_uuid(),'rr-v2-test',v_now,7,30,NULL);
  IF (SELECT count(*) FROM data.recording_jobs JOIN data.recording_generations USING(generation_id)
      WHERE recording_id='rr-v2-test' AND kind='PARSE')<>1
    THEN RAISE EXCEPTION '媒体代次切换重复创建来源审计'; END IF;
  IF NOT (SELECT generation.audit_finished FROM data.recording_generations AS generation
      JOIN data.recording_jobs AS job USING(generation_id) WHERE recording_id='rr-v2-test'
      AND generation.tombstoned_at_ms IS NULL AND job.kind='PARSE'
      ORDER BY generation.created_at_ms,generation.generation_id LIMIT 1)
    THEN RAISE EXCEPTION '媒体代次切换丢失审计覆盖状态'; END IF;
END;
$$;
DO $$
DECLARE v_now BIGINT=(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;
BEGIN
  BEGIN
    PERFORM api.create_recording_playback_token('ticket-v2','hash-v2',repeat('A',43),'owner-test','rr-v2-test',v_now+60000,v_now);
    RAISE EXCEPTION '仅有录像管理权限也能签发播放票据';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
    VALUES ('rec-role','feature.remote-connection.recording.playback',0);
  INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
    VALUES ('rec-role','POST:/api/v1/remote/recordings/{recordingId}/playback',0);
  PERFORM api.create_recording_playback_token('ticket-v2','hash-v2',repeat('A',43),'owner-test','rr-v2-test',v_now+60000,v_now);
  IF api.recordings_v2_authorize_playback('rr-v2-test','hash-v2','wrong-session','owner-test',v_now,7200000,60000)
    THEN RAISE EXCEPTION '跨主会话票据被接受'; END IF;
  IF NOT api.recordings_v2_authorize_playback('rr-v2-test','hash-v2',repeat('A',43),'owner-test',v_now+50000,7200000,60000)
    THEN RAISE EXCEPTION '有效票据续期失败'; END IF;
  IF api.recordings_v2_authorize_playback('rr-v2-test','hash-v2',repeat('A',43),'owner-test',v_now+120000,7200000,60000)
    THEN RAISE EXCEPTION '过期票据被复活'; END IF;
  IF NOT api.recordings_v2_delete('rr-v2-test','owner-test',v_now)
    THEN RAISE EXCEPTION '录像删除失败'; END IF;
  IF NOT EXISTS(SELECT 1 FROM data.recording_tombstones WHERE recording_id='rr-v2-test')
    THEN RAISE EXCEPTION '删除缺少录像级 tombstone'; END IF;
  IF api.recordings_v2_authorize_playback('rr-v2-test','hash-v2',repeat('A',43),'owner-test',v_now,7200000,60000)
    THEN RAISE EXCEPTION '删除后票据复活'; END IF;
END;
$$;
DO $$
DECLARE v_generation UUID=gen_random_uuid(); v_job UUID; v_lease UUID=gen_random_uuid();
  v_object UUID=gen_random_uuid(); v_now BIGINT=(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;
BEGIN
  INSERT INTO data.remote_recordings(recording_id,session_id,user_id,device_id,protocol,
    storage_operation_id,wrapped_dek,state,created_at,started_at,finished_at)
  VALUES('rr-audit','rs-audit','owner-audit','device-audit','rdp',gen_random_uuid(),
    'wrapped','COMPLETED',v_now-10000,v_now-9000,v_now-1000);
  PERFORM api.recordings_v2_enqueue(v_generation,'rr-audit',v_now,NULL,NULL,NULL);
  IF (SELECT source_expires_at_ms FROM data.recording_generations WHERE generation_id=v_generation)<>9223372036854775807
    THEN RAISE EXCEPTION '长期策略未生效'; END IF;
  SELECT job_id INTO v_job FROM api.recordings_v2_claim(v_now,v_lease,'PARSE');
  PERFORM api.recordings_v2_progress(v_job,v_lease,1,3,v_now);
  IF NOT api.recordings_v2_object(v_job,v_lease,v_object,gen_random_uuid(),'wrapped','AUDIT_FILE',0,0,3,0,2000,v_now+100000,v_now)
    THEN RAISE EXCEPTION '文件正文对象登记失败'; END IF;
  IF NOT api.recordings_v2_commit(v_job,v_lease,v_object,v_now)
    THEN RAISE EXCEPTION '文件正文对象提交失败'; END IF;
  IF NOT api.recordings_v2_audit_index(v_job,v_lease,v_object,
    jsonb_build_array(jsonb_build_object('ordinal',0,'kind','FILE','direction','server_to_client',
      'firstFrame',0,'endFrameExclusive',3,'timestampMs',v_now-1000,'completeness','complete',
      'reason',NULL,'bodyAvailable',TRUE)),90,v_now)
    THEN RAISE EXCEPTION '文件原文可用标记未保存'; END IF;
  IF NOT EXISTS(SELECT 1 FROM data.recording_audit_events WHERE object_id=v_object AND body_available)
    THEN RAISE EXCEPTION '文件原文可用索引缺失'; END IF;
END;
$$;
ROLLBACK;
