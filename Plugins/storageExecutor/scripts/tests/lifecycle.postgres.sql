-- 只能在 test-storage-lifecycle.sh 创建的临时集群中运行。
CREATE ROLE storage_test_runtime NOLOGIN;
GRANT USAGE ON SCHEMA api, data TO storage_test_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO storage_test_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO storage_test_runtime;
SET ROLE storage_test_runtime;
SET search_path = pg_catalog, data;

DO $$
BEGIN
  IF (SELECT retention_days FROM data.storage_policies WHERE name='audit_clipboard-default')<>365
    THEN RAISE EXCEPTION '剪贴板正文默认期限必须为一年'; END IF;
END;
$$;

DO $$
DECLARE
  v_avatar UUID := gen_random_uuid();
  v_recording UUID := gen_random_uuid();
  v_open UUID := gen_random_uuid();
  v_logo UUID := gen_random_uuid();
  v_replicate UUID := gen_random_uuid();
  v_delete RECORD;
  v_hash TEXT := repeat('a', 64);
  v_deadline BIGINT;
  v_count INT;
BEGIN
  IF has_table_privilege(current_user, 'data.storage_operations', 'UPDATE') THEN
    RAISE EXCEPTION '运行角色不应持有 UPDATE 权限';
  END IF;
  IF NOT api.start_storage_operation(v_avatar, 'avatar', 'avatar-default', v_hash, 2000, 1258291, 1000) THEN
    RAISE EXCEPTION '头像策略未初始化';
  END IF;
  IF api.renew_recording_operation(v_hash, 1001, 3000) THEN
    RAISE EXCEPTION '图片能力不得续租';
  END IF;
  PERFORM api.lock_storage_operation(v_hash, TRUE);
  IF NOT api.append_storage_chunk(v_hash, 0, 10, 38, repeat('b', 64),
    v_avatar::TEXT || '/00000000000000000000.chunk', 1001) THEN
    RAISE EXCEPTION '受限角色头像写入失败';
  END IF;
  IF NOT api.finish_storage_operation(v_hash, 'COMPLETED', repeat('c', 64), 38, 1002) THEN
    RAISE EXCEPTION '头像完成失败';
  END IF;
  PERFORM api.complete_storage_without_remote(v_avatar);
  BEGIN
    PERFORM api.upsert_storage_policy('avatar-default', 'avatar', 1, 8, 30,
      ARRAY['local-encrypted']::VARCHAR(64)[], ARRAY[TRUE], ARRAY[0], 1003);
    RAISE EXCEPTION '头像不得接受 retention';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
  PERFORM api.upsert_storage_policy('recording_raw-default', 'recording_raw', 1, 8, 30,
    ARRAY['local-encrypted']::VARCHAR(64)[], ARRAY[TRUE], ARRAY[0], 1003);
  PERFORM api.start_storage_operation(v_recording, 'recording_raw', 'recording_raw-default', repeat('d',64), 2000, 100, 1000);
  IF NOT api.renew_recording_operation(repeat('d',64), 1001, 3000) THEN
    RAISE EXCEPTION '有效录像能力应可续租';
  END IF;
  IF api.renew_recording_operation(repeat('d',64), 3001, 4000) THEN
    RAISE EXCEPTION '过期录像能力不得复活';
  END IF;
  PERFORM api.finish_storage_operation(repeat('d',64), 'COMPLETED', repeat('e',64), 0, 1002);
  PERFORM api.complete_storage_without_remote(v_recording);
  SELECT retention_expires_at_ms INTO v_deadline FROM data.storage_objects WHERE operation_id = v_recording;
  IF v_deadline IS DISTINCT FROM 86401002::BIGINT THEN
    RAISE EXCEPTION '完成时保留期快照错误';
  END IF;
  PERFORM api.upsert_storage_policy('recording_raw-default', 'recording_raw', 30, 8, 30,
    ARRAY['local-encrypted']::VARCHAR(64)[], ARRAY[TRUE], ARRAY[0], 1004);
  IF (SELECT retention_expires_at_ms FROM data.storage_objects WHERE operation_id = v_recording) <> v_deadline THEN
    RAISE EXCEPTION '策略变更不应修改历史期限';
  END IF;
  IF api.hold_recording_raw(v_avatar, v_deadline+1000, 1004)
    OR api.hold_recording_raw(v_recording,31::BIGINT*86400000,1004)
    THEN RAISE EXCEPTION '保留锁 namespace 或时限未限制'; END IF;
  IF NOT api.hold_recording_raw(v_recording,v_deadline+1000,1004)
    THEN RAISE EXCEPTION '显式保留锁未应用'; END IF;
  v_deadline=v_deadline+1000;
  PERFORM api.start_storage_operation(v_open, 'avatar', 'avatar-default', repeat('f',64), 2000, 100, 1000);
  PERFORM api.start_storage_operation(v_logo, 'site_logo', 'site-logo-default', repeat('1',64), 2000, 100, 1000);
  PERFORM api.finish_storage_operation(repeat('1',64), 'COMPLETED', repeat('2',64), 0, 1002);
  PERFORM api.complete_storage_without_remote(v_logo);
  SELECT count(*) INTO v_count FROM api.cleanup_storage_operations(3000, 64);
  IF v_count <> 1 OR NOT EXISTS (
    SELECT 1 FROM data.storage_tombstones WHERE operation_id = v_open AND reason = 'REPAIR'
  ) THEN RAISE EXCEPTION '过期 OPEN 清理错误'; END IF;
  SELECT count(*) INTO v_count FROM api.cleanup_storage_operations(v_deadline, 64);
  IF v_count <> 1 OR NOT EXISTS (
    SELECT 1 FROM data.storage_tombstones WHERE operation_id = v_recording AND reason = 'RETENTION'
  ) THEN RAISE EXCEPTION 'RETENTION 清理错误'; END IF;
  SELECT count(*) INTO v_count FROM api.cleanup_storage_operations(v_deadline + 1, 64);
  IF v_count <> 0 THEN RAISE EXCEPTION '清理必须幂等'; END IF;
  IF api.hold_recording_raw(v_recording,v_deadline+1000,v_deadline+1)
    THEN RAISE EXCEPTION '保留锁复活了已到期来源'; END IF;
  IF EXISTS (SELECT 1 FROM data.storage_tombstones WHERE operation_id IN (v_avatar, v_logo)) THEN
    RAISE EXCEPTION '不得清理正在使用的头像或 LOGO';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM data.storage_replication_jobs WHERE operation_id = v_recording AND action = 'DELETE') THEN
    RAISE EXCEPTION '必须持久化 DELETE 任务';
  END IF;
  BEGIN
    PERFORM api.cleanup_storage_operations(v_deadline, 65);
    RAISE EXCEPTION '批次上限必须强制执行';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
  PERFORM api.delete_storage_operation(v_avatar, v_deadline + 2);
  IF NOT EXISTS (SELECT 1 FROM data.storage_replication_jobs
    WHERE operation_id = v_avatar AND action = 'DELETE' AND state = 'PENDING') THEN
    RAISE EXCEPTION '删除必须持久化 DELETE 任务';
  END IF;
  PERFORM api.enqueue_storage_replication_job(v_replicate, v_avatar, 'local-encrypted',
    'REPLICATE', 8, v_deadline + 3, FALSE);
  IF api.complete_storage_replication_job(v_replicate, v_avatar, 'local-encrypted',
    'REPLICATE', 1, v_deadline + 4) THEN
    RAISE EXCEPTION '未运行的复制回执必须拒绝';
  END IF;
END;
$$;
RESET ROLE;

-- 模拟墓碑提交前已在途的 PUT，以及 DELETE 已完成后才到达的复制回执。
DO $$
DECLARE
  v_object UUID := gen_random_uuid();
  v_job UUID := gen_random_uuid();
  v_delete RECORD;
BEGIN
  PERFORM api.start_storage_operation(v_object, 'avatar', 'avatar-default', repeat('3',64), 20000, 100, 10000);
  PERFORM api.finish_storage_operation(repeat('3',64), 'COMPLETED', repeat('4',64), 0, 10001);
  PERFORM api.complete_storage_without_remote(v_object);
  PERFORM api.enqueue_storage_replication_job(v_job, v_object, 'local-encrypted', 'REPLICATE', 8, 10002, FALSE);
  UPDATE data.storage_replication_jobs SET state = 'RUNNING', attempts = 1, lease_expires_at_ms = 20000
  WHERE job_id = v_job;
  PERFORM api.delete_storage_operation(v_object, 10003);
  UPDATE data.storage_replication_jobs SET state = 'RUNNING', attempts = 1 WHERE operation_id = v_object AND action = 'DELETE';
  SELECT * INTO v_delete FROM data.storage_replication_jobs WHERE operation_id = v_object AND action = 'DELETE';
  PERFORM api.complete_storage_replication_job(v_delete.job_id, v_object, 'local-encrypted', 'DELETE', 1, 10004);
  PERFORM api.complete_storage_replication_job(v_job, v_object, 'local-encrypted', 'REPLICATE', 1, 10005);
  IF NOT EXISTS (SELECT 1 FROM data.storage_replication_jobs
      WHERE operation_id = v_object AND action = 'DELETE' AND state = 'PENDING') THEN
    RAISE EXCEPTION '迟到复制成功必须重新排队 DELETE';
  END IF;
  UPDATE data.storage_replication_jobs SET state = 'COMPLETED' WHERE operation_id = v_object AND action = 'DELETE';
  PERFORM api.fail_storage_replication_job(v_job, v_object, 'local-encrypted', 'remote_rejected', 10006, FALSE, 1, 10006);
  IF NOT EXISTS (SELECT 1 FROM data.storage_replication_jobs
      WHERE operation_id = v_object AND action = 'DELETE' AND state = 'PENDING') THEN
    RAISE EXCEPTION '迟到复制失败必须重新排队 DELETE';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM data.storage_tombstones WHERE operation_id = v_object) THEN
    RAISE EXCEPTION '迟到复制不得撤销墓碑';
  END IF;
END;
$$;

-- 不回显引用时仍能编辑启停状态，保留最新轮换值，且不能借此创建或重新定向目标。
DO $$
BEGIN
  BEGIN
    PERFORM api.upsert_storage_target('ref-test','S3','https://example.invalid','objects',NULL,FALSE,1);
    RAISE EXCEPTION '新目标必须指定凭据引用';
  EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  PERFORM api.upsert_storage_target('ref-test','S3','https://example.invalid','objects','FIRST_REF',FALSE,1);
  PERFORM api.upsert_storage_target('ref-test','S3','https://example.invalid','objects','NEXT_REF',FALSE,2);
  PERFORM api.upsert_storage_target('ref-test','S3','https://example.invalid','objects',NULL,TRUE,3);
  IF NOT EXISTS (SELECT FROM data.storage_targets WHERE name='ref-test' AND credential_ref='NEXT_REF' AND enabled) THEN
    RAISE EXCEPTION '仅启用目标不应替换现有凭据';
  END IF;
  BEGIN
    PERFORM api.upsert_storage_target('ref-test','S3','https://other.invalid','objects',NULL,TRUE,4);
    RAISE EXCEPTION '不得将原引用沿用到另一端点';
  EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
END;
$$;

-- 同一策略中，格式化一个副本不影响其他副本和仍在写入的对象。
DO $$
DECLARE obj uuid:=gen_random_uuid(); cap text:=repeat('8',64);
BEGIN
  PERFORM api.upsert_storage_target('extra-local','LOCAL',NULL,'objects',NULL,TRUE,1);
  PERFORM api.upsert_storage_policy('format-test','export',NULL,8,30,ARRAY['local-encrypted','extra-local']::varchar[],ARRAY[true,true],ARRAY[0,1],1);
  BEGIN
    PERFORM api.upsert_storage_policy('format-test','export',NULL,8,30,ARRAY['local-encrypted']::varchar[],ARRAY[true],ARRAY[0],2);
    RAISE EXCEPTION '不能移除已有的本地副本';
  EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  BEGIN
    PERFORM api.upsert_storage_policy('format-test','export',NULL,8,30,ARRAY['local-encrypted','extra-local']::varchar[],ARRAY[false,true],ARRAY[0,1],2);
    RAISE EXCEPTION '不能取消本地必选';
  EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  BEGIN
    PERFORM api.format_policy_replica('avatar-default','local-encrypted',2);
    RAISE EXCEPTION '不能格式化头像';
  EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  PERFORM api.start_storage_operation(obj,'export','format-test',cap,20000,100,1);
  IF api.format_policy_replica('format-test','extra-local',2)<>0 THEN RAISE EXCEPTION '不能处理未封存对象'; END IF;
  PERFORM api.finish_storage_operation(cap,'COMPLETED',repeat('9',64),0,3);
  INSERT INTO data.storage_replicas(operation_id,target_name,state,updated_at_ms) VALUES(obj,'extra-local','ACTIVE',3),(obj,'local-encrypted','ACTIVE',3) ON CONFLICT DO NOTHING;
  IF api.format_policy_replica('format-test','extra-local',4)<>1 OR api.format_policy_replica('format-test','extra-local',5)<>0 THEN RAISE EXCEPTION '格式化范围或重复排队错误'; END IF;
  PERFORM 1 FROM api.claim_storage_replication_job(10,1000) j WHERE j.operation_id=obj AND j.target_name='extra-local' AND j.action='DELETE';
  IF NOT FOUND THEN RAISE EXCEPTION '格式化删除作业未能领取'; END IF;
  IF EXISTS(SELECT FROM data.storage_replication_jobs WHERE operation_id=obj AND action='DELETE' AND target_name<>'extra-local') THEN RAISE EXCEPTION '误删其他目标'; END IF;
END; $$;
