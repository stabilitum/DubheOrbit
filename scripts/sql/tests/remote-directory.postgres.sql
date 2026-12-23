-- 使用无 RLS 旁路的运行角色执行与 HTTP 接口完全相同的分页查询。
BEGIN;
\ir credential-manager.inc.sql
SET LOCAL search_path=data,api,pg_catalog;
CREATE FUNCTION pg_temp.guacd_method(text,text) RETURNS TABLE(port integer,credential_id text,embedded_files boolean) LANGUAGE sql AS :'guacd_method_sql';
CREATE FUNCTION pg_temp.database_method(text,text,boolean) RETURNS TABLE(ip varchar,address varchar,port integer,options text,username varchar,encrypted_password text) LANGUAGE sql AS :'database_method_sql';
CREATE FUNCTION pg_temp.ftp_method(text,text) RETURNS TABLE(ip varchar,address varchar,port integer,username varchar,encrypted_password text) LANGUAGE sql AS :'ftp_method_sql';
CREATE FUNCTION pg_temp.file_access(text,text) RETURNS boolean LANGUAGE sql AS :'file_access_sql';
CREATE FUNCTION pg_temp.http_session(text,text) RETURNS SETOF data.remote_sessions LANGUAGE sql AS :'http_session_sql';
CREATE FUNCTION pg_temp.directory(text,text,text) RETURNS jsonb LANGUAGE sql AS :'directory_sql';
CREATE FUNCTION pg_temp.recordings(text,bigint,text,bigint,bigint,bigint) RETURNS TABLE(total bigint,items text) LANGUAGE sql AS :'recording_page_sql';
CREATE FUNCTION pg_temp.audit_detail(text,text,uuid,integer,bigint)
RETURNS TABLE(operation uuid,wrapped text,generation uuid,metadata jsonb) LANGUAGE sql AS :'audit_detail_sql';
CREATE ROLE directory_reader NOLOGIN NOBYPASSRLS NOSUPERUSER;
GRANT USAGE ON SCHEMA data,api TO directory_reader;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO directory_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO directory_reader;
REVOKE ALL ON data.device_credentials,data.device_method_bindings FROM directory_reader;
REVOKE ALL ON data.device_scope_candidates,data.remote_role_candidates,data.asset_capabilities FROM directory_reader;
INSERT INTO tenants(code,name,package_id) SELECT 'qa-directory','远程乙',package_id FROM tenants WHERE code='default';
DO $$ DECLARE realm record; k text; BEGIN
 FOR realm IN SELECT id,code FROM tenants WHERE code IN ('default','qa-directory') LOOP
  PERFORM set_config('adms.tenant_id',realm.id::text,true);
  k:='dir-'||realm.code;
  UPDATE tenants SET self_grants_enabled=true WHERE id=realm.id;
  INSERT INTO iam_users(id,username,created_at,updated_at) VALUES(k,'远程用户'||k,0,0),(k||'-owner','设备负责人'||k,0,0);
  INSERT INTO iam_user_groups(id,code,name,path,depth,created_at,updated_at) VALUES(k,k,k,'/'||k,0,0,0);
  INSERT INTO iam_user_group_members(user_id,group_id,created_at) VALUES(k,k,0),(k||'-owner',k,0);
  PERFORM pg_temp.credential_manager(k||'-owner');
  PERFORM set_config('adms.actor_id',k||'-owner',true);
  INSERT INTO iam_roles(id,name,code,group_id,created_at,updated_at) VALUES(k,k,k,k,0,0);
  INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES(k,k,k,0);
  INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES
   (k,'asset.credential.use',0),(k,'feature.remote-connection.device-type.server',0),(k,'feature.remote-connection.protocol.ssh',0),(k,'feature.remote-connection.files',0);
  INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(k,'GET:/api/v1/remote/directory',0),(k,'POST:/api/v1/remote/sessions',0),(k,'POST:/api/v1/remote/sessions/{sessionId}/files',0);
  INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES(k,'feature.remote-connection.recording.playback',0);
  INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(k,'GET:/api/v1/remote/recordings',0),
    (k,'POST:/api/v1/remote/recordings/{recordingId}/playback',0);
  INSERT INTO devices(id,name,type,status,platform_name,protocol)
    SELECT k||i,'同名设备'||i,'Linux','online','Linux','ssh' FROM generate_series(1,53) i;
  INSERT INTO device_methods(device_id,protocol,port,position)
    SELECT k||i,m.protocol,m.port,m.pos FROM generate_series(1,53) i CROSS JOIN (VALUES('ssh',66,1),('rdp',3389,2)) m(protocol,port,pos);
  INSERT INTO device_methods(device_id,protocol,port,position) VALUES(k||1,'ftp',21,3);
  INSERT INTO device_credentials(id,category,protocol,auth_type,type,name,username,created_at,updated_at)
    SELECT k||suffix,'device-auth',proto,'password','password',suffix,'同名账户',0,0
    FROM (VALUES('-rdp','rdp'),('-ssh','ssh'),('-ssh2','ssh')) c(suffix,proto);
  UPDATE devices SET credential_id=k||'-rdp', protocol='rdp' WHERE id IN (k||1,k||3);
  UPDATE devices SET credential_id=k||'-ssh' WHERE id=k||2;
  INSERT INTO device_accounts(device_id,credential_id,position) VALUES
    (k||1,k||'-rdp',1),(k||1,k||'-ssh2',3),(k||1,k||'-ssh',2);
  UPDATE devices SET credential_id=k||'-ssh2' WHERE id=k||5;
  INSERT INTO device_accounts(device_id,credential_id,position) VALUES(k||5,k||'-ssh',1),(k||5,k||'-ssh2',2);
  INSERT INTO device_credentials(id,category,protocol,auth_type,type,name,username,encrypted_password,created_at,updated_at)
    SELECT k||suffix,'device-auth','ftp','password','password',suffix,k||suffix,'fixture',0,0 FROM (VALUES('-ftp'),('-ftp2')) v(suffix);
  INSERT INTO device_accounts(device_id,credential_id,position) VALUES(k||1,k||'-ftp',4),(k||1,k||'-ftp2',5);
  INSERT INTO devices(id,name,type,status,platform_name,protocol)
    VALUES(k||'-db','数据库','PostgreSQL','online','PostgreSQL','db:postgres'),
          (k||'-unassigned','未分配数据库','PostgreSQL','online','PostgreSQL','db:postgres');
  INSERT INTO device_methods(device_id,protocol,port,position) VALUES
    (k||'-db','db:postgres',15432,1),(k||'-unassigned','db:postgres',15432,1);
  INSERT INTO device_credentials(id,category,protocol,auth_type,type,name,username,encrypted_password,created_at,updated_at)
    VALUES(k||'-pg','device-auth','db:postgres','password','password','测试库账户',k,'fixture',0,0),
          (k||'-pg2','device-auth','db:postgres','password','password','首选库账户',k||'-chosen','fixture',0,0);
  INSERT INTO device_accounts(device_id,credential_id,position) VALUES(k||'-db',k||'-rdp',1),(k||'-db',k||'-pg',2),(k||'-db',k||'-pg2',3);
  UPDATE devices SET credential_id=k||'-pg2' WHERE id=k||'-db';
  UPDATE device_methods SET options='{"database":"fixture_db"}' WHERE device_id=k||'-db';
  INSERT INTO user_resources(user_id,resource_id,device_id) VALUES(k,k||'-db',k||'-db');
  INSERT INTO user_resources(user_id,resource_id,device_id) SELECT k,k||i,k||i FROM generate_series(1,52) i;
 END LOOP;
END $$;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='default'),true),set_config('adms.actor_id','dir-default',true);
-- 本事务新建的设备和角色尚未被 autovacuum 统计，使用真实基数规划权限连接。
ANALYZE data.devices, data.device_methods, data.device_accounts, data.device_groups,
        data.iam_user_groups, data.iam_users, data.iam_roles, data.iam_user_role_bindings,
        data.iam_role_feature_grants, data.iam_role_effective_api_grants, data.user_resources;
\ir asset-capabilities.inc.sql
-- 把原本完整的授权分到两个有效角色，确认每一层都追溯同一角色；回滚后继续验证完整授权。
SAVEPOINT split_remote_roles;
INSERT INTO iam_roles(id,name,code,group_id,created_at,updated_at) VALUES('dir-split','辅助角色','split','dir-default',0,0);
INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES('dir-default','dir-split','dir-default',0);
UPDATE iam_role_feature_grants SET role_id='dir-split' WHERE role_id='dir-default' AND feature_key='feature.remote-connection.device-type.server';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS(SELECT FROM remote_directory_methods) OR EXISTS(SELECT FROM remote_connect_methods) THEN
 RAISE EXCEPTION '拆开的类别和协议授权不应显示设备或允许建连'; END IF; END $$;
RESET ROLE;
UPDATE iam_role_feature_grants SET role_id='dir-default' WHERE role_id='dir-split';
INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES('dir-split','feature.remote-connection.protocol.ssh',0);
UPDATE iam_role_effective_api_grants SET role_id='dir-split' WHERE role_id='dir-default' AND api_code='POST:/api/v1/remote/sessions';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF NOT EXISTS(SELECT FROM remote_directory_methods) OR EXISTS(SELECT FROM remote_connect_methods) THEN
 RAISE EXCEPTION '有目录权限不能借第二个角色的会话权限建连'; END IF; END $$;
RESET ROLE;
UPDATE iam_role_effective_api_grants SET role_id='dir-default' WHERE role_id='dir-split';
UPDATE iam_role_feature_grants SET role_id='dir-split' WHERE role_id='dir-default' AND feature_key='feature.remote-connection.files';
UPDATE iam_role_effective_api_grants SET role_id='dir-split' WHERE role_id='dir-default' AND api_code='POST:/api/v1/remote/sessions/{sessionId}/files';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF NOT EXISTS(SELECT FROM remote_connect_methods) OR (SELECT embedded_files FROM pg_temp.guacd_method('dir-default1','ssh')) IS DISTINCT FROM false OR pg_temp.file_access('dir-default1','ssh') OR
 EXISTS(SELECT FROM pg_temp.ftp_method('dir-default1','ssh')) THEN RAISE EXCEPTION '可连接不能借第二角色的文件读取权'; END IF; END $$;
RESET ROLE;
ROLLBACK TO split_remote_roles;
SAVEPOINT revoke_credential_use;
DELETE FROM iam_role_feature_grants WHERE role_id='dir-default' AND feature_key='asset.credential.use';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN
 IF EXISTS(SELECT FROM pg_temp.guacd_method('dir-default1','ssh')) OR
    EXISTS(SELECT FROM pg_temp.ftp_method('dir-default1','ssh')) OR
    EXISTS(SELECT FROM api.connection_credential('dir-default1','ssh','dir-default-ssh','connect')) THEN
    RAISE EXCEPTION '撤销凭据使用功能后仍能取得账号'; END IF;
END $$;
RESET ROLE;
ROLLBACK TO revoke_credential_use;
SET LOCAL ROLE directory_reader;
-- 以相同参数和运行角色比较改造前后的计划，仅输出耗时，避免 CI 日志被视图展开占满。
SELECT set_config('test.guacd_query', :'guacd_method_sql', true) IS NOT NULL;
DO $$
DECLARE baseline text := $sql$
-- 仅在已获准的设备和协议内选账户。旧设备没有账户表条目时，可沿用同协议的主凭据。
SELECT m.port, account.credential_id::text AS credential_id,
       EXISTS (SELECT FROM data.remote_role_methods r
               WHERE (r.tenant_id,r.id,r.protocol)=(m.tenant_id,m.id,m.protocol)
                 AND r.protocol IN ('ssh','rdp') AND r.can_connect AND r.can_files) AS embedded_files
FROM data.remote_connect_methods m
JOIN data.devices d ON (d.tenant_id,d.id)=(m.tenant_id,m.id)
LEFT JOIN data.device_method_accounts account
    ON (account.tenant_id,account.device_id,account.protocol)=(m.tenant_id,m.id,m.protocol)
WHERE m.id=$1 AND m.protocol=$2 AND (
    account.credential_id IS NOT NULL OR (
        d.credential_id IS NULL AND NOT EXISTS (
            SELECT FROM data.device_accounts a WHERE (a.tenant_id,a.device_id)=(m.tenant_id,m.id)
        )
    )
)
$sql$;
  plan json; item record;
BEGIN
  FOR item IN SELECT * FROM (VALUES
    ('原授权查询',baseline), ('当前授权查询',current_setting('test.guacd_query')),
    ('凭据复核','SELECT FROM api.connection_credential($1,$2,''dir-default-ssh'',''connect'')')
  ) AS cases(label,stmt) LOOP
    EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) '||item.stmt INTO plan
      USING 'dir-default1'::text,'ssh'::text;
    ASSERT (plan->0->'Plan'->>'Actual Rows')::int=1;
    RAISE NOTICE '远程握手 % 规划 % ms 执行 % ms',item.label,plan->0->>'Planning Time',plan->0->>'Execution Time';
  END LOOP;
END $$;
DO $$ DECLARE p jsonb; q jsonb; BEGIN
 IF EXISTS(SELECT FROM data.credential_metadata) OR
    EXISTS(SELECT FROM api.connection_credential('dir-default1','ssh','dir-default-ssh2','connect')) OR
    EXISTS(SELECT FROM api.connection_credential(NULL,'ssh','dir-default-ssh','test-connection')) OR
    NOT EXISTS(SELECT FROM api.connection_credential('dir-default1','ssh','dir-default-ssh','connect')) THEN
    RAISE EXCEPTION '成员可枚举凭据或脱离授权设备、协议及选定账号取用'; END IF;
 IF (SELECT embedded_files FROM pg_temp.guacd_method('dir-default1','ssh')) IS DISTINCT FROM true
    OR (SELECT credential_id FROM pg_temp.guacd_method('dir-default1','ssh')) IS DISTINCT FROM 'dir-default-ssh'
    OR (SELECT port FROM pg_temp.guacd_method('dir-default1','ssh')) IS DISTINCT FROM 66
    OR (SELECT credential_id FROM pg_temp.guacd_method('dir-default2','ssh')) IS DISTINCT FROM 'dir-default-ssh'
    OR (SELECT credential_id FROM pg_temp.guacd_method('dir-default5','ssh')) IS DISTINCT FROM 'dir-default-ssh2'
    OR EXISTS(SELECT FROM pg_temp.guacd_method('dir-default3','ssh'))
    OR NOT EXISTS(SELECT FROM pg_temp.guacd_method('dir-default4','ssh') WHERE credential_id IS NULL)
    OR EXISTS(SELECT FROM pg_temp.guacd_method('dir-default1','rdp'))
    OR EXISTS(SELECT FROM pg_temp.guacd_method('dir-default53','ssh'))
    OR EXISTS(SELECT FROM pg_temp.guacd_method('dir-qa-directory1','ssh')) THEN
   RAISE EXCEPTION '正式隧道的授权、账户优先顺序或旧设备兼容错误'; END IF;
 IF (SELECT username FROM pg_temp.ftp_method('dir-default1','ssh')) IS DISTINCT FROM 'dir-default-ftp'
    OR EXISTS(SELECT FROM pg_temp.ftp_method('dir-qa-directory1','ssh')) OR EXISTS(SELECT FROM pg_temp.ftp_method('dir-default1','rdp'))
    THEN RAISE EXCEPTION 'FTP 未按授权协议选择本租户已绑定账号'; END IF;
 IF NOT pg_temp.file_access('dir-default1','ssh') OR pg_temp.file_access('dir-default2','ssh')
    OR pg_temp.file_access('dir-qa-directory1','ssh') OR pg_temp.file_access('dir-default1','rdp') THEN
   RAISE EXCEPTION '文件操作未绑定本租户设备、会话协议与 FTP 登记'; END IF;
 p:=pg_temp.directory('同名','',''); q:=pg_temp.directory('',p->>'nextCursor','');
 IF jsonb_array_length(p->'items')<>50 OR jsonb_array_length(q->'items')<>2 OR q->>'nextCursor' IS NOT NULL
    OR EXISTS (SELECT FROM jsonb_array_elements((p->'items')||(q->'items')) a WHERE a->'protocols'<>'["ssh"]'::jsonb OR a->>'id' NOT LIKE 'dir-default%')
    OR (SELECT count(DISTINCT a->>'id') FROM jsonb_array_elements((p->'items')||(q->'items')) a)<>52
 THEN RAISE EXCEPTION '目录跨页、协议或租户隔离错误'; END IF;
 IF pg_temp.directory('','','dir-default53')->'items'<>'[]'::jsonb OR pg_temp.directory('','','dir-qa-directory1')->'items'<>'[]'::jsonb THEN RAISE EXCEPTION '未分配或跨租户设备可见'; END IF;
 PERFORM set_config('adms.actor_id','dir-qa-directory',true);
 IF EXISTS(SELECT FROM remote_directory_methods) THEN RAISE EXCEPTION '身份与租户不匹配'; END IF;
END $$;
RESET ROLE;
SELECT set_config('adms.actor_id','dir-default',true);
SET LOCAL ROLE directory_reader;
SELECT api.create_remote_session('rs-a',('-' || repeat('A',42)),'dir-default','dir-default1','ssh','CREATED',1,2);
SELECT api.create_remote_recording('rr-a','rs-a','dir-default','dir-default1','ssh',gen_random_uuid(),'fixture','STARTING',1);
SELECT api.update_remote_recording_state('rr-a','RECORDING',2,NULL,NULL);
SELECT api.create_recording_playback_token('rpt-a','hash-a',('-' || repeat('A',42)),'dir-default','rr-a',10,1);
DO $$ BEGIN
 IF NOT EXISTS(SELECT FROM pg_temp.http_session('rs-a',('-' || repeat('A',42)))) OR EXISTS(SELECT FROM pg_temp.http_session('rs-a',('_' || repeat('A',42)))) THEN
   RAISE EXCEPTION 'HTTP 远程会话未绑定原主登录'; END IF;
 IF NOT api.recordings_v2_authorize_playback('rr-a','hash-a',('-' || repeat('A',42)),'dir-default',2,60000,1000) OR
    api.recordings_v2_authorize_playback('rr-a','hash-a',('_' || repeat('A',42)),'dir-default',2,60000,1000) THEN
   RAISE EXCEPTION '播放票据未绑定主会话'; END IF;
 PERFORM set_config('adms.actor_id','another-reader',true);
 IF api.recordings_v2_authorize_playback('rr-a','hash-a',('-' || repeat('A',42)),'dir-default',2,60000,1000) THEN
   RAISE EXCEPTION '同租户其他用户可借用播放票据'; END IF;
 PERFORM set_config('adms.actor_id','dir-default',true);
END $$;
DO $$ DECLARE target record; BEGIN
 FOR target IN SELECT * FROM (VALUES ('dir-default','dir-default2','ssh'),('dir-default','dir-default1','rdp'),
   ('dir-qa-directory','dir-default1','ssh')) v(actor,device,protocol) LOOP
   BEGIN
     PERFORM api.create_remote_recording('rr-invalid','rs-a',target.actor,target.device,target.protocol,gen_random_uuid(),'test','STARTING',1);
     RAISE EXCEPTION '录像允许改写所属用户、设备或协议';
   EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 END LOOP;
 IF (SELECT port FROM remote_connect_methods WHERE id='dir-default1' AND protocol='ssh') IS DISTINCT FROM 66 THEN
   RAISE EXCEPTION '远程连接没有使用已授权方式的登记端口'; END IF;
 FOR target IN SELECT * FROM (VALUES ('dir-default','dir-default1','rdp'),('dir-default','dir-default53','ssh'),
   ('dir-default','dir-qa-directory1','ssh'),('dir-qa-directory','dir-default1','ssh')) v(actor,device,protocol) LOOP
   BEGIN
     PERFORM api.create_remote_session('rs-denied',('-' || repeat('A',42)),target.actor,target.device,target.protocol,'CREATED',1,2);
     RAISE EXCEPTION '未授权的会话被接受';
   EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 END LOOP;
 IF NOT api.update_remote_session_state('rs-a','CLOSED',NULL,NULL,2,NULL) THEN RAISE EXCEPTION '所有者无法关闭会话'; END IF;
 BEGIN
   PERFORM api.create_remote_recording('rr-closed','rs-a','dir-default','dir-default1','ssh',gen_random_uuid(),'test','STARTING',1);
   RAISE EXCEPTION '已关闭会话允许新建录像';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 IF api.update_remote_session_state('rs-a','ACTIVE',NULL,2,NULL,NULL) THEN RAISE EXCEPTION '已关闭会话复活'; END IF;
END $$;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='qa-directory'),true),set_config('adms.actor_id','dir-qa-directory',true);
SELECT api.create_remote_session('rs-b',('_' || repeat('A',42)),'dir-qa-directory','dir-qa-directory1','ssh','CREATED',1,4);
SELECT api.create_remote_recording('rr-b','rs-b','dir-qa-directory','dir-qa-directory1','ssh',gen_random_uuid(),'fixture','STARTING',1);
DO $$ BEGIN
 IF EXISTS(SELECT FROM remote_recordings WHERE recording_id='rr-a') OR EXISTS(SELECT FROM recording_playback_tokens WHERE token_id='rpt-a')
   OR api.recordings_v2_authorize_playback('rr-a','hash-a',('-' || repeat('A',42)),'dir-default',2,60000,1000)
   OR api.update_remote_recording_state('rr-a','FAILED',NULL,2,NULL) OR api.recording_worker_realm(NULL,NULL,'rs-a') IS NOT NULL
   THEN RAISE EXCEPTION '录像读取、更新、播放票据或内部归属查询跨租户'; END IF;
 BEGIN
   PERFORM api.create_remote_recording('rr-other','rs-a','dir-qa-directory','dir-qa-directory1','ssh',gen_random_uuid(),'test','STARTING',1);
   RAISE EXCEPTION '录像可使用另一租户会话';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN
   PERFORM api.create_recording_playback_token('rpt-other','hash-other',('_' || repeat('A',42)),'dir-qa-directory','rr-a',10,1);
   RAISE EXCEPTION '允许为其他租户录像签票';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 IF NOT api.update_remote_recording_state('rr-b','RECORDING',2,NULL,NULL) THEN RAISE EXCEPTION '本租户不能更新录像'; END IF;
 IF (SELECT (total,items::jsonb->0->>'recording_id') IS DISTINCT FROM (1::bigint,'rr-b'::text) FROM pg_temp.recordings('dir-qa-directory',10,'SSH',2,2,0)) OR
    (SELECT total<>1 OR items::jsonb<>'[]'::jsonb FROM pg_temp.recordings('dir-qa-directory',10,'',NULL,NULL,10)) OR
    (SELECT total<>0 FROM pg_temp.recordings('dir-default',10,'',NULL,NULL,0)) OR
    (SELECT total<>0 FROM pg_temp.recordings('dir-qa-directory',10,'',3,NULL,0)) THEN RAISE EXCEPTION '录像分页泄露身份、范围错误或越界页总数丢失'; END IF;
 IF EXISTS(SELECT FROM pg_temp.http_session('rs-a',('-' || repeat('A',42)))) OR EXISTS(SELECT FROM remote_sessions WHERE session_id='rs-a') OR api.update_remote_session_state('rs-a','ACTIVE',NULL,2,NULL,NULL)
   OR api.delete_expired_remote_sessions(3)<>0 THEN RAISE EXCEPTION '读取、更新或清理越过租户'; END IF;
END $$;
-- 使用同一租户的另一个操作者身份，不可借用上一位用户的查询参数。
SELECT set_config('adms.actor_id','another-reader',true);
DO $$ BEGIN IF (SELECT total<>0 FROM pg_temp.recordings('dir-qa-directory',10,'',NULL,NULL,0)) THEN
  RAISE EXCEPTION '同租户内替换本人录像所有者参数有效'; END IF; END $$;
RESET ROLE;
-- 两个租户各有一个执行中的预览，在真实的内部路由上验证租约与结构外键。
INSERT INTO recording_generations(generation_id,recording_id,profile_version,state,source_expires_at_ms,preview_expires_at_ms,created_at_ms,updated_at_ms)
 VALUES('00000000-0000-4000-8000-00000000000b','rr-b',1,'RUNNING',10,10,1,1);
INSERT INTO recording_jobs(job_id,generation_id,owner_id,kind,priority,state,lease_token,lease_expires_at_ms,available_at_ms,created_at_ms,updated_at_ms)
 VALUES('00000000-0000-4000-9000-00000000000b','00000000-0000-4000-8000-00000000000b','dir-qa-directory','PREVIEW',1,'RUNNING',
 '00000000-0000-4000-a000-00000000000b',1,1,1,1);
SELECT set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='default'),true),set_config('adms.actor_id','dir-default',true);
INSERT INTO recording_generations(generation_id,recording_id,profile_version,state,source_expires_at_ms,preview_expires_at_ms,created_at_ms,updated_at_ms)
 VALUES('00000000-0000-4000-8000-00000000000a','rr-a',1,'RUNNING',10,10,1,1);
INSERT INTO recording_jobs(job_id,generation_id,owner_id,kind,priority,state,lease_token,lease_expires_at_ms,available_at_ms,created_at_ms,updated_at_ms)
 VALUES('00000000-0000-4000-9000-00000000000a','00000000-0000-4000-8000-00000000000a','dir-default','PREVIEW',1,'RUNNING',
 '00000000-0000-4000-a000-00000000000a',(extract(epoch FROM clock_timestamp())*1000)::bigint+300000,1,1,1);
DO $$ BEGIN
 BEGIN
   INSERT INTO recording_jobs(job_id,generation_id,owner_id,kind,priority,state,available_at_ms,created_at_ms,updated_at_ms)
    VALUES(gen_random_uuid(),'00000000-0000-4000-8000-00000000000b','dir-default','PARSE',1,'PENDING',1,1,1);
   RAISE EXCEPTION '允许把本租户作业绑定到别的租户';
 EXCEPTION WHEN foreign_key_violation THEN NULL; END;
END $$;
INSERT INTO recording_media_objects(object_id,generation_id,storage_operation_id,wrapped_dek,kind,sequence,first_frame,end_frame_exclusive,start_ms,duration_ms,state,expires_at_ms,created_at_ms)
 VALUES('00000000-0000-4000-b000-00000000000a','00000000-0000-4000-8000-00000000000a',gen_random_uuid(),'test-key','AUDIT_FILE',0,10,20,1,1,'COMMITTED',100,1);
INSERT INTO recording_audit_events(object_id,ordinal,kind,direction,first_frame,end_frame_exclusive,event_at_ms,completeness,metadata_expires_at_ms,body_available)
 VALUES('00000000-0000-4000-b000-00000000000a',0,'FILE','client_to_server',10,20,1,'complete',200,true);
SET LOCAL ROLE directory_reader;
DO $$ DECLARE obj uuid:='00000000-0000-4000-b000-00000000000a'; BEGIN
 IF NOT EXISTS(SELECT FROM pg_temp.audit_detail('rr-a','dir-default',obj,0,99) WHERE wrapped='test-key') OR
    NOT EXISTS(SELECT FROM pg_temp.audit_detail('rr-a','dir-default',obj,0,100) WHERE wrapped IS NULL AND metadata @> '{"metadataOnly":true,"firstFrame":10,"endFrameExclusive":20}') OR
    EXISTS(SELECT FROM pg_temp.audit_detail('rr-a','dir-default',obj,0,200)) THEN RAISE EXCEPTION '审计正文或索引保留边界错误'; END IF;
 PERFORM set_config('adms.actor_id','different-user',true);
 IF EXISTS(SELECT FROM pg_temp.audit_detail('rr-a','dir-default',obj,0,50)) THEN RAISE EXCEPTION '非本人读取审计详情'; END IF;
 PERFORM set_config('adms.actor_id','dir-default',true);
 PERFORM set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='qa-directory'),true);
 IF EXISTS(SELECT FROM pg_temp.audit_detail('rr-a','dir-default',obj,0,50)) THEN RAISE EXCEPTION '跨租户读取审计详情'; END IF;
 PERFORM set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='default'),true);
END $$;
DO $$ BEGIN
 IF EXISTS(SELECT FROM recording_jobs WHERE owner_id='dir-qa-directory') OR EXISTS(SELECT FROM recording_generations WHERE recording_id='rr-b')
 THEN RAISE EXCEPTION '媒体作业或预览跨租户可见'; END IF;
END $$;
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','',true);
DO $$ BEGIN
 IF EXISTS(SELECT FROM remote_sessions) OR api.delete_expired_remote_sessions(3)<>1 THEN RAISE EXCEPTION '后台清理或无身份隔离错误'; END IF;
 IF api.recording_worker_realm('00000000-0000-4000-9000-00000000000a','00000000-0000-4000-a000-00000000000a',NULL) IS DISTINCT FROM (SELECT id FROM tenants WHERE code='default') OR
    api.recording_worker_realm('00000000-0000-4000-9000-00000000000a',gen_random_uuid(),NULL) IS NOT NULL OR
    api.recording_worker_realm('00000000-0000-4000-9000-00000000000b','00000000-0000-4000-a000-00000000000b',NULL) IS NOT NULL
 THEN RAISE EXCEPTION '执行器接受错误或过期租约，或拒绝有效租约'; END IF;
 IF api.recording_worker_realm(NULL,NULL,'rs-a') IS DISTINCT FROM (SELECT id FROM tenants WHERE code='default') OR
    api.recording_worker_realm(NULL,NULL,'rs-b') IS DISTINCT FROM (SELECT id FROM tenants WHERE code='qa-directory') OR
    api.recording_worker_realm(NULL,NULL,'rs-unknown') IS NOT NULL THEN RAISE EXCEPTION '会话清理后录像归属路由错误'; END IF;
 IF data.session_tenant() IS NOT NULL THEN RAISE EXCEPTION '后台清理泄漏租户上下文'; END IF;
END $$;
RESET ROLE;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='default'),true),set_config('adms.actor_id','dir-default',true);
DELETE FROM iam_role_effective_api_grants WHERE role_id='dir-default' AND api_code='POST:/api/v1/remote/sessions/{sessionId}/files';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF pg_temp.file_access('dir-default1','ssh') THEN RAISE EXCEPTION '已撤销文件权限仍可继续传输'; END IF; END $$;
SELECT api.create_remote_session('rs-revoke',('-' || repeat('A',42)),'dir-default','dir-default1','ssh','CREATED',3,10);
DO $$ BEGIN IF NOT EXISTS(SELECT FROM pg_temp.http_session('rs-revoke',('-' || repeat('A',42)))) THEN RAISE EXCEPTION '设备撤权前应可读取新会话'; END IF; END $$;
RESET ROLE;
INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES('dir-default','POST:/api/v1/remote/sessions/{sessionId}/files',0);
DELETE FROM user_resources WHERE user_id='dir-default' AND device_id='dir-default1';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN
 IF EXISTS(SELECT FROM pg_temp.guacd_method('dir-default1','ssh')) THEN RAISE EXCEPTION '设备撤权后仍可选择隧道凭据'; END IF;
 IF EXISTS(SELECT FROM pg_temp.http_session('rs-revoke',('-' || repeat('A',42)))) THEN RAISE EXCEPTION '设备撤权后仍可访问 HTTP 远程会话'; END IF;
 IF EXISTS(SELECT FROM pg_temp.audit_detail('rr-a','dir-default','00000000-0000-4000-b000-00000000000a',0,50)) THEN RAISE EXCEPTION '设备撤权后仍可读取审计详情'; END IF;
 IF pg_temp.file_access('dir-default1','ssh') THEN RAISE EXCEPTION '设备撤权后仍可继续文件操作'; END IF;
 IF api.recordings_v2_authorize_playback('rr-a','hash-a',('-' || repeat('A',42)),'dir-default',3,60000,1000)
    OR (SELECT total<>0 FROM pg_temp.recordings('dir-default',10,'',NULL,NULL,0)) THEN
   RAISE EXCEPTION '设备撤权后仍能读取录像'; END IF;
 BEGIN
   PERFORM api.create_recording_playback_token('rpt-revoked','hash-revoked',('-' || repeat('A',42)),'dir-default','rr-a',10,3);
   RAISE EXCEPTION '设备撤权后仍能签发新票';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS(SELECT FROM database_workspace_methods) THEN RAISE EXCEPTION '仅拥有 SSH 权限可访问数据库'; END IF; END $$;
RESET ROLE;
DELETE FROM iam_role_feature_grants WHERE role_id='dir-default' AND feature_key='feature.remote-connection.protocol.ssh';
INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES('dir-default','feature.remote-connection.protocol.database',0);
INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES
  ('dir-default','POST:/api/v1/remote/database-tabs',0),('dir-default','POST:/api/v1/remote/database-tabs/{tab}',0);
SAVEPOINT split_db_roles;
INSERT INTO iam_roles(id,name,code,group_id,created_at,updated_at) VALUES('db-split','查询角色','split','dir-default',0,0);
INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES('dir-default','db-split','dir-default',0);
INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES('db-split','feature.remote-connection.protocol.database',0);
UPDATE iam_role_effective_api_grants SET role_id='db-split' WHERE role_id='dir-default' AND api_code='POST:/api/v1/remote/database-tabs/{tab}';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS(SELECT FROM database_workspace_methods) OR EXISTS(SELECT FROM pg_temp.database_method('dir-default-db','db:postgres',false))
 THEN RAISE EXCEPTION '工作台不得拼接不同角色的建连和查询权限'; END IF; END $$;
RESET ROLE;
ROLLBACK TO split_db_roles;
SET LOCAL ROLE directory_reader;
DO $$ BEGIN
 IF pg_temp.directory('','','')->'items' IS DISTINCT FROM jsonb_build_array(jsonb_build_object(
    'id','dir-default-db','name','数据库','groupName',(SELECT group_name FROM database_workspace_methods WHERE id='dir-default-db'),
    'groupId',(SELECT group_id FROM data.devices WHERE id='dir-default-db'),'preferredProtocol','db:postgres',
    'protocols',jsonb_build_array('db:postgres'))) THEN
    RAISE EXCEPTION '仅数据库协议的目录必须只列出本租户明确分配且有授权的数据库'; END IF;
 IF (SELECT count(*) FROM database_workspace_methods)<>1 OR NOT EXISTS (
    SELECT FROM database_workspace_methods WHERE id='dir-default-db' AND protocol='db:postgres') THEN
    RAISE EXCEPTION '数据库工作台未正确过滤已登记方法、设备分配或租户'; END IF;
 IF NOT EXISTS (SELECT FROM pg_temp.database_method('dir-default-db','db:postgres',false)
    WHERE port=15432 AND username='dir-default-chosen' AND options::jsonb->>'database'='fixture_db') OR
    EXISTS (SELECT FROM pg_temp.database_method('dir-default-db','db:mysql',false)) OR
    EXISTS (SELECT FROM pg_temp.database_method('dir-default-unassigned','db:postgres',false)) OR
    EXISTS (SELECT FROM pg_temp.database_method('dir-qa-directory-db','db:postgres',false)) OR
    EXISTS (SELECT FROM pg_temp.database_method('dir-qa-directory-db','db:postgres',true)) THEN
    RAISE EXCEPTION '工作台实际连接计划的端口、凭据、方法或租户边界错误'; END IF;
 IF EXISTS (SELECT FROM remote_connect_methods WHERE protocol LIKE 'db:%') THEN RAISE EXCEPTION '数据库协议进入 guacd'; END IF;
END $$;
RESET ROLE;
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS (SELECT FROM pg_temp.database_method('dir-default-db','db:postgres',true)) THEN
  RAISE EXCEPTION '远程连接授权不能代替资产试连权限'; END IF; END $$;
RESET ROLE;
INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES
  ('dir-default','feature.my-assets.device-management.view',0),('dir-default','feature.my-assets.device-management.test-connection',0);
INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES
  ('dir-default','GET:/api/v1/my-assets/devices',0),('dir-default','POST:/api/v1/my-assets/devices/test-database',0);
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_temp.database_method('dir-default-db','db:postgres',true)) OR
  EXISTS (SELECT FROM pg_temp.database_method('dir-default-unassigned','db:postgres',true)) OR
  EXISTS (SELECT FROM pg_temp.database_method('dir-qa-directory-db','db:postgres',true)) THEN
  RAISE EXCEPTION '试连必须同时匹配租户、明确分配以及资产试连授权'; END IF; END $$;
RESET ROLE;
-- 显式选择已失效时，不能静默借用另一个可用账户。
UPDATE device_credentials SET encrypted_password=NULL WHERE id='dir-default-pg2';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS (SELECT FROM pg_temp.database_method('dir-default-db','db:postgres',false) WHERE username IS NOT NULL) THEN
  RAISE EXCEPTION '所选凭据不可用时连接计划换用了其他账号'; END IF; END $$;
RESET ROLE;
DELETE FROM user_resources WHERE user_id='dir-default' AND device_id='dir-default-db';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS (SELECT FROM pg_temp.database_method('dir-default-db','db:postgres',false)) OR
  EXISTS (SELECT FROM pg_temp.database_method('dir-default-db','db:postgres',true)) THEN
  RAISE EXCEPTION '撤销单台设备后仍可获取连接计划'; END IF; END $$;
RESET ROLE;
INSERT INTO user_resources(user_id,resource_id,device_id) VALUES ('dir-default','dir-default-db','dir-default-db');
DELETE FROM tenant_package_features WHERE package_id=(SELECT package_id FROM tenants WHERE code='default') AND feature_key='feature.remote-connection.device-type.server';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS(SELECT FROM remote_directory_methods) THEN RAISE EXCEPTION '类别撤权后目录仍可见'; END IF; END $$;
DO $$ BEGIN IF EXISTS(SELECT FROM remote_connect_methods) THEN RAISE EXCEPTION '类别撤权后仍可继续连接'; END IF; END $$;
DO $$ BEGIN IF EXISTS(SELECT FROM database_workspace_methods) THEN RAISE EXCEPTION '套餐收缩后数据库仍可用'; END IF; END $$;
ROLLBACK;
