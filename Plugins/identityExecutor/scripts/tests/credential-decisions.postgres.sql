-- 使用 CI 临时数据库，所有凭据均为独立测试夹具。
\ir legacy-credential-contract.psql
BEGIN;
CREATE ROLE credential_decision_runtime NOLOGIN;
GRANT USAGE ON SCHEMA identity, auth, auth_audit TO credential_decision_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA identity TO credential_decision_runtime;
SET LOCAL ROLE credential_decision_runtime;
DO $$
DECLARE
  h TEXT := '$argon2id$v=19$m=19456,t=2,p=1$Hof+1p0uOu9Lf0Q0eX2TXg$7M1C5zhDReUnM2H2vCXFNxHgAVRK2/vVO3B9ee3WPs8';
BEGIN
  ASSERT NOT has_function_privilege(current_user, 'auth.create_credential(text,text,text,text,boolean,bigint,bigint,uuid)', 'EXECUTE');
  ASSERT NOT has_function_privilege(current_user, 'auth.advance_credential(text,text,text,text,boolean,bigint,bigint,bigint)', 'EXECUTE');
  ASSERT NOT has_function_privilege(current_user, 'auth.revoke_credential_if_version(text,bigint,bigint)', 'EXECUTE');
  BEGIN PERFORM identity.bootstrap_credential(h,0,NULL); RAISE EXCEPTION '空租户被接受'; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  BEGIN PERFORM identity.bootstrap_credential(h,0,'00000000-0000-0000-0000-000000000000'); RAISE EXCEPTION '零租户被接受'; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  ASSERT identity.bootstrap_credential(h, 0, '46dbecb9-b840-4f9c-a483-a523b7c010db') = 'created';
  ASSERT identity.bootstrap_credential(h, 1, gen_random_uuid()) = 'bootstrap_conflict';
  ASSERT (SELECT principal_id='user-bootstrap-admin' AND credential_version=1 FROM identity.find_principal_credential('user-bootstrap-admin','admin'));
  DECLARE ids uuid[];
  BEGIN
    SELECT array_agg(event_id) INTO ids FROM identity.claim_outbox_events('owner-a',10,40,64);
    ASSERT cardinality(ids)>0;
    BEGIN
      PERFORM identity.finish_identity_delivery('owner-b',ids,true,11);
      RAISE EXCEPTION '接受了其他消费者的回执';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    BEGIN
      PERFORM identity.finish_identity_delivery('owner-a',ids,true,40);
      RAISE EXCEPTION '接受了过期回执';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    ASSERT (SELECT count(*) FROM identity.claim_outbox_events('owner-b',41,80,64))=cardinality(ids);
    ASSERT identity.finish_identity_delivery('owner-b',ids,false,42);
    ASSERT NOT EXISTS(SELECT FROM identity.claim_outbox_events('owner-c',43,80,64));
    ASSERT (SELECT count(*) FROM identity.claim_outbox_events('owner-c',5000,6000,64))=cardinality(ids);
    ASSERT identity.finish_identity_delivery('owner-c',ids,true,5001);
    ASSERT NOT EXISTS(SELECT FROM identity.claim_outbox_events('owner-d',7000,8000,64));
  END;
END;
$$;
RESET ROLE;
DO $$ BEGIN ASSERT (SELECT tenant_id='46dbecb9-b840-4f9c-a483-a523b7c010db' FROM auth.auth_credentials WHERE principal_id='user-bootstrap-admin'); END; $$;
ROLLBACK;

BEGIN;
DO $$
DECLARE
  sid TEXT := repeat('s',43);
  ticket BYTEA := decode(repeat('34',32),'hex');
  receipt BYTEA := decode(repeat('35',32),'hex');
BEGIN
  INSERT INTO auth.auth_sessions (session_epoch,session_id,principal_id,authz_version_snapshot,
    created_at,last_seen_at,expires_at,absolute_expires_at) VALUES (0,sid,'actor',3,1,2,30000,40000);
  INSERT INTO auth.auth_tickets(ticket_hash,session_id,principal_id,authz_version_snapshot,
    device_id,protocol,source_session_id,expires_at,created_at)
    VALUES (ticket,sid,'actor',3,'device','ssh','remote',25000,3);
  ASSERT NOT EXISTS(SELECT FROM identity.consume_ticket(ticket,receipt,4,sid,'other','ssh','remote'));
  ASSERT EXISTS(SELECT FROM identity.consume_ticket(ticket,receipt,4,sid,'device','ssh','remote'));
  ASSERT NOT EXISTS(SELECT FROM identity.consume_ticket(ticket,receipt,5,sid,'device','ssh','remote'));
  ASSERT NOT EXISTS(SELECT FROM identity.redeem_ticket_receipt(receipt,5,sid,'device','ssh','other'));
  ASSERT NOT EXISTS(SELECT FROM identity.redeem_ticket_receipt(receipt,10005,sid,'device','ssh','remote'));
  UPDATE auth.auth_sessions SET revoked_at=5 WHERE session_id=sid;
  ASSERT NOT EXISTS(SELECT FROM identity.redeem_ticket_receipt(receipt,6,sid,'device','ssh','remote'));
  UPDATE auth.auth_sessions SET revoked_at=NULL WHERE session_id=sid;
  ASSERT EXISTS(SELECT FROM identity.redeem_ticket_receipt(receipt,7,sid,'device','ssh','remote'));
  ASSERT NOT EXISTS(SELECT FROM identity.redeem_ticket_receipt(receipt,8,sid,'device','ssh','remote'));
END $$;
ROLLBACK;

DO $$
DECLARE
  tenant_a UUID := gen_random_uuid();
  tenant_b UUID := gen_random_uuid();
  a UUID := 'e0f0c3e6-185d-4ce8-8774-d717ac1e39aa';
  b UUID := '3438ee45-8f7c-42fa-9554-27b117942df3';
  h TEXT := '$argon2id$v=19$m=19456,t=2,p=1$Hof+1p0uOu9Lf0Q0eX2TXg$7M1C5zhDReUnM2H2vCXFNxHgAVRK2/vVO3B9ee3WPs8';
BEGIN
  -- 先取消空批次，模拟 IPC 超时后才抵达的 prepare；下次扫描仍可找到并取消它。
  PERFORM identity.finish_credential_change(a,false,0);
  ASSERT identity.prepare_credential_change(a,'create','p1','User1','user1',h,true,NULL,0,tenant_a) = 'prepared';
  ASSERT identity.login_identity(tenant_a,'user1') IS NULL;
  ASSERT NOT EXISTS(SELECT 1 FROM identity.find_principal_credential('p1','user1'));
  ASSERT identity.bootstrap_credential(h, 0, gen_random_uuid()) = 'bootstrap_conflict';
  ASSERT EXISTS(SELECT 1 FROM identity.pending_credential_changes(NULL) AS id WHERE id = a);
  ASSERT identity.prepare_credential_change(b,'create','p2','USER1','user1',h,true,NULL,0,tenant_a) = 'username_conflict';
  ASSERT identity.prepare_credential_change(b,'create','p2','USER1','user1',h,true,NULL,0,tenant_b) = 'username_conflict';
  ASSERT identity.prepare_credential_change(b,'create','p2','User2','user2',h,true,NULL,0,tenant_b) = 'prepared';
  PERFORM identity.finish_credential_change(b,true,1);
  PERFORM identity.finish_credential_change(a,true,1);
  ASSERT (SELECT count(*) FROM auth.auth_credentials WHERE normalized_username='user1') = 1;
  ASSERT identity.login_identity(tenant_a,'user1') = 'p1';
  ASSERT identity.login_identity(tenant_b,'user1') IS NULL;
  DECLARE parent text := repeat('s',43); shadow uuid := gen_random_uuid();
  BEGIN
    INSERT INTO auth.auth_sessions(session_epoch,session_id,principal_id,authz_version_snapshot,
      created_at,last_seen_at,expires_at,absolute_expires_at) VALUES(0,parent,'p1',0,1,2,90,100);
    ASSERT NOT identity.manage_shadow_session('start',parent,shadow,tenant_a,'p2',0,3);
    ASSERT NOT identity.manage_shadow_session('check',parent,shadow,tenant_b,'p2',0,3);
    ASSERT identity.manage_shadow_session('start',parent,shadow,tenant_b,'p2',0,3);
    ASSERT identity.manage_shadow_session('check',parent,shadow,tenant_b,'p2',0,4);
    ASSERT NOT identity.manage_shadow_session('check',parent,shadow,tenant_b,'p2',1,4);
    ASSERT NOT identity.manage_shadow_session('check',parent,shadow,tenant_b,'p2',0,90);
    UPDATE auth.auth_sessions SET screen_lock_id=gen_random_uuid() WHERE session_id=parent;
    ASSERT NOT identity.manage_shadow_session('check',parent,shadow,tenant_b,'p2',0,5);
    UPDATE auth.auth_sessions SET screen_lock_id=NULL WHERE session_id=parent;
    ASSERT NOT identity.manage_shadow_session('end',repeat('t',43),shadow,NULL,NULL,NULL,6);
    ASSERT identity.manage_shadow_session('end',parent,shadow,NULL,NULL,NULL,6);
    ASSERT identity.manage_shadow_session('end',parent,shadow,NULL,NULL,NULL,7);
    ASSERT NOT identity.manage_shadow_session('start',parent,shadow,tenant_b,'p2',0,8);
    ASSERT NOT identity.manage_shadow_session('check',parent,shadow,tenant_b,'p2',0,8);
    DELETE FROM auth.auth_sessions WHERE session_id=parent;
  END;
  ASSERT identity.login_identity(NULL,'user1') IS NULL;
  ASSERT NOT EXISTS(SELECT 1 FROM identity.find_principal_credential('missing','user1'));
  ASSERT identity.prepare_credential_change(b,'revoke','p2',NULL,NULL,NULL,NULL,0,NULL,NULL) = 'prepared';
  ASSERT identity.prepare_credential_change(b,'revoke','p1',NULL,NULL,NULL,NULL,0,NULL,NULL) = 'prepared';
  PERFORM identity.finish_credential_change(b,true,1);
  ASSERT identity.login_identity(tenant_a,'user1') IS NULL;
  ASSERT NOT EXISTS(SELECT 1 FROM identity.pending_credential_changes(NULL));
  ASSERT NOT EXISTS(SELECT 1 FROM identity.find_principal_credential('p1','user1'));

  ASSERT NOT EXISTS(SELECT FROM identity.recent_password_hashes('p1',32));
  -- 一个提交决议原子发布整个批次；确认响应丢失后可重复结算。
  ASSERT identity.prepare_credential_change(a,'create','p1','User1','user1',h,true,NULL,0,tenant_a) = 'prepared';
  ASSERT identity.prepare_credential_change(a,'create','p2','User2','user2',h,true,NULL,0,tenant_a) = 'prepared';
  PERFORM identity.finish_credential_change(a,true,2);
  PERFORM identity.finish_credential_change(a,true,3);
  ASSERT (SELECT count(*) FROM auth.auth_credentials) = 2;
  ASSERT (SELECT count(*) FROM auth_audit.audit_event WHERE action='auth.credential.created') = 4;

  INSERT INTO auth.auth_login_proofs (proof_hash,principal_id,credential_version,expires_at,created_at)
    VALUES (decode(repeat('31',32),'hex'),'p1',0,100,1);
  INSERT INTO auth.auth_sessions (session_epoch,session_id,principal_id,authz_version_snapshot,created_at,last_seen_at,expires_at,absolute_expires_at)
    VALUES (0,'old-session','p1',0,1,2,90,100), (0,'other-session','other',0,1,2,90,100);
  INSERT INTO auth.auth_tickets (ticket_hash,session_id,principal_id,authz_version_snapshot,device_id,protocol,source_session_id,expires_at,created_at)
    VALUES (decode(repeat('32',32),'hex'),'old-session','p1',0,'device','ssh','source',90,1);
  -- 新密码和版本准备后，取消必须保留原版本、密码、会话与启用状态。
  ASSERT identity.prepare_credential_change(b,'advance','p1','User1','user1',h,false,0,1,NULL) = 'prepared';
  ASSERT identity.prepare_credential_change(a,'revoke','p1',NULL,NULL,NULL,NULL,0,NULL,NULL) = 'version_conflict';
  PERFORM identity.finish_credential_change(b,false,4);
  ASSERT (SELECT revoked_at IS NULL FROM auth.auth_sessions WHERE session_id='old-session');
  ASSERT (SELECT revoked_at IS NULL FROM auth.auth_login_proofs WHERE principal_id='p1');
  ASSERT (SELECT revoked_at IS NULL FROM auth.auth_tickets WHERE principal_id='p1');
  ASSERT (SELECT enabled AND credential_version=0 AND password_hash=h FROM identity.find_principal_credential('p1','user1'));
  ASSERT identity.prepare_credential_change(b,'advance','p1','Rename','rename',NULL,false,0,1,NULL) = 'prepared';
  ASSERT identity.prepare_credential_change(b,'revoke','p2',NULL,NULL,NULL,NULL,0,NULL,NULL) = 'prepared';
  PERFORM identity.finish_credential_change(b,true,5);
  ASSERT (SELECT revoked_at=5 FROM auth.auth_sessions WHERE session_id='old-session');
  ASSERT (SELECT revoked_at=5 FROM auth.auth_login_proofs WHERE principal_id='p1');
  ASSERT (SELECT revoked_at=5 FROM auth.auth_tickets WHERE principal_id='p1');
  ASSERT (SELECT revoked_at IS NULL FROM auth.auth_sessions WHERE session_id='other-session');
  ASSERT NOT EXISTS(SELECT 1 FROM identity.find_principal_credential('p1','user1'));
  ASSERT NOT EXISTS(SELECT 1 FROM identity.find_principal_credential('p2','user2'));
  ASSERT (SELECT NOT enabled AND credential_version=1 AND password_hash=h FROM identity.find_principal_credential('p1','rename'));
  ASSERT identity.prepare_credential_change(a,'revoke','p1',NULL,NULL,NULL,NULL,0,NULL,NULL) = 'version_conflict';
  ASSERT identity.prepare_credential_change(a,'revoke','p1',NULL,NULL,NULL,NULL,1,NULL,NULL) = 'prepared';
  PERFORM identity.finish_credential_change(a,false,6);
  ASSERT (SELECT count(*) FROM auth.auth_credentials) = 1;
  ASSERT (SELECT array_agg(x) = ARRAY[h] FROM identity.recent_password_hashes('p1',3) x);
  ASSERT identity.prepare_credential_change(a,'advance','p1','Rename','rename',replace(h,'7M1C','6M1C'),true,1,2,NULL) = 'prepared';
  PERFORM identity.finish_credential_change(a,false,6);
  ASSERT (SELECT array_agg(x) = ARRAY[h] FROM identity.recent_password_hashes('p1',3) x);
  ASSERT identity.prepare_credential_change(a,'advance','p1','Rename','rename',replace(h,'7M1C','6M1C'),true,1,2,NULL) = 'prepared';
  PERFORM identity.finish_credential_change(a,true,7);
  ASSERT (SELECT array_agg(x) = ARRAY[replace(h,'7M1C','6M1C'),h] FROM identity.recent_password_hashes('p1',3) x);
  ASSERT identity.prepare_credential_change(a,'revoke','p1',NULL,NULL,NULL,NULL,2,NULL,NULL) = 'prepared';
  PERFORM identity.finish_credential_change(a,true,8);
  ASSERT NOT EXISTS(SELECT FROM identity.recent_password_hashes('p1',32));
  ASSERT NOT EXISTS(SELECT 1 FROM auth.auth_credentials);
END;
$$;
