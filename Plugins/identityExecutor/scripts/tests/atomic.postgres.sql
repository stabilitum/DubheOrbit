-- 仅在隔离的 CI 数据库中执行。测试数据不离开回滚事务。
BEGIN;
DO $$
DECLARE realm uuid; op uuid:=gen_random_uuid(); account text:='atomic-fixture';
BEGIN
  ASSERT NOT has_table_privilege('AuroraDVM_User','auth.auth_credentials','SELECT');
  ASSERT NOT has_table_privilege('adms_auth_app','data.iam_users','UPDATE');
  ASSERT NOT has_function_privilege('adms_auth_app','identity.bootstrap_credential(text,bigint,uuid)','EXECUTE');
  ASSERT to_regprocedure('identity.finish_credential_change(uuid,boolean,bigint)') IS NULL;
  ASSERT NOT has_function_privilege('AuroraDVM_User','identity.find_principal_credential(text,text)','EXECUTE');
  SELECT id INTO STRICT realm FROM data.tenants WHERE is_system;
  PERFORM set_config('adms.tenant_id',realm::text,true);
  PERFORM set_config('adms.actor_id','',true);
  INSERT INTO data.iam_user_groups(tenant_id,id,code,name,path,depth,created_at,updated_at)
    VALUES(realm,'atomic-group','atomic-group','身份测试','/身份测试',0,1,1);
  INSERT INTO data.iam_invitation_codes(id,code_hash,name,target_group_id,status,created_by_user_id,created_by_group_id,created_at)
    VALUES('atomic-invite','atomic-hash','身份测试','atomic-group','active','user-bootstrap-admin','grp-root-admins',1);
  INSERT INTO data.iam_users(tenant_id,id,username,invitation_code_id,created_at,updated_at)
    VALUES(realm,account,account,'atomic-invite',1,1);
  INSERT INTO data.iam_user_group_members(tenant_id,user_id,group_id,primary_group,created_at)
    VALUES(realm,account,'atomic-group',true,1);
  BEGIN
    SET CONSTRAINTS ALL IMMEDIATE;
    RAISE EXCEPTION '允许未同步的身份提交';
  EXCEPTION WHEN check_violation THEN
    IF SQLERRM<>'missing_identity_commit' THEN RAISE; END IF;
  END;
  ASSERT NOT has_function_privilege('AuroraDVM_User','identity.stage_password(uuid,text,text,bigint,text,text,uuid,text)','EXECUTE');
  ASSERT NOT has_function_privilege('adms_auth_app','identity.commit_password(uuid,text,text)','EXECUTE');
  ASSERT NOT has_function_privilege('AuroraDVM_User','api.record_credential_decision(uuid)','EXECUTE');
  BEGIN
    PERFORM identity.stage_password(op,NULL,NULL,NULL,account,'$argon2id$fixture');
    RAISE EXCEPTION '允许匿名无邀请准备';
  EXCEPTION WHEN check_violation THEN NULL; END;
  BEGIN
    PERFORM identity.stage_password(op,NULL,NULL,NULL,account,'$argon2id$fixture',gen_random_uuid(),'atomic-invite');
    PERFORM identity.commit_password(op,account,NULL);
    RAISE EXCEPTION '跨租户消费未拒绝';
  EXCEPTION WHEN serialization_failure THEN NULL; END;
  BEGIN
    PERFORM identity.stage_password(op,NULL,NULL,NULL,account,'$argon2id$fixture',realm,'other-invite');
    PERFORM identity.commit_password(op,account,NULL);
    RAISE EXCEPTION '跨邀请消费未拒绝';
  EXCEPTION WHEN serialization_failure THEN NULL; END;
  PERFORM identity.stage_password(op,NULL,NULL,NULL,account,'$argon2id$fixture',realm,'atomic-invite');
  ASSERT identity.login_identity(realm,account) IS NULL;
  BEGIN
    PERFORM set_config('adms.actor_id','unrelated-actor',true);
    PERFORM identity.commit_password(op,account,NULL);
    RAISE EXCEPTION '错误操作者未拒绝';
  EXCEPTION WHEN serialization_failure THEN NULL; END;
  BEGIN
    UPDATE auth.prepared_passwords SET expires_at=clock_timestamp() WHERE operation_id=op;
    PERFORM identity.commit_password(op,account,NULL);
    RAISE EXCEPTION '过期材料仍然有效';
  EXCEPTION WHEN serialization_failure THEN NULL; END;
  BEGIN
    PERFORM identity.commit_password(op,'other',NULL);
    RAISE EXCEPTION '跨账号消费未拒绝';
  EXCEPTION WHEN serialization_failure THEN NULL; END;
  PERFORM identity.commit_password(op,account,NULL);
  BEGIN
    PERFORM identity.commit_password(op,account,NULL);
    RAISE EXCEPTION '重复消费未拒绝';
  EXCEPTION WHEN serialization_failure THEN NULL; END;
  ASSERT identity.login_identity(realm,account)=account;
  INSERT INTO auth.auth_sessions(session_id,principal_id,authz_version_snapshot,session_epoch,
      created_at,last_seen_at,expires_at,absolute_expires_at)
    SELECT repeat('a',43),account,0,session_epoch,1,1,9223372036854775807,9223372036854775807
    FROM data.tenants WHERE id=realm;
  PERFORM set_config('adms.actor_id',account,true);
  BEGIN
    UPDATE auth.auth_sessions SET revoked_at=1 WHERE principal_id=account;
    UPDATE data.iam_users SET authz_version=1 WHERE id=account;
    PERFORM identity.sync_credentials(ARRAY[account],ARRAY[0::bigint],repeat('a',43));
    RAISE EXCEPTION '已撤销会话仍能推进身份';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    UPDATE data.iam_users SET authz_version=1 WHERE id=account;
    PERFORM identity.sync_credentials(ARRAY[account],ARRAY[9::bigint],repeat('a',43));
    RAISE EXCEPTION '错误旧版本未拒绝';
  EXCEPTION WHEN serialization_failure THEN NULL; END;
  BEGIN
    UPDATE data.iam_users SET authz_version=1 WHERE id=account;
    PERFORM identity.sync_credentials(ARRAY[account,account],ARRAY[0::bigint,0::bigint],repeat('a',43));
    RAISE EXCEPTION '重复身份未拒绝';
  EXCEPTION WHEN serialization_failure THEN NULL; END;
  BEGIN
    UPDATE data.iam_users SET status=false,authz_version=1 WHERE id=account;
    PERFORM identity.sync_credentials(ARRAY[account],ARRAY[0::bigint],repeat('a',43));
    ASSERT identity.login_identity(realm,account) IS NULL;
    ASSERT (SELECT revoked_at IS NOT NULL FROM auth.auth_sessions WHERE principal_id=account);
    RAISE EXCEPTION '模拟业务回滚' USING ERRCODE='AD001';
  EXCEPTION WHEN SQLSTATE 'AD001' THEN NULL; END;
  ASSERT identity.login_identity(realm,account)=account;
  ASSERT (SELECT revoked_at IS NULL FROM auth.auth_sessions WHERE principal_id=account);
  PERFORM set_config('adms.actor_id',account,true);
  op:=gen_random_uuid();
  PERFORM identity.stage_password(op,account,account,0,account,'$argon2id$replacement',realm);
  UPDATE data.iam_users SET authz_version=1 WHERE id=account;
  BEGIN
    UPDATE auth.auth_sessions SET revoked_at=1 WHERE principal_id=account;
    PERFORM identity.commit_password(op,account,repeat('a',43));
    RAISE EXCEPTION '已撤销的会话仍然能改密';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM identity.commit_password(op,account,repeat('a',43));
  ASSERT (SELECT revoked_at IS NOT NULL FROM auth.auth_sessions WHERE principal_id=account);
  ASSERT (SELECT count(*)=1 FROM auth.password_history WHERE principal_id=account);
  BEGIN
    PERFORM identity.stage_password(gen_random_uuid(),'atomic-reader',account,0,account,'$argon2id$stale');
    RAISE EXCEPTION '原版本密码准备未拒绝';
  EXCEPTION WHEN serialization_failure THEN NULL; END;
  INSERT INTO auth.auth_sessions(session_id,principal_id,authz_version_snapshot,session_epoch,
      created_at,last_seen_at,expires_at,absolute_expires_at)
    SELECT repeat('b',43),account,1,session_epoch,1,1,9223372036854775807,9223372036854775807
    FROM data.tenants WHERE id=realm;
  DELETE FROM data.iam_user_group_members WHERE user_id=account;
  DELETE FROM data.iam_users WHERE id=account;
  PERFORM identity.revoke_credentials(ARRAY[account],ARRAY[1::bigint],repeat('b',43));
  ASSERT NOT EXISTS (SELECT FROM auth.auth_credentials WHERE principal_id=account);
  ASSERT NOT EXISTS (SELECT FROM auth.iam_writes);
END $$;
SET CONSTRAINTS ALL IMMEDIATE;
ROLLBACK;

-- 用合库后的真实运行角色走完四种协议的票据签发、消费和一次性回执核销。
BEGIN;
INSERT INTO auth.auth_sessions (session_epoch,session_id,principal_id,authz_version_snapshot,
  created_at,last_seen_at,expires_at,absolute_expires_at) VALUES (0,repeat('s',43),'actor',3,1,2,30000,40000);
SET LOCAL ROLE adms_auth_app;
DO $$
DECLARE proto text; sid text:=repeat('s',43); ticket bytea; receipt bytea;
BEGIN
  FOREACH proto IN ARRAY ARRAY['ssh','telnet','vnc','rdp'] LOOP
    ticket:=sha256(convert_to(proto,'UTF8'));
    receipt:=sha256(ticket);
    ASSERT identity.issue_ticket(ticket,sid,'actor','device',proto,'remote',20000,3);
    ASSERT EXISTS(SELECT FROM identity.consume_ticket(ticket,receipt,4,sid,'device',proto,'remote'));
    ASSERT NOT EXISTS(SELECT FROM identity.consume_ticket(ticket,receipt,5,sid,'device',proto,'remote'));
    ASSERT EXISTS(SELECT FROM identity.redeem_ticket_receipt(receipt,6,sid,'device',proto,'remote'));
    ASSERT NOT EXISTS(SELECT FROM identity.redeem_ticket_receipt(receipt,7,sid,'device',proto,'remote'));
  END LOOP;
END $$;
ROLLBACK;
