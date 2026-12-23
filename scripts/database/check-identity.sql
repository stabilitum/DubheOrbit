DO $$
BEGIN
  IF current_database()<>'device_manage' OR NOT EXISTS (SELECT FROM data.iam_users WHERE bootstrap_admin)
    OR EXISTS (SELECT FROM data.credential_change_decisions)
    OR EXISTS (SELECT FROM auth.iam_writes) THEN
    RAISE EXCEPTION '目标库或准备状态不符合切换条件';
  END IF;
  IF EXISTS (SELECT FROM data.iam_users u FULL JOIN auth.auth_credentials c ON u.id=c.principal_id
    WHERE (u.tenant_id,u.username,u.status,u.authz_version) IS DISTINCT FROM
      (c.tenant_id,c.username,c.enabled,c.credential_version)
    OR c.normalized_username IS DISTINCT FROM translate(u.username,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')
    OR c.enabled AND c.revoked_at IS NOT NULL) THEN
    RAISE EXCEPTION '用户、租户、登录名、启用状态或授权版本不一致';
  END IF;
  IF has_table_privilege('AuroraDVM_User','auth.auth_credentials','SELECT')
     OR has_table_privilege('adms_auth_app','data.iam_users','UPDATE')
     OR has_function_privilege('adms_auth_app','identity.bootstrap_credential(text,bigint,uuid)','EXECUTE')
     OR has_function_privilege('AuroraDVM_User','api.record_credential_decision(uuid)','EXECUTE')
     OR to_regprocedure('identity.finish_credential_change(uuid,boolean,bigint)') IS NOT NULL
     OR has_function_privilege('AuroraDVM_User','identity.stage_password(uuid,text,text,bigint,text,text,uuid,text)','EXECUTE')
     OR has_function_privilege('AuroraDVM_User','api.touch_iam_users_bound_to_role(text,bigint)','EXECUTE')
     OR NOT has_function_privilege('AuroraDVM_User','api.advance_role_members(text,bigint)','EXECUTE')
     OR NOT has_function_privilege('AuroraDVM_User','api.edit_role_members(text,text,text,text,text,text,text,text,text)','EXECUTE')
     OR NOT has_function_privilege('AuroraDVM_User','api.permits_request(uuid,text,bigint,bigint,text)','EXECUTE')
     OR NOT has_function_privilege('AuroraDVM_User','api.directory_stamp(uuid,text,bigint,bigint,text,boolean,boolean)','EXECUTE')
     OR NOT has_function_privilege('adms_auth_owner','api.lock_identity_realm(uuid,bigint)','EXECUTE')
     OR has_function_privilege('adms_auth_app','api.lock_identity_realm(uuid,bigint)','EXECUTE')
     OR has_function_privilege('AuroraDVM_User','api.lock_identity_realm(uuid,bigint)','EXECUTE')
     OR has_function_privilege('adms_auth_app','identity.commit_password(uuid,text,text)','EXECUTE')
     OR NOT has_function_privilege('AuroraDVM_User','identity.commit_password(uuid,text,text)','EXECUTE')
     OR NOT has_function_privilege('AuroraDVM_User','identity.revoke_credentials(text[],bigint[],text)','EXECUTE')
     OR NOT has_function_privilege('AuroraDVM_User','identity.sync_credentials(text[],bigint[],text)','EXECUTE')
     OR EXISTS (SELECT FROM auth.prepared_passwords)
     OR (SELECT count(*) FROM pg_trigger WHERE (tgrelid,tgname) IN
       (('data.iam_users'::regclass,'capture_identity'),('auth.iam_writes'::regclass,'require_iam_commit'))
       AND tgenabled IN ('O','A'))<>2 THEN
    RAISE EXCEPTION '身份域权限或事务约束不符合切换条件';
  END IF;
END $$;
SELECT count(*) AS matched_users FROM data.iam_users;
