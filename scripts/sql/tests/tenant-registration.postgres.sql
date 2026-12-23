-- 以实际运行角色的权限注册。测试数据、测试账号与授权均随事务回滚。
BEGIN;
CREATE ROLE registration_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO registration_client;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO registration_client;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO registration_client;
DO $$
DECLARE institution text; account record; department text;
BEGIN
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    FOREACH institution IN ARRAY ARRAY['a','b'] LOOP
        PERFORM set_config('adms.tenant_id','',true);
        PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
        SELECT * INTO STRICT account FROM api.provision_tenant('invite-'||institution,institution,
            (SELECT id FROM data.tenant_packages WHERE code='default'),'invite-admin-'||institution);
        PERFORM set_config('adms.tenant_id',account.tenant_id::text,true);
        PERFORM set_config('adms.actor_id',account.principal_id,true);
        SELECT group_id INTO STRICT department FROM data.iam_user_group_members WHERE user_id=account.principal_id;
        PERFORM api.create_iam_invitation('test-invite-'||institution,'test-hash-'||institution,'注册',NULL,
            department,'active',1,(extract(epoch FROM clock_timestamp())*1000)::bigint+3600000,account.principal_id,department,0);
        PERFORM api.create_iam_invitation_role('test-invite-'||institution,
          (SELECT id FROM data.iam_roles WHERE tenant_id=account.tenant_id AND tenant_role_key='tenant.member'),0);
    END LOOP;
    PERFORM set_config('adms.actor_id','',true);
    PERFORM set_config('adms.tenant_id','',true);
END $$;
SET LOCAL ROLE registration_client;
DO $$
DECLARE invitation record; institution text;
BEGIN
    IF EXISTS (SELECT FROM api.lock_registration_invitation('unknown')) THEN RAISE EXCEPTION '未知邀请码被接受'; END IF;
    FOREACH institution IN ARRAY ARRAY['a','b'] LOOP
        IF NOT api.preview_registration_invitation('test-hash-'||institution) THEN RAISE EXCEPTION '有效链接无法预览'; END IF;
        SELECT * INTO STRICT invitation FROM api.lock_registration_invitation('test-hash-'||institution);
        PERFORM set_config('adms.tenant_id',invitation.tenant_id::text,true);
        IF api.increment_iam_invitation_usage('test-invite-'||CASE institution WHEN 'a' THEN 'b' ELSE 'a' END) THEN
            RAISE EXCEPTION '消耗了另一租户的邀请码'; END IF;
        PERFORM api.create_iam_user('registered-'||institution,'注册用户'||institution,invitation.id,1);
        PERFORM api.create_iam_user_group_member('registered-'||institution,invitation.target_group_id,true,1);
        IF NOT api.increment_iam_invitation_usage(invitation.id) THEN RAISE EXCEPTION '未能消耗有效邀请'; END IF;
        IF api.preview_registration_invitation('test-hash-'||institution) THEN RAISE EXCEPTION '名额用完仍可预览'; END IF;
        IF api.increment_iam_invitation_usage(invitation.id) THEN RAISE EXCEPTION '同一邀请被重复消费'; END IF;
    END LOOP;
END $$;
RESET ROLE;
SELECT set_config('adms.tenant_id',tenant_id::text,true),set_config('adms.actor_id',created_by_user_id,true)
    FROM data.iam_invitation_codes WHERE id='test-invite-b';
INSERT INTO data.iam_invitation_codes(id,code_hash,name,target_group_id,status,created_by_user_id,created_by_group_id,created_at)
    SELECT 'invite-stale','hash-stale','旧邀请',target_group_id,'active',created_by_user_id,created_by_group_id,0
    FROM data.iam_invitation_codes WHERE id='test-invite-b';
SAVEPOINT before_revocation;
UPDATE data.iam_invitation_codes SET status='revoked',expires_at=9223372036854775807 WHERE id='invite-stale';
DO $$ BEGIN
    IF api.preview_registration_invitation('hash-stale') OR api.increment_iam_invitation_usage('invite-stale') THEN
        RAISE EXCEPTION '已撤销的邀请仍可使用'; END IF;
END $$;
ROLLBACK TO before_revocation;
SAVEPOINT before_creation_deny;
INSERT INTO data.iam_role_api_overrides(role_id,api_code,override_mode,created_at)
    SELECT role_id,'POST:/api/v1/usage/user-creation','deny',0 FROM data.iam_user_role_bindings
    WHERE tenant_id=data.session_tenant() AND user_id=current_setting('adms.actor_id');
SET LOCAL ROLE registration_client;
DO $$ BEGIN
    IF api.increment_iam_invitation_usage('invite-stale') THEN RAISE EXCEPTION '显式拒绝创建用户后仍可消费邀请'; END IF;
END $$;
ROLLBACK TO before_creation_deny;
UPDATE data.iam_users SET authz_version=authz_version+1 WHERE id=current_setting('adms.actor_id');
SET LOCAL ROLE registration_client;
DO $$ BEGIN
    IF api.increment_iam_invitation_usage('invite-stale') THEN RAISE EXCEPTION '发行人权限版本变化后邀请仍然有效'; END IF;
END $$;
RESET ROLE;
UPDATE data.tenants SET enabled=false WHERE code='invite-b';
SET LOCAL ROLE registration_client;
DO $$ BEGIN
    IF EXISTS (SELECT FROM api.lock_registration_invitation('test-hash-b')) THEN RAISE EXCEPTION '停用租户仍可接受注册'; END IF;
END $$;
ROLLBACK;
