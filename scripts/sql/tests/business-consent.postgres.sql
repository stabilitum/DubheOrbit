-- 双租户真实账号，数据库只给客户端函数执行权和部署合同中的 SELECT，不能自改账本。
BEGIN;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT tenant_id AS a,principal_id AS alice FROM api.provision_tenant('consent-a','授权甲',(SELECT id FROM data.tenant_packages WHERE code='default'),'consent-alice') \gset
SELECT tenant_id AS b,principal_id AS bob FROM api.provision_tenant('consent-b','授权乙',(SELECT id FROM data.tenant_packages WHERE code='default'),'consent-bob') \gset
SELECT authz_version AS ver FROM data.iam_users WHERE id=:'alice' \gset
SELECT session_epoch AS epoch FROM data.tenants WHERE id=:'a' \gset
INSERT INTO data.tenant_notices(tenant_id,author_id,audience,user_target,title,body) VALUES(:'a',:'alice','user',:'alice','授权人私信','甲的正文') RETURNING id AS mine \gset
INSERT INTO data.tenant_notices(tenant_id,author_id,audience,user_target,title,body) VALUES(:'b',:'bob','user',:'bob','受托人私信','乙的正文') RETURNING id AS foreign_notice \gset
INSERT INTO data.tenant_notices(tenant_id,author_id,audience,title,body) VALUES(:'b',:'bob','all','乙的公告','乙的正文');
SELECT set_config('qa.mine',:'mine',true),set_config('qa.foreign',:'foreign_notice',true);
CREATE ROLE consent_client NOLOGIN NOBYPASSRLS NOSUPERUSER;
GRANT USAGE ON SCHEMA api,data TO consent_client;
GRANT SELECT ON data.business_consents,data.audit_logs TO consent_client;
GRANT EXECUTE ON FUNCTION data.session_tenant(),api.can_audit_customer(uuid),api.audit_reader_is_admin() TO consent_client;
GRANT EXECUTE ON FUNCTION api.issue_business_consent(text,text,text,bigint,bigint),api.my_business_consents(integer,bigint),api.withdraw_business_consent(uuid) TO consent_client;
GRANT EXECUTE ON FUNCTION api.received_business_consents(text,integer,bigint),api.accept_business_consent(uuid,text,bigint,bigint,bigint),api.leave_business_consent(uuid,text) TO consent_client;
GRANT EXECUTE ON FUNCTION api.consented_notice(uuid,text,text,uuid,integer,bigint,boolean) TO consent_client;
GRANT EXECUTE ON FUNCTION api.consented_dashboard_overview(uuid,text) TO consent_client;
GRANT SELECT ON data.business_consent_acceptances TO consent_client;
SELECT set_config('qa.bver',authz_version::text,true) FROM data.iam_users WHERE id=:'bob';
SELECT set_config('qa.bepoch',session_epoch::text,true) FROM data.tenants WHERE id=:'b';
SET LOCAL ROLE consent_client;
SELECT set_config('adms.tenant_id',:'a',true),set_config('adms.actor_id',:'alice',true),set_config('qa.ver',:'ver',true),set_config('qa.epoch',:'epoch',true);
SELECT api.issue_business_consent('CONSENT-b','consent-BOB','复核业务数据',:ver,:epoch) AS grant1 \gset
DO $$ BEGIN
    IF api.my_business_consents(1,0)#>>'{list,0,operatorLogin}' IS DISTINCT FROM 'consent-bob' OR api.my_business_consents(1,0)#>>'{list,0,state}' IS DISTINCT FROM 'active' OR jsonb_array_length(api.my_business_consents(1,1)->'list')<>0 THEN RAISE EXCEPTION '本人无法查看有效授权'; END IF;
    BEGIN PERFORM api.issue_business_consent('consent-b','consent-bob','旧租户登录',current_setting('qa.ver')::bigint,current_setting('qa.epoch')::bigint+1); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    IF EXISTS(SELECT FROM data.business_consents) OR has_function_privilege(current_user,'data.lock_business_consent(uuid,text,uuid)','EXECUTE') THEN RAISE EXCEPTION '底层账本对运行角色可见'; END IF;
    BEGIN PERFORM api.issue_business_consent('consent-b','consent-bob','重复',current_setting('qa.ver')::bigint,current_setting('qa.epoch')::bigint); RAISE check_violation; EXCEPTION WHEN raise_exception THEN NULL; END;
    BEGIN PERFORM api.issue_business_consent('consent-a','consent-alice','自授权',current_setting('qa.ver')::bigint,current_setting('qa.epoch')::bigint); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.issue_business_consent('consent-b','consent-bob','陈旧身份',current_setting('qa.ver')::bigint+1,current_setting('qa.epoch')::bigint); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.tenant_id',:'b',true),set_config('adms.actor_id',:'bob',true),set_config('qa.grant',:'grant1',true);
DO $$ BEGIN IF api.my_business_consents(10,0)->>'total'<>'0' OR api.withdraw_business_consent(current_setting('qa.grant')::uuid) THEN RAISE EXCEPTION '受托人冒充本人撤销'; END IF; END $$;
SELECT set_config('qa.bob_before',:'bob',true),set_config('qa.realm_before',:'b',true);
DO $$ DECLARE gid uuid:=current_setting('qa.grant')::uuid; parent text:=repeat('p',43); other_login text:=repeat('q',43);
    v bigint:=current_setting('qa.bver')::bigint; e bigint:=current_setting('qa.bepoch')::bigint; until_ms bigint:=floor(extract(epoch FROM clock_timestamp())*1000)::bigint+90000; stop timestamptz;
BEGIN
    IF api.received_business_consents(parent,1,0)#>>'{list,0,subjectLogin}' IS DISTINCT FROM 'consent-alice' OR api.received_business_consents(parent,1,0)#>>'{list,0,accepted}'<>'false' THEN RAISE EXCEPTION '受托人收件箱缺失'; END IF;
    BEGIN PERFORM api.accept_business_consent(gid,parent,until_ms,v+1,e); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.accept_business_consent(gid,parent,1,v,e); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    stop:=api.accept_business_consent(gid,parent,until_ms,v,e);
    IF stop IS DISTINCT FROM to_timestamp(until_ms/1000.0) OR api.received_business_consents(parent,1,0)#>>'{list,0,accepted}' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION '父登录期限未生效'; END IF;
    IF api.received_business_consents(other_login,1,0)->>'total'<>'0' OR api.leave_business_consent(gid,other_login) OR EXISTS(SELECT FROM data.business_consent_acceptances) OR has_function_privilege(current_user,'data.lock_accepted_business_consent(uuid,text)','EXECUTE') THEN RAISE EXCEPTION '另一次登录或数据库客户端取得绑定'; END IF;
    IF api.consented_notice(gid,parent,'list',NULL,20,0,false)#>>'{list,0,title}' IS DISTINCT FROM '授权人私信' OR api.consented_notice(gid,parent,'detail',current_setting('qa.foreign')::uuid,1,0,false) IS NOT NULL THEN RAISE EXCEPTION '代办与主账号的收件箱串用'; END IF;
    IF api.consented_dashboard_overview(gid,parent)->>'notices' IS DISTINCT FROM '1' OR current_setting('adms.actor_id') IS DISTINCT FROM current_setting('qa.bob_before') OR current_setting('adms.tenant_id') IS DISTINCT FROM current_setting('qa.realm_before') THEN RAISE EXCEPTION '代办统计越界或未恢复身份'; END IF;
    BEGIN PERFORM api.consented_dashboard_overview(gid,other_login); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.consented_notice(gid,other_login,'list',NULL,1,0,false); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.consented_notice(gid,parent,'publish',NULL,1,0,false); RAISE check_violation; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    IF api.consented_notice(gid,parent,'receipt',current_setting('qa.mine')::uuid,1,0,false)->>'read' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION '目标用户已读回执失败'; END IF;
    PERFORM api.consented_notice(gid,parent,'receipt',current_setting('qa.mine')::uuid,1,0,false);
    IF api.consented_notice(gid,parent,'list',NULL,1,0,true)->>'total' IS DISTINCT FROM '0' THEN RAISE EXCEPTION '回执未保存'; END IF;
    BEGIN PERFORM api.accept_business_consent(gid,other_login,until_ms,v,e); RAISE check_violation; EXCEPTION WHEN raise_exception THEN NULL; END;
END $$;
RESET ROLE;
DO $$ DECLARE gid uuid:=current_setting('qa.grant')::uuid; BEGIN
 IF (data.lock_accepted_business_consent(gid,repeat('p',43))).id IS DISTINCT FROM gid OR (data.lock_accepted_business_consent(gid,repeat('q',43))).id IS NOT NULL THEN RAISE EXCEPTION '事务内绑定验证失败'; END IF;
END $$;
DO $$ BEGIN
 IF (SELECT count(*) FROM audit.audit_event WHERE action='notice.read' AND aggregate_id=current_setting('qa.mine') AND actor_login_name='consent-bob' AND actor_tenant_code='consent-b' AND subject_login_name='consent-alice' AND subject_tenant_code='consent-a' AND business_consent_id=current_setting('qa.grant')::uuid)<>1 THEN RAISE EXCEPTION '代办回执未保留真实双身份或重复记录'; END IF;
END $$;
SAVEPOINT audit_as_operator;
SET LOCAL ROLE consent_client;
DO $$ BEGIN
 IF (SELECT count(*) FROM data.audit_logs WHERE event_type='notice.read') <> 1 OR NOT EXISTS (
   SELECT FROM data.audit_logs WHERE event_type='notice.read' AND username='[consent-b]consent-bob([consent-a]consent-alice)'
     AND detail='{}' AND related_resource IS NULL AND ip IS NULL AND fingerprint IS NULL AND summary=event_type
 ) THEN RAISE EXCEPTION '受托人本人日志缺失、重复或泄露客户详情'; END IF;
END $$;
ROLLBACK TO audit_as_operator;
SAVEPOINT another_operator;
SELECT group_id AS grp FROM data.iam_user_role_bindings WHERE user_id=:'bob' LIMIT 1 \gset
SELECT api.create_tenant_role(:'grp','审计同事','op-audit-peer','',true) AS peer_role \gset
SELECT api.set_role_features(:'peer_role',1,ARRAY['feature.system','feature.system.audit-log.view']);
SELECT api.create_department_user(:'grp','op-audit-peer',NULL,NULL,true,ARRAY[:'peer_role'],'{}') AS peer \gset
SET LOCAL ROLE consent_client;
SELECT set_config('adms.actor_id',:'peer',true);
DO $$ BEGIN IF api.audit_reader_is_admin() IS DISTINCT FROM false OR EXISTS(SELECT FROM data.audit_logs WHERE event_type='notice.read') THEN RAISE EXCEPTION '受托人同事可读客户代办回执'; END IF; END $$;
ROLLBACK TO another_operator;
SAVEPOINT audit_as_subject;
SELECT set_config('adms.tenant_id',:'a',true),set_config('adms.actor_id',:'alice',true);
DO $$ BEGIN IF NOT EXISTS(SELECT FROM data.audit_logs WHERE event_type='notice.read' AND username='[consent-b]consent-bob([consent-a]consent-alice)') THEN RAISE EXCEPTION '授权人所属租户的管理员看不到双身份'; END IF; END $$;
ROLLBACK TO audit_as_subject;
SAVEPOINT target_loses_overview;
DELETE FROM data.iam_role_effective_api_grants WHERE role_id IN(SELECT role_id FROM data.iam_user_role_bindings WHERE user_id=:'alice') AND api_code='GET:/api/v1/dashboard/overview';
SET LOCAL ROLE consent_client;
DO $$ BEGIN BEGIN PERFORM api.consented_dashboard_overview(current_setting('qa.grant')::uuid,repeat('p',43)); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $$;
ROLLBACK TO target_loses_overview;
SAVEPOINT target_loses_action;
DELETE FROM data.iam_role_effective_api_grants WHERE role_id IN(SELECT role_id FROM data.iam_user_role_bindings WHERE user_id=:'alice') AND api_code='GET:/api/v1/notices/{id}';
SET LOCAL ROLE consent_client;
DO $$ BEGIN BEGIN PERFORM api.consented_notice(current_setting('qa.grant')::uuid,repeat('p',43),'detail',current_setting('qa.mine')::uuid,1,0,false); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $$;
ROLLBACK TO target_loses_action;
SAVEPOINT parent_expired;
UPDATE data.business_consent_acceptances SET accepted_at=statement_timestamp()-interval '2 minutes',until_at=statement_timestamp()-interval '1 second' WHERE consent_id=:'grant1';
DO $$ BEGIN IF (data.lock_accepted_business_consent(current_setting('qa.grant')::uuid,repeat('p',43))).id IS NOT NULL THEN RAISE EXCEPTION '已过父会话时限仍可访问'; END IF; END $$;
ROLLBACK TO parent_expired;
SAVEPOINT subject_revoked;
SET LOCAL ROLE consent_client;
SELECT set_config('adms.tenant_id',:'a',true),set_config('adms.actor_id',:'alice',true);
SELECT api.withdraw_business_consent(:'grant1');
SELECT set_config('adms.tenant_id',:'b',true),set_config('adms.actor_id',:'bob',true);
DO $$ BEGIN BEGIN PERFORM api.consented_notice(current_setting('qa.grant')::uuid,repeat('p',43),'detail',current_setting('qa.mine')::uuid,1,0,false); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $$;
RESET ROLE;
DO $$ BEGIN IF (data.lock_accepted_business_consent(current_setting('qa.grant')::uuid,repeat('p',43))).id IS NOT NULL THEN RAISE EXCEPTION '本人撤销后仍可访问'; END IF; END $$;
ROLLBACK TO subject_revoked;
SET LOCAL ROLE consent_client;
DO $$ DECLARE gid uuid:=current_setting('qa.grant')::uuid; BEGIN
 IF NOT api.leave_business_consent(gid,repeat('p',43)) THEN RAISE EXCEPTION '本次登录无法退出'; END IF;
 IF api.leave_business_consent(gid,repeat('p',43)) THEN RAISE EXCEPTION '重复退出'; END IF;
 IF api.received_business_consents(repeat('p',43),1,0)->>'total'<>'0' THEN RAISE EXCEPTION '退出后列表仍可见'; END IF;
 BEGIN PERFORM api.accept_business_consent(gid,repeat('p',43),floor(extract(epoch FROM clock_timestamp())*1000)::bigint+90000,current_setting('qa.bver')::bigint,current_setting('qa.bepoch')::bigint); RAISE check_violation; EXCEPTION WHEN raise_exception THEN NULL; END;
END $$;
RESET ROLE;
DO $$ BEGIN IF (data.lock_accepted_business_consent(current_setting('qa.grant')::uuid,repeat('p',43))).id IS NOT NULL OR (SELECT count(*) FROM audit.audit_event WHERE aggregate_id=current_setting('qa.grant') AND actor_id=current_setting('adms.actor_id') AND action IN ('business.consent.accepted','business.consent.left') AND detail->>'subjectUsername'='consent-alice' AND NOT detail ? 'parent_login')<>2 THEN RAISE EXCEPTION '退出后的状态或双边审计不符'; END IF; END $$;
SELECT set_config('qa.b',:'b',true),set_config('qa.a',:'a',true),set_config('qa.alice',:'alice',true),set_config('qa.bob',:'bob',true);
DO $$ DECLARE g data.business_consents; gid uuid:=current_setting('qa.grant')::uuid; actor text:=current_setting('qa.bob'); realm uuid:=current_setting('qa.b')::uuid;
BEGIN
    g:=data.lock_business_consent(gid,actor,realm);
    IF g.id IS DISTINCT FROM gid OR g.subject_id<>current_setting('qa.alice') OR g.expires_at-g.issued_at<>interval '15 minutes' THEN RAISE EXCEPTION '本人、受托人或绝对期限不符'; END IF;
    IF (data.lock_business_consent(gid,actor,NULL)).id IS NOT NULL OR (data.lock_business_consent(gid,actor,current_setting('qa.a')::uuid)).id IS NOT NULL OR (data.lock_business_consent(gid,current_setting('qa.alice'),realm)).id IS NOT NULL THEN RAISE EXCEPTION '编号被其他身份使用'; END IF;
    UPDATE data.iam_users SET authz_version=authz_version+1 WHERE id=actor;
    IF (data.lock_business_consent(gid,actor,realm)).id IS NOT NULL THEN RAISE EXCEPTION '受托人撤权后仍有效'; END IF;
END $$;
SET LOCAL ROLE consent_client;
SELECT set_config('adms.tenant_id',:'a',true),set_config('adms.actor_id',:'alice',true);
SELECT api.issue_business_consent('consent-b','consent-bob','撤权后重新同意',:ver,:epoch) AS grant2 \gset
SELECT set_config('qa.new',:'grant2',true);
DO $$ BEGIN IF api.withdraw_business_consent(current_setting('qa.grant')::uuid) OR NOT api.withdraw_business_consent(current_setting('qa.new')::uuid) OR api.withdraw_business_consent(current_setting('qa.new')::uuid) THEN RAISE EXCEPTION '旧编号或重复撤销影响新授权'; END IF; END $$;
RESET ROLE;
DO $$ BEGIN IF (data.lock_business_consent(current_setting('qa.new')::uuid,current_setting('qa.bob'),current_setting('qa.b')::uuid)).id IS NOT NULL THEN RAISE EXCEPTION '已撤销的授权仍有效'; END IF; END $$;
SET LOCAL ROLE consent_client;
SELECT api.issue_business_consent('consent-b','consent-bob','租户改码',:ver,:epoch) AS grant3 \gset
RESET ROLE;
SELECT set_config('qa.last',:'grant3',true);
DO $$ BEGIN
    IF (SELECT count(*) FROM audit.audit_event WHERE aggregate_type='business_consent' AND aggregate_id=current_setting('qa.new')
        AND action IN ('business.consent.issued','business.consent.withdrawn') AND actor_id=current_setting('qa.alice')
        AND actor_tenant_id=current_setting('qa.a')::uuid AND actor_tenant_code='consent-a' AND actor_login_name='consent-alice'
        AND detail->>'operatorId'=current_setting('qa.bob')) <> 2 THEN RAISE EXCEPTION '签发与撤销未记录授权人身份及受托人'; END IF;
END $$;
SAVEPOINT simulate_expiry;
UPDATE data.business_consents SET issued_at=statement_timestamp()-interval '16 minutes',expires_at=statement_timestamp()-interval '1 minute' WHERE id=:'grant3';
DO $$ BEGIN IF (data.lock_business_consent(current_setting('qa.last')::uuid,current_setting('qa.bob'),current_setting('qa.b')::uuid)).id IS NOT NULL THEN RAISE EXCEPTION '超过绝对时限仍获准'; END IF; END $$;
ROLLBACK TO simulate_expiry;
SAVEPOINT disable_subject;
UPDATE data.iam_users SET status=false WHERE id=:'alice';
DO $$ BEGIN IF (data.lock_business_consent(current_setting('qa.last')::uuid,current_setting('qa.bob'),current_setting('qa.b')::uuid)).id IS NOT NULL THEN RAISE EXCEPTION '授权人停用后仍获准'; END IF; END $$;
ROLLBACK TO disable_subject;
SAVEPOINT disable_operator_tenant;
UPDATE data.tenants SET enabled=false WHERE id=:'b';
DO $$ BEGIN IF (data.lock_business_consent(current_setting('qa.last')::uuid,current_setting('qa.bob'),current_setting('qa.b')::uuid)).id IS NOT NULL THEN RAISE EXCEPTION '受托租户停用后仍获准'; END IF; END $$;
ROLLBACK TO disable_operator_tenant;
UPDATE data.tenants SET code='Consent-Renamed' WHERE id=:'a';
DO $$ BEGIN IF (data.lock_business_consent(current_setting('qa.last')::uuid,current_setting('qa.bob'),current_setting('qa.b')::uuid)).id IS NOT NULL THEN RAISE EXCEPTION '改码后授权仍有效'; END IF; END $$;
ROLLBACK;
