-- 以无所有权、无 BYPASSRLS、不能写表的运行角色验证限时授权账本。
BEGIN;
CREATE ROLE visit_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA api,data TO visit_client;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO visit_client;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO visit_client;
GRANT EXECUTE ON FUNCTION data.session_tenant() TO visit_client;
SELECT set_config('test.actor_version',(SELECT authz_version::text FROM data.iam_users WHERE id='user-bootstrap-admin'),true);
SET LOCAL ROLE visit_client;
DO $$
DECLARE a record; b record; v jsonb; newer jsonb; login text := repeat('a',43); other_login text := repeat('b',43);
    ver bigint := current_setting('test.actor_version')::bigint;
    deadline bigint := floor(extract(epoch FROM clock_timestamp())*1000)::bigint+1800000;
    pkg uuid := (SELECT id FROM data.tenant_packages WHERE code='default');
BEGIN
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    SELECT * INTO STRICT a FROM api.provision_tenant('visit-a','授权甲',pkg,'visit-a-admin');
    SELECT * INTO STRICT b FROM api.provision_tenant('visit-b','授权乙',pkg,'visit-b-admin');
    PERFORM set_config('adms.actor_id',a.principal_id,true);
    PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
    BEGIN
        PERFORM api.begin_tenant_visit(login,b.tenant_id,1,'越权',deadline,ver);
        RAISE EXCEPTION '租户签发了平台授权';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    PERFORM set_config('adms.tenant_id','',true);
    BEGIN
        PERFORM api.begin_tenant_visit(login,a.tenant_id,1,'  ',deadline,ver);
        RAISE EXCEPTION '无原因进入租户';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    IF api.emergency_visit_ready() THEN RAISE EXCEPTION '干净 seed 开放了应急访问'; END IF;
    BEGIN
        PERFORM api.begin_tenant_visit(login,a.tenant_id,1,'无复核人',deadline,ver);
        RAISE EXCEPTION '未安排独立复核人仍能签发';
    EXCEPTION WHEN SQLSTATE 'P0403' THEN NULL; END;
    PERFORM set_config('test.visit_a',a.tenant_id::text,true);
    PERFORM set_config('test.visit_b',b.tenant_id::text,true);
END $$;
RESET ROLE;
INSERT INTO data.iam_users(id,tenant_id,username,created_at,updated_at) SELECT 'reviewer-test',id,'reviewer-qa',1,1 FROM data.tenants WHERE is_system;
SELECT set_config('test.review_tenant',(SELECT id::text FROM data.tenants WHERE is_system),true);
INSERT INTO audit.emergency_reviewers(user_id,authz_version) VALUES('reviewer-test',0);
SET LOCAL ROLE visit_client;
DO $$
DECLARE a record; b record; v jsonb; newer jsonb; login text := repeat('a',43); other_login text := repeat('b',43);
    ver bigint := current_setting('test.actor_version')::bigint;
    deadline bigint := floor(extract(epoch FROM clock_timestamp())*1000)::bigint+1800000;
BEGIN
    SELECT current_setting('test.visit_a')::uuid AS tenant_id INTO a;
    SELECT current_setting('test.visit_b')::uuid AS tenant_id INTO b;
    IF NOT api.emergency_visit_ready() THEN RAISE EXCEPTION '独立复核职责未生效'; END IF;
    v := api.begin_tenant_visit(login,a.tenant_id,1,'协助核对设备',deadline,ver);
    PERFORM set_config('test.review_visit',v->>'visitId',true);
    IF v ? 'tenantId' OR v->>'tenantCode' IS DISTINCT FROM 'visit-a' OR api.current_tenant_visit(login) IS DISTINCT FROM v
        OR (v->>'expiresAt')::bigint>floor(extract(epoch FROM clock_timestamp())*1000)::bigint+900000
        OR api.current_tenant_visit(other_login) IS NOT NULL OR EXISTS(SELECT FROM data.tenant_visits)
        OR api.end_tenant_visit(other_login,(v->>'visitId')::uuid) THEN
        RAISE EXCEPTION '租户、登录、读取期限或账本可见性不正确'; END IF;
    BEGIN
        PERFORM api.begin_tenant_visit(login,b.tenant_id,1,'并发进入',deadline,ver);
        RAISE EXCEPTION '同时进入两个租户' USING ERRCODE='XX000';
    EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    BEGIN
        PERFORM api.my_emergency_reviews(10,0); RAISE EXCEPTION '操作者可列出复核记录';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id','reviewer-test',true);
    PERFORM set_config('adms.tenant_id',current_setting('test.review_tenant'),true);
    IF NOT coalesce((api.my_emergency_reviews(10,0)->'list'->0) @> jsonb_build_object(
        'id',v->>'visitId','reason','协助核对设备','ended',false,'target','visit-a'),false) THEN
        RAISE EXCEPTION '分派记录与活动会话不一致'; END IF;
    BEGIN
        PERFORM api.record_emergency_finding((v->>'visitId')::uuid,'verified','活动中'); RAISE EXCEPTION '可提前结案' USING ERRCODE='XX000';
    EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true); PERFORM set_config('adms.tenant_id','',true);
    PERFORM api.set_tenant_status(a.tenant_id,false,1,'停用');
    PERFORM api.set_tenant_status(a.tenant_id,true,2,'重新启用');
    IF api.current_tenant_visit(login) IS NOT NULL THEN RAISE EXCEPTION '旧代次被恢复'; END IF;
    newer := api.begin_tenant_visit(login,b.tenant_id,1,'转向乙',deadline-1000000,ver);
    IF (newer->>'expiresAt')::bigint IS DISTINCT FROM deadline-1000000
        OR api.end_tenant_visit(login,(v->>'visitId')::uuid)
        OR NOT api.end_tenant_visit(login,(newer->>'visitId')::uuid)
        OR api.current_tenant_visit(login) IS NOT NULL THEN RAISE EXCEPTION '会话期限或退出不正确'; END IF;
    PERFORM api.begin_tenant_visit(login,b.tenant_id,1,'验证超时',deadline,ver);
    PERFORM api.begin_tenant_visit(other_login,b.tenant_id,1,'验证平台撤权',deadline,ver);
    PERFORM set_config('test.target',b.tenant_id::text,true);
    PERFORM api.begin_tenant_visit(repeat('d',43),a.tenant_id,2,'验证改码撤销',deadline,ver);
    PERFORM api.rename_tenant(a.tenant_id,'visit-a','VisitNew',2,'验证目标审计快照');
    IF api.current_tenant_visit(repeat('d',43)) IS NOT NULL OR api.current_tenant_visit(other_login) IS NULL THEN
        RAISE EXCEPTION '改码未准确隔离目标授权'; END IF;
END $$;
RESET ROLE;
-- 提前到期只修改隔离临时库，不依赖时钟等待。
UPDATE data.iam_users SET authz_version=authz_version+1 WHERE id='user-bootstrap-admin';
UPDATE data.tenant_visits SET issued_at=1,expires_at=900001 WHERE parent_login=repeat('a',43);
SET LOCAL ROLE visit_client;
DO $$ BEGIN
    IF api.current_tenant_visit(repeat('a',43)) IS NOT NULL THEN RAISE EXCEPTION '到期授权仍可读取'; END IF;
    IF api.current_tenant_visit(repeat('b',43)) IS NOT NULL THEN RAISE EXCEPTION '平台权限版本变更后授权仍有效'; END IF;
    BEGIN
        PERFORM api.begin_tenant_visit(repeat('c',43),current_setting('test.target')::uuid,1,'旧会话',
            floor(extract(epoch FROM clock_timestamp())*1000)::bigint+60000,current_setting('test.actor_version')::bigint);
        RAISE EXCEPTION '旧登录可在撤权后重新签发';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id','',true);
    IF api.reap_tenant_visits()<>3 THEN RAISE EXCEPTION '超时记录未回收'; END IF;
    IF api.reap_tenant_visits()<>0 OR nullif(current_setting('adms.actor_id',true),'') IS NOT NULL THEN
        RAISE EXCEPTION '重复回收或残留操作者'; END IF;
END $$;
RESET ROLE;
DO $$ BEGIN
    IF (SELECT count(*) FROM audit.audit_event WHERE actor_id='user-bootstrap-admin' AND action='tenant.visit.started')<>5
        OR EXISTS (SELECT FROM (VALUES ('tenant.visit.started','VisitNew','visit-a',2),('tenant.visit.started','visit-b','visit-b',3),
                ('tenant.visit.revoked','VisitNew','visit-a',1),('tenant.visit.revoked','VisitNew','VisitNew',1),('tenant.visit.revoked','visit-b','visit-b',1),
                ('tenant.visit.exited','visit-b','visit-b',1),('tenant.visit.expired','visit-b','visit-b',1)) expected(action,code,snapshot,total)
            WHERE (SELECT count(*) FROM audit.audit_event e JOIN data.tenants t ON t.id::text=e.aggregate_id
                WHERE e.actor_id='user-bootstrap-admin' AND e.action=expected.action AND t.code=expected.code
                    AND e.detail->>'targetTenantCode'=expected.snapshot)<>expected.total)
        THEN RAISE EXCEPTION '授权审计未绑定真实操作者、目标租户或重复记录终态'; END IF;
END $$;
SET LOCAL ROLE visit_client;
DO $$
DECLARE id uuid:=current_setting('test.review_visit')::uuid;
BEGIN
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    BEGIN
        PERFORM api.record_emergency_finding(id,'verified','本人结案'); RAISE EXCEPTION '操作者可自审';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id','reviewer-test',true); PERFORM set_config('adms.tenant_id',current_setting('test.review_tenant'),true);
    PERFORM api.record_emergency_finding(id,'escalated','需要跟进');
    IF NOT EXISTS (SELECT FROM jsonb_array_elements(api.my_emergency_reviews(10,0)->'list') r WHERE r @> jsonb_build_object(
        'id',id,'target','visit-a','ended',true,'note','需要跟进','outcome','escalated')) THEN RAISE EXCEPTION '历史快照或复核结论未留存'; END IF;
    BEGIN
        PERFORM api.record_emergency_finding(id,'verified','覆盖结论'); RAISE EXCEPTION '可改写既有结论';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    BEGIN
        DELETE FROM audit.emergency_visit_findings; RAISE EXCEPTION '运行角色可删除独立结论';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
UPDATE data.iam_users SET authz_version=authz_version+1 WHERE id='reviewer-test';
SET LOCAL ROLE visit_client;
DO $$ BEGIN
    IF api.is_emergency_reviewer() THEN RAISE EXCEPTION '调岗后复核职责未撤销'; END IF;
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true); PERFORM set_config('adms.tenant_id','',true);
    IF api.emergency_visit_ready() THEN RAISE EXCEPTION '失去最后一位独立复核人后仍能进入'; END IF;
END $$;
ROLLBACK;
