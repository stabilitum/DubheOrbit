-- 使用部署同类权限的非表所有者；每种处置结果都读取真实数据库状态。
BEGIN;
CREATE ROLE request_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO request_client;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO request_client;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO request_client;
SET LOCAL ROLE request_client;
DO $$
DECLARE pkg uuid; a record; b record; req uuid; res text;
BEGIN
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    SELECT id INTO STRICT pkg FROM data.tenant_packages WHERE code='default';
    SELECT * INTO STRICT a FROM api.provision_tenant('ReqOne','甲',pkg,'qa-req-one');
    SELECT * INTO STRICT b FROM api.provision_tenant('ReqTwo','乙',pkg,'qa-req-two');
    PERFORM set_config('adms.actor_id',a.principal_id,true); PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
    req:=api.request_tenant_code('ReqOne','Accepted','工商变更');
    IF EXISTS (SELECT FROM data.tenant_code_requests) OR (api.tenant_code_requests(20,0)->>'total')::int<>1 THEN RAISE EXCEPTION '申请读取边界错误'; END IF;
    BEGIN PERFORM api.request_tenant_code('ReqOne','Other','重复'); RAISE EXCEPTION '重复申请' USING ERRCODE='XX000'; EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    BEGIN PERFORM api.resolve_tenant_code_request(req,'approve','自批'); RAISE EXCEPTION '自批成功'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id',b.principal_id,true); PERFORM set_config('adms.tenant_id',b.tenant_id::text,true);
    IF (api.tenant_code_requests(20,0)->>'total')::int<>0 THEN RAISE EXCEPTION '看到其他租户的申请'; END IF;
    BEGIN PERFORM api.resolve_tenant_code_request(req,'withdraw','越权'); RAISE EXCEPTION '跨租户撤回'; EXCEPTION WHEN no_data_found THEN NULL; END;
    PERFORM set_config('adms.tenant_id','',true); PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    res:=api.resolve_tenant_code_request(req,'approve','复核通过');
    IF res<>'approved' OR NOT EXISTS (SELECT FROM data.tenants WHERE code='Accepted' AND id=a.tenant_id AND session_epoch=2) THEN RAISE EXCEPTION '审批结果和改码不一致'; END IF;
    BEGIN PERFORM api.resolve_tenant_code_request(req,'reject','重放'); RAISE EXCEPTION '改写决定' USING ERRCODE='XX000'; EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL; END;
    PERFORM set_config('adms.actor_id',a.principal_id,true); PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
    req:=api.request_tenant_code('Accepted','Withdrawn','撤回测试');
    IF api.resolve_tenant_code_request(req,'withdraw','取消申请')<>'withdrawn' THEN RAISE EXCEPTION '本人撤回失败'; END IF;
    req:=api.request_tenant_code('Accepted','NotApproved','驳回测试');
    PERFORM set_config('adms.tenant_id','',true); PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    IF api.resolve_tenant_code_request(req,'reject','资料不足')<>'rejected' THEN RAISE EXCEPTION '驳回失败'; END IF;
    PERFORM set_config('adms.actor_id',a.principal_id,true); PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
    req:=api.request_tenant_code('Accepted','Outdated','独立改码使提案过期');
    PERFORM set_config('adms.tenant_id','',true); PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    PERFORM api.rename_tenant(a.tenant_id,'Accepted','Revised',2,'独立变更');
    IF api.resolve_tenant_code_request(req,'approve','旧版本')<>'stale' THEN RAISE EXCEPTION '过期提案仍然批准'; END IF;
    PERFORM set_config('adms.actor_id',a.principal_id,true); PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
    PERFORM api.request_tenant_code('Revised','Revoked','申请人撤权');
    PERFORM set_config('adms.tenant_id','',true); PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
END $$;
RESET ROLE;
-- 将第二个租户的申请置于截止时间之前，验证界面状态和批准结果一致。
SET LOCAL ROLE request_client;
DO $$ DECLARE realm uuid; actor text; BEGIN
    -- 按用户名定位租户前没有租户上下文，显式平台作用域只用于这次最小字段读取。
    PERFORM set_config('adms.platform_scope','true',true);
    SELECT id,tenant_id INTO STRICT actor,realm FROM data.iam_users WHERE username='qa-req-two';
    PERFORM set_config('adms.actor_id',actor,true); PERFORM set_config('adms.tenant_id',realm::text,true);
    PERFORM set_config('adms.platform_scope','',true);
    PERFORM api.request_tenant_code('ReqTwo','NeverLive','截止时间测试');
END $$;
RESET ROLE;
UPDATE data.tenant_code_requests SET expires_at=clock_timestamp()-interval '1 second' WHERE new_code='NeverLive';
SELECT set_config('adms.actor_id','user-bootstrap-admin',true),set_config('adms.tenant_id','',true);
SET LOCAL ROLE request_client;
DO $$ DECLARE req uuid; BEGIN
    SELECT (v->>'id')::uuid INTO STRICT req FROM jsonb_array_elements(api.tenant_code_requests(20,0)->'list') v WHERE v->>'newCode'='NeverLive' AND v->>'state'='expired';
    IF api.resolve_tenant_code_request(req,'approve','超时')<>'expired' THEN RAISE EXCEPTION '过期申请仍可生效'; END IF;
END $$;
RESET ROLE;
UPDATE data.iam_users SET status=false WHERE username='qa-req-one';
SET LOCAL ROLE request_client;
DO $$ DECLARE req uuid; BEGIN
    SELECT (v->>'id')::uuid INTO STRICT req FROM jsonb_array_elements(api.tenant_code_requests(20,0)->'list') v WHERE v->>'newCode'='Revoked';
    IF api.resolve_tenant_code_request(req,'approve','已撤权')<>'stale' OR EXISTS (SELECT FROM data.tenants WHERE code='Revoked') THEN RAISE EXCEPTION '撤权后申请仍可生效'; END IF;
END $$;
RESET ROLE;
-- 保留功能及目录读取权，仅撤销原申请人提交接口，审批不能借用平台权限补齐。
UPDATE data.iam_users SET status=true WHERE username='qa-req-one';
SELECT id AS request_actor,tenant_id AS request_realm FROM data.iam_users WHERE username='qa-req-one' \gset
SELECT set_config('adms.actor_id',:'request_actor',true),set_config('adms.tenant_id',:'request_realm',true);
SET LOCAL ROLE request_client;
SELECT api.request_tenant_code('Revised','ApiRevoked','提交接口撤权验证') AS blocked_request \gset
RESET ROLE;
DELETE FROM data.iam_role_effective_api_grants e USING data.iam_roles r
WHERE e.role_id=r.id AND r.tenant_id=:'request_realm' AND r.code='admin' AND e.api_code='POST:/api/v1/tenant/code-requests';
SET LOCAL ROLE request_client;
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM jsonb_array_elements(api.tenant_code_requests(20,0)->'list') v WHERE v->>'newCode'='ApiRevoked') THEN RAISE EXCEPTION '撤销提交接口影响了目录读取'; END IF;
    BEGIN PERFORM api.request_tenant_code('Revised','InvalidGrant','缺少提交接口'); RAISE EXCEPTION '仅持功能可提交改码'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true),set_config('adms.tenant_id','',true);
SELECT api.resolve_tenant_code_request(:'blocked_request','approve','重新检查原申请者接口');
RESET ROLE;
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM data.tenant_code_requests WHERE new_code='ApiRevoked' AND state='stale') OR EXISTS (SELECT FROM data.tenants WHERE code='ApiRevoked') THEN RAISE EXCEPTION '仅撤销接口后仍可批准'; END IF;
END $$;
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM audit.audit_event WHERE action='tenant.code.request.resolved' AND actor_id='user-bootstrap-admin' AND detail->>'state'='approved' AND detail->>'oldCode'='ReqOne') THEN RAISE EXCEPTION '缺少审批审计'; END IF;
END $$;
ROLLBACK;
