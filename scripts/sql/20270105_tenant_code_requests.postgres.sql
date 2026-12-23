-- 申请只保存提案。原代码、代次及申请人资格在真正批准时重新检查。
CREATE TABLE data.tenant_code_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES data.tenants(id),
    applicant text NOT NULL,
    old_code text NOT NULL,
    new_code text NOT NULL,
    epoch bigint NOT NULL,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT (clock_timestamp() + interval '24 hours'),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','rejected','withdrawn','expired','stale')),
    resolved_by text,
    resolution text,
    resolved_at timestamptz
);
CREATE UNIQUE INDEX tenant_code_one_pending ON data.tenant_code_requests(tenant_id) WHERE state='pending';
CREATE INDEX tenant_code_request_history ON data.tenant_code_requests(tenant_id,created_at DESC,id);
-- 无表级读取策略：只允许经已核对身份和范围的函数读取申请。
ALTER TABLE data.tenant_code_requests ENABLE ROW LEVEL SECURITY;

-- 仅受保护、不可转授的租户管理员角色；锁住有效绑定，避免撤权与审批交错。
CREATE FUNCTION data.lock_code_request_admin(realm uuid,actor text) RETURNS boolean
LANGUAGE sql SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM data.iam_users u JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id)=(u.tenant_id,u.id)
        JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id)
        JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id)
        JOIN data.iam_user_group_members m ON (m.tenant_id,m.group_id,m.user_id)=(b.tenant_id,b.group_id,b.user_id)
        WHERE u.tenant_id=realm AND u.id=actor AND u.status AND g.status AND r.status AND r.system_builtin AND r.code='admin'
        AND EXISTS (SELECT FROM data.principal_role_features f WHERE f.user_id=actor AND f.role_id=r.id AND f.tenant_id=realm AND f.feature_key='feature.system.tenant-code.request')
        AND NOT (r.assignable OR r.editable OR r.deletable) FOR SHARE OF u,b,r,g,m);
$$;

CREATE FUNCTION api.request_tenant_code(p_old text,p_new text,p_reason text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE; actor text := current_setting('adms.actor_id',true); req uuid;
BEGIN
    SELECT * INTO t FROM data.tenants WHERE id=data.session_tenant() AND enabled AND NOT is_system FOR UPDATE;
    IF NOT FOUND OR NOT data.lock_code_request_admin(t.id,actor) THEN RAISE insufficient_privilege; END IF;
    IF p_new IS NULL OR p_old IS NULL OR p_new=p_old OR p_new COLLATE "C" !~ '^[A-Za-z][A-Za-z0-9_-]{0,47}$'
        OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    IF p_old<>t.code THEN RAISE EXCEPTION 'stale tenant'; END IF;
    UPDATE data.tenant_code_requests SET state=CASE WHEN expires_at<=clock_timestamp() THEN 'expired' ELSE 'stale' END,
        resolved_at=clock_timestamp() WHERE tenant_id=t.id AND state='pending' AND (expires_at<=clock_timestamp() OR epoch<>t.session_epoch);
    IF EXISTS (SELECT FROM data.tenant_code_requests WHERE tenant_id=t.id AND state='pending') THEN RAISE EXCEPTION 'pending request'; END IF;
    INSERT INTO data.tenant_code_requests(tenant_id,applicant,old_code,new_code,epoch,reason)
        VALUES(t.id,actor,t.code,p_new,t.session_epoch,btrim(p_reason)) RETURNING id INTO req;
    PERFORM audit.append_command_audit('tenant.code.requested','tenant',t.id::text,jsonb_build_object('requestId',req,
        'oldCode',t.code,'newCode',p_new,'reason',btrim(p_reason)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN req;
END; $$;

CREATE FUNCTION api.resolve_tenant_code_request(p_id uuid,p_action text,p_reason text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE; q data.tenant_code_requests%ROWTYPE; actor text := current_setting('adms.actor_id',true); result text;
BEGIN
    IF p_action IS NULL OR p_action NOT IN ('approve','reject','withdraw') OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256
        OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    IF p_action='withdraw' THEN
        IF data.session_tenant() IS NULL THEN RAISE insufficient_privilege; END IF;
    ELSIF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor) THEN RAISE insufficient_privilege; END IF;
    -- 一律先锁租户，再锁申请；撤回也不能探测其他租户的申请号。
    SELECT t0.* INTO STRICT t FROM data.tenants t0 JOIN data.tenant_code_requests q0 ON q0.tenant_id=t0.id
        WHERE q0.id=p_id AND (p_action<>'withdraw' OR (q0.tenant_id=data.session_tenant() AND q0.applicant=actor)) FOR UPDATE OF t0;
    SELECT * INTO STRICT q FROM data.tenant_code_requests WHERE id=p_id FOR UPDATE;
    IF q.state<>'pending' THEN RAISE EXCEPTION 'already resolved'; END IF;
    IF p_action<>'withdraw' AND actor=q.applicant THEN RAISE insufficient_privilege; END IF;
    IF q.expires_at<=clock_timestamp() THEN result:='expired';
    ELSIF NOT t.enabled OR q.epoch<>t.session_epoch OR q.old_code<>t.code THEN result:='stale';
    ELSIF p_action='approve' THEN
        IF NOT data.lock_code_request_admin(t.id,q.applicant) THEN result:='stale';
        ELSE
            PERFORM api.rename_tenant(t.id,q.old_code,q.new_code,q.epoch,btrim(p_reason));
            result:='approved';
        END IF;
    ELSE result:=CASE p_action WHEN 'reject' THEN 'rejected' ELSE 'withdrawn' END; END IF;
    UPDATE data.tenant_code_requests SET state=result,resolved_by=actor,resolved_at=clock_timestamp(),resolution=btrim(p_reason) WHERE id=p_id;
    PERFORM audit.append_command_audit('tenant.code.request.resolved','tenant',t.id::text,jsonb_build_object('requestId',q.id,
        'state',result,'oldCode',q.old_code,'newCode',q.new_code,'applicant',q.applicant,'reason',btrim(p_reason)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN result;
END; $$;
REVOKE ALL ON FUNCTION data.lock_code_request_admin(uuid,text),api.request_tenant_code(text,text,text),api.resolve_tenant_code_request(uuid,text,text) FROM PUBLIC;

-- 不返回租户主键、内部会话代次或其他租户申请。状态随时间和目标版本即时反映。
CREATE FUNCTION api.tenant_code_requests(p_limit integer,p_offset integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true); items jsonb; n bigint;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000000 THEN RAISE invalid_parameter_value; END IF;
    IF realm IS NULL THEN
        IF NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor) THEN RAISE insufficient_privilege; END IF;
    ELSIF NOT data.lock_code_request_admin(realm,actor) THEN RAISE insufficient_privilege; END IF;
    SELECT count(*) INTO n FROM data.tenant_code_requests WHERE realm IS NULL OR tenant_id=realm;
    SELECT coalesce(jsonb_agg(v ORDER BY created_at DESC,id),'[]') INTO items FROM
        (SELECT q.created_at,q.id,jsonb_build_object('id',q.id,'oldCode',q.old_code,'newCode',q.new_code,
            'reason',q.reason,'applicant',u.username,'mine',q.applicant=actor,'createdAt',q.created_at,'expiresAt',q.expires_at,
            'state',CASE WHEN q.state='pending' AND q.expires_at<=clock_timestamp() THEN 'expired'
                WHEN q.state='pending' AND q.epoch<>t.session_epoch THEN 'stale' ELSE q.state END,
            'resolution',q.resolution) v FROM data.tenant_code_requests q JOIN data.tenants t ON t.id=q.tenant_id
            LEFT JOIN data.iam_users u ON (u.tenant_id,u.id)=(q.tenant_id,q.applicant)
            WHERE realm IS NULL OR q.tenant_id=realm ORDER BY q.created_at DESC,q.id LIMIT p_limit OFFSET p_offset) page;
    RETURN jsonb_build_object('list',items,'total',n);
END; $$;
REVOKE ALL ON FUNCTION api.tenant_code_requests(integer,integer) FROM PUBLIC;
