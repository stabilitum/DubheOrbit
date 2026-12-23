-- 登录摘要来自 AuthExecutor 校验后的 RDaemon 主体。授权 ID 本身不能兑换身份。
CREATE TABLE data.tenant_visits (
    parent_login text PRIMARY KEY CHECK (parent_login ~ '^[A-Za-z0-9_-]{43}$'),
    id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    actor_id text NOT NULL REFERENCES data.iam_users(id),
    actor_version bigint NOT NULL CHECK (actor_version >= 0),
    tenant_id uuid NOT NULL REFERENCES data.tenants(id),
    tenant_epoch bigint NOT NULL CHECK (tenant_epoch > 0),
    issued_at bigint NOT NULL,
    expires_at bigint NOT NULL CHECK (expires_at > issued_at AND expires_at - issued_at <= 900000)
);
CREATE INDEX tenant_visits_expiration ON data.tenant_visits(expires_at);
-- 部署给应用角色授予 data 表的 SELECT；授权账本仅函数属主可见。
ALTER TABLE data.tenant_visits ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.tenant_visits FORCE ROW LEVEL SECURITY;
CREATE POLICY visit_owner ON data.tenant_visits TO CURRENT_USER USING (true) WITH CHECK (true);

CREATE FUNCTION api.begin_tenant_visit(p_parent text,p_tenant uuid,p_epoch bigint,p_reason text,p_parent_expiry bigint,p_actor_version bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text := current_setting('adms.actor_id',true); g data.tenant_visits%ROWTYPE; ts bigint; target_code text;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.iam_users u WHERE u.id=actor
        AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id) AND u.bootstrap_admin AND u.status AND u.authz_version=p_actor_version FOR SHARE) THEN
        RAISE EXCEPTION 'platform administrator required' USING ERRCODE='42501'; END IF;
    IF p_parent IS NULL OR p_parent !~ '^[A-Za-z0-9_-]{43}$' OR p_parent_expiry IS NULL
        OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid visit' USING ERRCODE='22023'; END IF;
    SELECT code INTO target_code FROM data.tenants WHERE id=p_tenant AND enabled AND NOT is_system AND session_epoch=p_epoch FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant unavailable' USING ERRCODE='P0002'; END IF;
    SELECT * INTO g FROM data.tenant_visits WHERE parent_login=p_parent AND actor_id=actor FOR UPDATE;
    IF FOUND AND api.current_tenant_visit(p_parent) IS NULL THEN
        PERFORM api.end_tenant_visit(p_parent,g.id);
    END IF;
    ts := floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
    IF p_parent_expiry<=ts THEN RAISE EXCEPTION 'expired login' USING ERRCODE='42501'; END IF;
    INSERT INTO data.tenant_visits(parent_login,actor_id,actor_version,tenant_id,tenant_epoch,issued_at,expires_at)
        VALUES(p_parent,actor,p_actor_version,p_tenant,p_epoch,ts,least(p_parent_expiry,ts+900000))
        ON CONFLICT (parent_login) DO NOTHING RETURNING * INTO g;
    IF NOT FOUND THEN RAISE EXCEPTION 'existing visit' USING ERRCODE='P0001'; END IF;
    PERFORM audit.append_command_audit('tenant.visit.started','tenant',p_tenant::text,
        jsonb_build_object('visitId',g.id,'targetTenantCode',target_code,'reason',btrim(p_reason),'expiresAt',g.expires_at),ts);
    RETURN jsonb_build_object('visitId',g.id,'tenantCode',target_code,'expiresAt',g.expires_at);
END; $$;

-- 读取不续期，不根据租户 ID 查找，同一管理员的不同登录也不共享授权。
CREATE FUNCTION api.current_tenant_visit(p_parent text) RETURNS jsonb LANGUAGE sql VOLATILE
SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT jsonb_build_object('visitId',g.id,'tenantCode',t.code,'expiresAt',g.expires_at)
    FROM data.tenant_visits g JOIN data.tenants t ON t.id=g.tenant_id AND t.enabled AND t.session_epoch=g.tenant_epoch
    JOIN data.iam_users u ON u.id=g.actor_id AND u.authz_version=g.actor_version AND u.bootstrap_admin AND u.status AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id)
    WHERE data.session_tenant() IS NULL AND u.id=current_setting('adms.actor_id',true) AND g.parent_login=p_parent
      AND g.expires_at>floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
$$;

CREATE FUNCTION api.end_tenant_visit(p_parent text,p_id uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE g data.tenant_visits%ROWTYPE; ts bigint; why text;
BEGIN
    DELETE FROM data.tenant_visits WHERE id=p_id AND parent_login=p_parent AND data.session_tenant() IS NULL
        AND actor_id=current_setting('adms.actor_id',true) RETURNING * INTO g;
    IF NOT FOUND THEN RETURN false; END IF;
    ts := floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
    why := CASE WHEN g.expires_at<=ts THEN 'expired' WHEN NOT EXISTS (SELECT FROM data.tenants t WHERE
        t.id=g.tenant_id AND t.enabled AND t.session_epoch=g.tenant_epoch) OR NOT EXISTS (SELECT FROM data.iam_users u WHERE
        u.id=g.actor_id AND u.authz_version=g.actor_version AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id) AND u.bootstrap_admin AND u.status) THEN 'revoked' ELSE 'exited' END;
    PERFORM audit.append_command_audit('tenant.visit.'||why,'tenant',g.tenant_id::text,
        jsonb_build_object('visitId',g.id,'expiresAt',g.expires_at,'targetTenantCode',
            (SELECT t.code FROM data.tenants t WHERE t.id=g.tenant_id)),ts);
    RETURN true;
END; $$;

-- 授权失效不等待清理周期；清理仅补记终态并释放记录，行锁防止重复审计。
CREATE FUNCTION api.reap_tenant_visits() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE g data.tenant_visits%ROWTYPE; n integer := 0;
BEGIN
    IF nullif(current_setting('adms.actor_id',true),'') IS NOT NULL OR data.session_tenant() IS NOT NULL THEN
        RAISE EXCEPTION 'background context required' USING ERRCODE='42501'; END IF;
    FOR g IN SELECT v.* FROM data.tenant_visits v WHERE v.expires_at<=floor(extract(epoch FROM statement_timestamp())*1000)::bigint
        OR NOT EXISTS (SELECT FROM data.tenants t WHERE t.id=v.tenant_id AND t.enabled AND t.session_epoch=v.tenant_epoch)
        OR NOT EXISTS (SELECT FROM data.iam_users u WHERE u.id=v.actor_id AND u.authz_version=v.actor_version AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id) AND u.bootstrap_admin AND u.status)
        ORDER BY v.expires_at LIMIT 128 FOR UPDATE OF v SKIP LOCKED LOOP
        PERFORM set_config('adms.actor_id',g.actor_id,true);
        IF api.end_tenant_visit(g.parent_login,g.id) THEN n := n+1; END IF;
        PERFORM set_config('adms.actor_id','',true);
    END LOOP;
    RETURN n;
END; $$;
REVOKE ALL ON FUNCTION api.begin_tenant_visit(text,uuid,bigint,text,bigint,bigint), api.current_tenant_visit(text),
    api.end_tenant_visit(text,uuid), api.reap_tenant_visits() FROM PUBLIC;
