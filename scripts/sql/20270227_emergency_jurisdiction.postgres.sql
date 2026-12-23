-- 应急访问保持平台身份，在签发、消费与清理时核对同一份管理辖区与实际授权。
ALTER TABLE data.tenant_visits ADD COLUMN jurisdiction_version bigint;
CREATE FUNCTION data.emergency_operator(member_id text,customer uuid,version bigint) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.is_system AND t.enabled
        WHERE u.id=member_id AND u.status AND u.authz_version=version
          AND (EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id)
            OR (data.has_jurisdiction(customer,u.id,'manage') AND EXISTS (SELECT FROM data.principal_effective_apis
                WHERE user_id=u.id AND api_code='POST:/api/v1/platform/tenants/{id}/visit'))))
$$;
REVOKE ALL ON FUNCTION data.emergency_operator(text,uuid,bigint) FROM PUBLIC;
CREATE OR REPLACE FUNCTION api.emergency_visit_ready() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM audit.active_emergency_reviewers WHERE user_id<>current_setting('adms.actor_id',true))
        AND (EXISTS (SELECT FROM data.platform_administrators WHERE id=current_setting('adms.actor_id',true) AND data.session_tenant() IS NULL)
          OR EXISTS (SELECT FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.is_system AND t.enabled
            JOIN data.principal_effective_apis a ON a.user_id=u.id WHERE u.status AND u.tenant_id=data.session_tenant()
            AND u.id=current_setting('adms.actor_id',true) AND a.api_code='POST:/api/v1/platform/tenants/{id}/visit'))
$$;

CREATE OR REPLACE FUNCTION api.begin_tenant_visit(p_parent text,p_tenant uuid,p_epoch bigint,p_reason text,p_parent_expiry bigint,p_actor_version bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text := current_setting('adms.actor_id',true); g data.tenant_visits%ROWTYPE; ts bigint; target_code text;
BEGIN
    IF NOT data.emergency_operator(actor,p_tenant,p_actor_version) OR NOT EXISTS
        (SELECT FROM data.iam_users u WHERE u.id=actor AND
          (u.tenant_id=data.session_tenant() OR (data.session_tenant() IS NULL AND u.bootstrap_admin)) FOR SHARE)
        THEN RAISE insufficient_privilege; END IF;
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
    INSERT INTO data.tenant_visits(parent_login,actor_id,actor_version,tenant_id,tenant_epoch,issued_at,expires_at,reason,jurisdiction_version)
        VALUES(p_parent,actor,p_actor_version,p_tenant,p_epoch,ts,least(p_parent_expiry,ts+900000),btrim(p_reason),
            (SELECT jurisdiction_version FROM data.iam_users WHERE id=actor AND NOT bootstrap_admin))
        ON CONFLICT (parent_login) DO NOTHING RETURNING * INTO g;
    IF NOT FOUND THEN RAISE EXCEPTION 'existing visit' USING ERRCODE='P0001'; END IF;
    PERFORM audit.append_command_audit('tenant.visit.started','tenant',p_tenant::text,
        jsonb_build_object('visitId',g.id,'targetTenantCode',target_code,'reason',btrim(p_reason),'expiresAt',g.expires_at),ts);
    RETURN jsonb_build_object('visitId',g.id,'tenantCode',target_code,'expiresAt',g.expires_at);
END; $$;
CREATE OR REPLACE FUNCTION api.current_tenant_visit(p_parent text) RETURNS jsonb LANGUAGE sql VOLATILE
SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT jsonb_build_object('visitId',g.id,'tenantCode',t.code,'expiresAt',g.expires_at)
    FROM data.tenant_visits g JOIN data.tenants t ON t.id=g.tenant_id AND t.enabled AND t.session_epoch=g.tenant_epoch
    JOIN data.iam_users u ON u.id=g.actor_id AND u.authz_version=g.actor_version AND data.emergency_operator(u.id,t.id,g.actor_version)
      AND (u.bootstrap_admin OR u.jurisdiction_version=g.jurisdiction_version)
    WHERE (u.tenant_id=data.session_tenant() OR (data.session_tenant() IS NULL AND u.bootstrap_admin)) AND u.id=current_setting('adms.actor_id',true) AND g.parent_login=p_parent
      AND g.expires_at>floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
$$;

CREATE OR REPLACE FUNCTION api.end_tenant_visit(p_parent text,p_id uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE g data.tenant_visits%ROWTYPE; ts bigint; why text;
BEGIN
    DELETE FROM data.tenant_visits WHERE id=p_id AND parent_login=p_parent AND EXISTS (SELECT FROM data.iam_users u WHERE u.id=actor_id AND
          (u.tenant_id=data.session_tenant() OR (data.session_tenant() IS NULL AND u.bootstrap_admin)))
        AND actor_id=current_setting('adms.actor_id',true) RETURNING * INTO g;
    IF NOT FOUND THEN RETURN false; END IF;
    ts := floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
    why := CASE WHEN g.expires_at<=ts THEN 'expired' WHEN NOT EXISTS (SELECT FROM data.tenants t WHERE
        t.id=g.tenant_id AND t.enabled AND t.session_epoch=g.tenant_epoch) OR NOT data.emergency_operator(g.actor_id,g.tenant_id,g.actor_version)
        OR EXISTS (SELECT FROM data.iam_users u WHERE u.id=g.actor_id AND NOT u.bootstrap_admin
            AND u.jurisdiction_version IS DISTINCT FROM g.jurisdiction_version) THEN 'revoked' ELSE 'exited' END;
    PERFORM audit.append_command_audit('tenant.visit.'||why,'tenant',g.tenant_id::text,
        jsonb_build_object('visitId',g.id,'expiresAt',g.expires_at,'targetTenantCode',
            (SELECT t.code FROM data.tenants t WHERE t.id=g.tenant_id)),ts);
    RETURN true;
END; $$;

-- 授权失效不等待清理周期；清理仅补记终态并释放记录，行锁防止重复审计。
CREATE OR REPLACE FUNCTION api.reap_tenant_visits() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE g data.tenant_visits%ROWTYPE; n integer := 0;
BEGIN
    IF nullif(current_setting('adms.actor_id',true),'') IS NOT NULL OR data.session_tenant() IS NOT NULL THEN
        RAISE EXCEPTION 'background context required' USING ERRCODE='42501'; END IF;
    FOR g IN SELECT v.* FROM data.tenant_visits v WHERE v.expires_at<=floor(extract(epoch FROM statement_timestamp())*1000)::bigint
        OR NOT EXISTS (SELECT FROM data.tenants t WHERE t.id=v.tenant_id AND t.enabled AND t.session_epoch=v.tenant_epoch)
        OR NOT data.emergency_operator(v.actor_id,v.tenant_id,v.actor_version)
        OR EXISTS (SELECT FROM data.iam_users u WHERE u.id=v.actor_id AND NOT u.bootstrap_admin
            AND u.jurisdiction_version IS DISTINCT FROM v.jurisdiction_version)
        ORDER BY v.expires_at LIMIT 128 FOR UPDATE OF v SKIP LOCKED LOOP
        PERFORM set_config('adms.actor_id',g.actor_id,true);
        PERFORM set_config('adms.tenant_id',coalesce((SELECT tenant_id::text FROM data.iam_users WHERE id=g.actor_id AND NOT bootstrap_admin),''),true);
        IF api.end_tenant_visit(g.parent_login,g.id) THEN n := n+1; END IF;
        PERFORM set_config('adms.actor_id','',true),set_config('adms.tenant_id','',true);
    END LOOP;
    RETURN n;
END; $$;
