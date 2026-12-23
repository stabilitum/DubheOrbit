-- 复核职责由独立管理渠道授予具名系统租户账号；运行角色没有该清单和收件箱的写表权。
-- 授权版本改变后必须重新确认职责，不能因用户名或租户代码复用而继承。
CREATE TABLE audit.emergency_reviewers (
    user_id text PRIMARY KEY REFERENCES data.iam_users(id),
    authz_version bigint NOT NULL CHECK (authz_version >= 0)
);
CREATE VIEW audit.active_emergency_reviewers WITH (security_invoker=true,security_barrier=true) AS
    SELECT r.user_id FROM audit.emergency_reviewers r JOIN data.iam_users u
      ON u.id=r.user_id AND u.authz_version=r.authz_version AND u.status AND NOT u.bootstrap_admin
    JOIN data.tenants t ON t.id=u.tenant_id AND t.is_system AND t.enabled;
-- 干净 seed 部署。历史签发不补造原因；新签发必须携带原因并原子归档。
ALTER TABLE data.tenant_visits ADD COLUMN reason text;
CREATE OR REPLACE FUNCTION api.begin_tenant_visit(p_parent text,p_tenant uuid,p_epoch bigint,p_reason text,p_parent_expiry bigint,p_actor_version bigint)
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
    INSERT INTO data.tenant_visits(parent_login,actor_id,actor_version,tenant_id,tenant_epoch,issued_at,expires_at,reason)
        VALUES(p_parent,actor,p_actor_version,p_tenant,p_epoch,ts,least(p_parent_expiry,ts+900000),btrim(p_reason))
        ON CONFLICT (parent_login) DO NOTHING RETURNING * INTO g;
    IF NOT FOUND THEN RAISE EXCEPTION 'existing visit' USING ERRCODE='P0001'; END IF;
    PERFORM audit.append_command_audit('tenant.visit.started','tenant',p_tenant::text,
        jsonb_build_object('visitId',g.id,'targetTenantCode',target_code,'reason',btrim(p_reason),'expiresAt',g.expires_at),ts);
    RETURN jsonb_build_object('visitId',g.id,'tenantCode',target_code,'expiresAt',g.expires_at);
END; $$;
CREATE TABLE audit.emergency_visit_cases (
    visit_id uuid PRIMARY KEY,
    actor_id text NOT NULL,
    actor_login text NOT NULL,
    reason text NOT NULL CHECK(length(btrim(reason)) BETWEEN 1 AND 256),
    reviewer_id text NOT NULL CHECK (reviewer_id<>actor_id),
    target_id uuid NOT NULL,
    target_code text NOT NULL,
    issued_at bigint NOT NULL,
    expires_at bigint NOT NULL
);
REVOKE ALL ON audit.emergency_reviewers,audit.active_emergency_reviewers,audit.emergency_visit_cases FROM PUBLIC;
CREATE FUNCTION api.emergency_visit_ready() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT data.session_tenant() IS NULL AND EXISTS (SELECT FROM data.platform_administrators a
        JOIN audit.active_emergency_reviewers r ON r.user_id<>a.id WHERE a.id=current_setting('adms.actor_id',true));
$$;
REVOKE ALL ON FUNCTION api.emergency_visit_ready() FROM PUBLIC;
-- AFTER INSERT 不会为 ON CONFLICT 未签发的授权建案。缺少复核人则整个事务回滚。
CREATE FUNCTION audit.assign_emergency_visit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE reviewer text;
BEGIN
    SELECT user_id INTO reviewer FROM audit.active_emergency_reviewers WHERE user_id<>NEW.actor_id
        ORDER BY user_id LIMIT 1 FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'independent reviewer required' USING ERRCODE='P0403'; END IF;
    INSERT INTO audit.emergency_visit_cases(visit_id,actor_id,actor_login,reason,reviewer_id,target_id,target_code,issued_at,expires_at)
        SELECT NEW.id,NEW.actor_id,u.username,NEW.reason,reviewer,NEW.tenant_id,t.code,NEW.issued_at,NEW.expires_at FROM data.tenants t JOIN data.iam_users u ON u.id=NEW.actor_id WHERE t.id=NEW.tenant_id;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION audit.assign_emergency_visit() FROM PUBLIC;
CREATE TRIGGER assign_emergency_visit AFTER INSERT ON data.tenant_visits FOR EACH ROW EXECUTE FUNCTION audit.assign_emergency_visit();
CREATE INDEX emergency_visit_cases_reviewer ON audit.emergency_visit_cases(reviewer_id,issued_at DESC,visit_id DESC);
CREATE TABLE audit.emergency_visit_findings (
    visit_id uuid PRIMARY KEY REFERENCES audit.emergency_visit_cases(visit_id),
    reviewer_id text NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('verified','escalated')),
    note text NOT NULL,
    reviewed_at bigint NOT NULL
);
REVOKE ALL ON audit.emergency_visit_findings FROM PUBLIC;
CREATE FUNCTION api.is_emergency_reviewer() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT EXISTS(SELECT FROM audit.active_emergency_reviewers r JOIN data.iam_users u ON u.id=r.user_id
        WHERE u.tenant_id=data.session_tenant() AND u.id=current_setting('adms.actor_id',true));
$$;
CREATE FUNCTION api.my_emergency_reviews(p_limit integer,p_offset bigint) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE me text := current_setting('adms.actor_id',true);
BEGIN
    IF NOT api.is_emergency_reviewer() THEN RAISE insufficient_privilege; END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000000 THEN RAISE invalid_parameter_value; END IF;
    RETURN jsonb_build_object('total',(SELECT count(*) FROM audit.emergency_visit_cases WHERE reviewer_id=me),
        'list',coalesce((SELECT jsonb_agg(jsonb_build_object('id',c.visit_id,'actor',c.actor_login,'target',c.target_code,'startedAt',c.issued_at,
            'reason',c.reason,'ended',NOT EXISTS(SELECT FROM data.tenant_visits v WHERE v.id=c.visit_id),'outcome',f.outcome,'note',f.note)
            ORDER BY c.issued_at DESC,c.visit_id DESC) FROM (SELECT * FROM audit.emergency_visit_cases WHERE reviewer_id=me ORDER BY issued_at DESC,visit_id DESC LIMIT p_limit OFFSET p_offset) c
            LEFT JOIN audit.emergency_visit_findings f USING(visit_id)),'[]'::jsonb));
END; $$;
CREATE FUNCTION api.record_emergency_finding(p_id uuid,p_outcome text,p_note text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE me text:=current_setting('adms.actor_id',true); ts bigint:=floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF p_outcome IS NULL OR p_outcome NOT IN ('verified','escalated') OR p_note IS NULL OR length(btrim(p_note)) NOT BETWEEN 1 AND 512 OR p_note ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    PERFORM FROM audit.active_emergency_reviewers r JOIN data.iam_users u ON u.id=r.user_id WHERE r.user_id=me AND u.tenant_id=data.session_tenant() FOR SHARE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    PERFORM FROM audit.emergency_visit_cases WHERE visit_id=p_id AND reviewer_id=me AND actor_id<>me FOR UPDATE;
    IF NOT FOUND THEN RAISE no_data_found; END IF;
    IF EXISTS(SELECT FROM data.tenant_visits WHERE id=p_id) THEN RAISE EXCEPTION 'visit not ended'; END IF;
    INSERT INTO audit.emergency_visit_findings VALUES(p_id,me,p_outcome,btrim(p_note),ts);
    PERFORM audit.append_command_audit('platform.emergency.reviewed','visit',p_id::text,jsonb_build_object('outcome',p_outcome),ts);
END; $$;
REVOKE ALL ON FUNCTION api.is_emergency_reviewer(),api.my_emergency_reviews(integer,bigint),api.record_emergency_finding(uuid,text,text) FROM PUBLIC;
