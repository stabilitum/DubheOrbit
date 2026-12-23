-- 主登录摘要始终来自 AuthExecutor；同意编号、Cookie 以外的请求参数都不能指定操作者。
CREATE TABLE IF NOT EXISTS data.business_consent_acceptances (
    consent_id uuid PRIMARY KEY REFERENCES data.business_consents(id) ON DELETE CASCADE,
    parent_login text NOT NULL CHECK(data.is_main_session_hash(parent_login)),
    accepted_at timestamptz NOT NULL, until_at timestamptz NOT NULL, ended_at timestamptz,
    CHECK(until_at>accepted_at AND until_at<=accepted_at+interval '15 minutes')
);
CREATE UNIQUE INDEX IF NOT EXISTS business_active_parent ON data.business_consent_acceptances(parent_login) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS business_received_by_operator ON data.business_consents(operator_id,issued_at DESC,id) WHERE withdrawn_at IS NULL;
ALTER TABLE data.business_consent_acceptances ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.business_consent_acceptances FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS acceptance_owner ON data.business_consent_acceptances;
CREATE POLICY acceptance_owner ON data.business_consent_acceptances TO CURRENT_USER USING(true) WITH CHECK(true);
-- 重新签发会更换同意编号，旧主登录绑定不能随同意转移。签发、接受和退出事件另存在审计表。
CREATE OR REPLACE FUNCTION data.discard_old_acceptance() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN DELETE FROM data.business_consent_acceptances WHERE consent_id=OLD.id; RETURN NEW; END $$;
REVOKE ALL ON FUNCTION data.discard_old_acceptance() FROM PUBLIC;
DROP TRIGGER IF EXISTS replace_consent_id ON data.business_consents;
CREATE TRIGGER replace_consent_id BEFORE UPDATE OF id ON data.business_consents FOR EACH ROW WHEN(OLD.id<>NEW.id) EXECUTE FUNCTION data.discard_old_acceptance();

CREATE OR REPLACE FUNCTION api.accept_business_consent(p_id uuid,p_parent text,p_expiry bigint,p_version bigint,p_epoch bigint) RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=current_setting('adms.actor_id',true); realm uuid:=data.session_tenant(); g data.business_consents; ts timestamptz; until_at timestamptz; old data.business_consent_acceptances; target_code text; target_login text;
BEGIN
    IF NOT data.is_main_session_hash(p_parent) OR p_expiry IS NULL THEN RAISE invalid_parameter_value; END IF;
    g:=data.lock_business_consent(p_id,actor,realm);
    IF g.id IS NULL OR (g.operator_version,g.operator_epoch) IS DISTINCT FROM (p_version,p_epoch) THEN RAISE insufficient_privilege; END IF;
    SELECT * INTO old FROM data.business_consent_acceptances WHERE parent_login=p_parent AND ended_at IS NULL FOR UPDATE;
    IF FOUND THEN
        IF old.until_at>clock_timestamp() AND (data.lock_business_consent(old.consent_id,actor,realm)).id IS NOT NULL THEN RAISE EXCEPTION 'already active'; END IF;
        UPDATE data.business_consent_acceptances SET ended_at=clock_timestamp() WHERE consent_id=old.consent_id;
    END IF;
    ts:=clock_timestamp(); until_at:=least(g.expires_at,to_timestamp(p_expiry/1000.0));
    IF until_at<=ts THEN RAISE insufficient_privilege; END IF;
    INSERT INTO data.business_consent_acceptances(consent_id,parent_login,accepted_at,until_at) VALUES(g.id,p_parent,ts,until_at) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RAISE EXCEPTION 'already accepted'; END IF;
    SELECT t.code,u.username INTO STRICT target_code,target_login FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id WHERE u.id=g.subject_id;
    PERFORM audit.append_command_audit('business.consent.accepted','business_consent',g.id::text,jsonb_build_object('subjectId',g.subject_id,'subjectTenantCode',target_code,'subjectUsername',target_login,'expiresAt',until_at),(extract(epoch FROM ts)*1000)::bigint);
    RETURN until_at;
END $$;
REVOKE ALL ON FUNCTION api.accept_business_consent(uuid,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.leave_business_consent(p_id uuid,p_parent text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE ts timestamptz:=clock_timestamp(); g data.business_consents; target_code text; target_login text;
BEGIN
    SELECT c.* INTO g FROM data.business_consents c JOIN data.iam_users u ON u.id=c.operator_id JOIN data.tenants t ON t.id=c.operator_tenant
      WHERE c.id=p_id AND c.operator_id=current_setting('adms.actor_id',true) AND (c.operator_tenant=data.session_tenant() OR (data.session_tenant() IS NULL AND u.bootstrap_admin AND t.is_system AND EXISTS(SELECT FROM data.platform_administrators a WHERE a.id=u.id))) FOR SHARE OF c;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE data.business_consent_acceptances SET ended_at=ts WHERE consent_id=g.id AND parent_login=p_parent AND ended_at IS NULL;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT t.code,u.username INTO STRICT target_code,target_login FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id WHERE u.id=g.subject_id;
    PERFORM audit.append_command_audit('business.consent.left','business_consent',g.id::text,jsonb_build_object('subjectId',g.subject_id,'subjectTenantCode',target_code,'subjectUsername',target_login),(extract(epoch FROM ts)*1000)::bigint);
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION api.leave_business_consent(uuid,text) FROM PUBLIC;

-- 列表仅返回仍可接受或本次登录已经接受的具名同意；不暴露其他登录、内部 UUID 或摘要。
CREATE OR REPLACE FUNCTION api.received_business_consents(p_parent text,p_limit integer,p_offset bigint) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE page jsonb;
BEGIN
    IF NOT data.is_main_session_hash(p_parent) OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000000 THEN RAISE invalid_parameter_value; END IF;
    WITH eligible AS MATERIALIZED (
        SELECT g.id,st.code,u.username,g.issued_at,least(g.expires_at,a.until_at) AS until_at,a.consent_id IS NOT NULL AS accepted
        FROM data.business_consents g JOIN data.iam_users u ON (u.id,u.tenant_id,u.authz_version)=(g.subject_id,g.subject_tenant,g.subject_version) AND u.status AND NOT u.bootstrap_admin
        JOIN data.tenants st ON (st.id,st.session_epoch)=(g.subject_tenant,g.subject_epoch) AND st.enabled
        JOIN data.iam_users o ON (o.id,o.tenant_id,o.authz_version)=(g.operator_id,g.operator_tenant,g.operator_version) AND o.status
        JOIN data.tenants ot ON (ot.id,ot.session_epoch)=(g.operator_tenant,g.operator_epoch) AND ot.enabled
        LEFT JOIN data.business_consent_acceptances a ON a.consent_id=g.id
        WHERE g.operator_id=current_setting('adms.actor_id',true) AND (ot.id=data.session_tenant() OR (data.session_tenant() IS NULL AND o.bootstrap_admin AND ot.is_system AND EXISTS(SELECT FROM data.platform_administrators x WHERE x.id=o.id)))
          AND g.withdrawn_at IS NULL AND g.expires_at>statement_timestamp() AND (a.consent_id IS NULL OR (a.parent_login=p_parent AND a.ended_at IS NULL AND a.until_at>statement_timestamp()))
    ), entries AS(SELECT * FROM eligible ORDER BY issued_at DESC,id LIMIT p_limit OFFSET p_offset)
    SELECT jsonb_build_object('total',(SELECT count(*) FROM eligible),'list',coalesce(jsonb_agg(jsonb_build_object('id',id,'subjectCode',code,'subjectLogin',username,'expiresAt',until_at,'accepted',accepted) ORDER BY issued_at DESC,id),'[]'::jsonb)) INTO page FROM entries;
    RETURN page;
END $$;
REVOKE ALL ON FUNCTION api.received_business_consents(text,integer,bigint) FROM PUBLIC;

-- 业务适配器必须先验证主登录，再在执行业务的同一事务中复核并锁定接受记录与双方身份。
CREATE OR REPLACE FUNCTION data.lock_accepted_business_consent(p_id uuid,p_parent text) RETURNS data.business_consents LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog AS $$
DECLARE g data.business_consents;
BEGIN
    IF NOT data.is_main_session_hash(p_parent) THEN RETURN NULL; END IF;
    g:=data.lock_business_consent(p_id,current_setting('adms.actor_id',true),data.session_tenant());
    IF g.id IS NULL THEN RETURN NULL; END IF;
    PERFORM 1 FROM data.business_consent_acceptances WHERE consent_id=g.id AND parent_login=p_parent AND ended_at IS NULL AND until_at>clock_timestamp() FOR SHARE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN g;
END $$;
REVOKE ALL ON FUNCTION data.lock_accepted_business_consent(uuid,text) FROM PUBLIC;
