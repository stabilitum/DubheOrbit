-- 本人同意仅是代办的前置条件；授权编号不提供会话，也不能单独兑换业务身份。
CREATE TABLE IF NOT EXISTS data.business_consents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_tenant uuid NOT NULL, subject_id text NOT NULL, subject_epoch bigint NOT NULL, subject_version bigint NOT NULL,
    operator_tenant uuid NOT NULL, operator_id text NOT NULL, operator_code text NOT NULL, operator_login text NOT NULL, operator_epoch bigint NOT NULL, operator_version bigint NOT NULL,
    issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, withdrawn_at timestamptz,
    FOREIGN KEY(subject_tenant,subject_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY(operator_tenant,operator_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE,
    CHECK(subject_id<>operator_id AND expires_at>issued_at AND expires_at<=issued_at+interval '15 minutes'),
    UNIQUE(subject_id,operator_id)
);
ALTER TABLE data.business_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.business_consents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS consent_owner ON data.business_consents;
CREATE POLICY consent_owner ON data.business_consents TO CURRENT_USER USING (true) WITH CHECK (true);

-- 接口只能传受托人的业务代码和用户名。目标本人、权限版本及归属全部从认证上下文和主库采集。
CREATE OR REPLACE FUNCTION api.issue_business_consent(p_code text,p_login text,p_reason text,p_subject_version bigint,p_subject_epoch bigint) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE sid text; oid text; sr uuid; opr uuid; sv bigint; ov bigint; se bigint; oe bigint; oc text; ol text; ts timestamptz; issued uuid;
BEGIN
    IF p_code IS NULL OR p_code COLLATE "C" !~ '^[A-Za-z][A-Za-z0-9_-]{0,47}$' OR p_login IS NULL OR length(p_login) NOT BETWEEN 1 AND 128 OR p_login<>btrim(p_login) OR p_login ~ '[[:cntrl:]]'
        OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    SELECT u.id,u.tenant_id,u.authz_version,t.session_epoch INTO sid,sr,sv,se FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
      WHERE u.tenant_id=data.session_tenant() AND u.id=current_setting('adms.actor_id',true) AND u.status AND NOT u.bootstrap_admin AND u.authz_version=p_subject_version AND t.session_epoch=p_subject_epoch FOR SHARE OF u,t;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    SELECT u.id,u.tenant_id,u.authz_version,t.session_epoch,t.code,u.username INTO oid,opr,ov,oe,oc,ol FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
      WHERE lower(t.code COLLATE "C")=lower(p_code COLLATE "C") AND lower(u.username COLLATE "C")=lower(p_login COLLATE "C") AND u.status AND u.id<>sid FOR SHARE OF u,t;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    ts:=clock_timestamp();
    INSERT INTO data.business_consents AS old(subject_tenant,subject_id,subject_epoch,subject_version,operator_tenant,operator_id,operator_code,operator_login,operator_epoch,operator_version,issued_at,expires_at)
      VALUES(sr,sid,se,sv,opr,oid,oc,ol,oe,ov,ts,ts+interval '15 minutes')
      ON CONFLICT(subject_id,operator_id) DO UPDATE SET id=excluded.id,subject_epoch=excluded.subject_epoch,subject_version=excluded.subject_version,
        operator_code=excluded.operator_code,operator_login=excluded.operator_login,operator_epoch=excluded.operator_epoch,operator_version=excluded.operator_version,issued_at=excluded.issued_at,expires_at=excluded.expires_at,withdrawn_at=NULL
        WHERE old.withdrawn_at IS NOT NULL OR old.expires_at<=clock_timestamp() OR (old.subject_epoch,old.subject_version,old.operator_epoch,old.operator_version) IS DISTINCT FROM (excluded.subject_epoch,excluded.subject_version,excluded.operator_epoch,excluded.operator_version)
      RETURNING id INTO issued;
    IF NOT FOUND THEN RAISE EXCEPTION 'existing consent'; END IF;
    PERFORM audit.append_command_audit('business.consent.issued','business_consent',issued::text,jsonb_build_object('operatorId',oid,'operatorTenantCode',oc,'operatorUsername',ol,'reason',btrim(p_reason),'expiresAt',ts+interval '15 minutes'),(extract(epoch FROM ts)*1000)::bigint);
    RETURN issued;
END $$;
REVOKE ALL ON FUNCTION api.issue_business_consent(text,text,text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.withdraw_business_consent(p_id uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE ts timestamptz:=clock_timestamp(); recipient text; oc text; ol text;
BEGIN
    UPDATE data.business_consents SET withdrawn_at=ts WHERE id=p_id AND withdrawn_at IS NULL AND subject_tenant=data.session_tenant() AND subject_id=current_setting('adms.actor_id',true) RETURNING operator_id,operator_code,operator_login INTO recipient,oc,ol;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM audit.append_command_audit('business.consent.withdrawn','business_consent',p_id::text,jsonb_build_object('operatorId',recipient,'operatorTenantCode',oc,'operatorUsername',ol),(extract(epoch FROM ts)*1000)::bigint);
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION api.withdraw_business_consent(uuid) FROM PUBLIC;

-- 内部函数不授权给运行角色；未来的会话激活与操作检查仍需验证父登录，禁止项不由此处放行。
CREATE OR REPLACE FUNCTION data.lock_business_consent(p_id uuid,p_actor text,p_realm uuid) RETURNS data.business_consents LANGUAGE sql VOLATILE SET search_path=pg_catalog AS $$
    SELECT g.* FROM data.business_consents g
      JOIN data.iam_users s ON (s.tenant_id,s.id,s.authz_version)=(g.subject_tenant,g.subject_id,g.subject_version) AND s.status AND NOT s.bootstrap_admin
      JOIN data.iam_users o ON (o.tenant_id,o.id,o.authz_version)=(g.operator_tenant,g.operator_id,g.operator_version) AND o.status
      JOIN data.tenants st ON (st.id,st.session_epoch)=(g.subject_tenant,g.subject_epoch) AND st.enabled
      JOIN data.tenants ot ON (ot.id,ot.session_epoch)=(g.operator_tenant,g.operator_epoch) AND ot.enabled
    WHERE g.id=p_id AND g.operator_id=p_actor AND (p_realm=o.tenant_id OR (p_realm IS NULL AND o.bootstrap_admin AND ot.is_system AND EXISTS (SELECT FROM data.platform_administrators a WHERE a.id=o.id)))
      AND g.withdrawn_at IS NULL AND g.expires_at>clock_timestamp() FOR SHARE OF g,s,o,st,ot;
$$;
REVOKE ALL ON FUNCTION data.lock_business_consent(uuid,text,uuid) FROM PUBLIC;

-- 只展示本人签发时确认的受托账号，不读取或搜索其他租户的当前用户名册。
CREATE OR REPLACE FUNCTION api.my_business_consents(p_limit integer,p_offset bigint) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true); page jsonb;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000000 THEN RAISE invalid_parameter_value; END IF;
    IF realm IS NULL OR NOT EXISTS (SELECT FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
        WHERE u.tenant_id=realm AND u.id=actor AND u.status AND NOT u.bootstrap_admin) THEN RAISE insufficient_privilege; END IF;
    WITH mine AS MATERIALIZED (SELECT * FROM data.business_consents WHERE subject_tenant=realm AND subject_id=actor),
    entries AS (SELECT g.*,CASE WHEN g.withdrawn_at IS NOT NULL THEN 'withdrawn' WHEN g.expires_at<=statement_timestamp() THEN 'expired'
        WHEN NOT (s.status AND o.status AND st.enabled AND ot.enabled AND (s.authz_version,o.authz_version,st.session_epoch,ot.session_epoch)=
            (g.subject_version,g.operator_version,g.subject_epoch,g.operator_epoch)) THEN 'stale' ELSE 'active' END AS state
        FROM (SELECT * FROM mine ORDER BY issued_at DESC,id LIMIT p_limit OFFSET p_offset) g
        JOIN data.iam_users s ON (s.tenant_id,s.id)=(g.subject_tenant,g.subject_id) JOIN data.iam_users o ON (o.tenant_id,o.id)=(g.operator_tenant,g.operator_id)
        JOIN data.tenants st ON st.id=g.subject_tenant JOIN data.tenants ot ON ot.id=g.operator_tenant)
    SELECT jsonb_build_object('total',(SELECT count(*) FROM mine),'list',coalesce(jsonb_agg(jsonb_build_object('id',id,'operatorCode',operator_code,
        'operatorLogin',operator_login,'expiresAt',expires_at,'state',state) ORDER BY issued_at DESC,id),'[]'::jsonb)) INTO page FROM entries;
    RETURN page;
END $$;
REVOKE ALL ON FUNCTION api.my_business_consents(integer,bigint) FROM PUBLIC;
