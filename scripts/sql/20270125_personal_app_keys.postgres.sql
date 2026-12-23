-- 摘要独立于公开名册。部署会向运行角色授予表的 SELECT，强制 RLS 仍禁止其直接读取。
ALTER TABLE data.personal_apps ADD CONSTRAINT personal_app_owner_key UNIQUE(tenant_id,owner_id,id);
CREATE TABLE data.personal_app_keys (
    app_id uuid PRIMARY KEY, tenant_id uuid NOT NULL, owner_id text NOT NULL,
    digest text NOT NULL CHECK (digest COLLATE "C" ~ '^[A-Za-z0-9_-]{43}$'),
    authz_version bigint NOT NULL, session_epoch bigint NOT NULL,
    FOREIGN KEY (tenant_id,owner_id,app_id) REFERENCES data.personal_apps(tenant_id,owner_id,id) ON DELETE CASCADE
);
ALTER TABLE data.personal_app_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.personal_app_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY personal_key_owner ON data.personal_app_keys TO CURRENT_USER
    USING(tenant_id=data.session_tenant() AND owner_id=current_setting('adms.actor_id',true))
    WITH CHECK(tenant_id=data.session_tenant() AND owner_id=current_setting('adms.actor_id',true));

-- 仅接受已复验的业务本人。应用归属、授权代次和租户代次来自主会话；事务回滚时旧密钥继续有效。
CREATE FUNCTION api.change_personal_app_key(p_action text,p_id uuid,p_digest text,p_name text,p_description text,
    p_expires_ms bigint,p_version bigint,p_epoch bigint) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=current_setting('adms.actor_id',true); realm uuid:=data.session_tenant(); v_api_code text; public_key uuid;
BEGIN
    v_api_code:=CASE p_action WHEN 'issue' THEN 'POST:/api/v1/open/app' WHEN 'rotate' THEN 'PATCH:/api/v1/open/app/{id}/secret'
        WHEN 'disable' THEN 'POST:/api/v1/open/app/{id}/disable' END;
    IF v_api_code IS NULL OR p_id IS NULL OR (p_action='disable' AND p_digest IS NOT NULL)
        OR (p_action<>'disable' AND (p_digest IS NULL OR p_digest COLLATE "C" !~ '^[A-Za-z0-9_-]{43}$')) THEN RAISE invalid_parameter_value; END IF;
    IF NOT row_security_active('data.personal_apps') OR NOT row_security_active('data.personal_app_keys') THEN RAISE insufficient_privilege; END IF;
    PERFORM FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
        WHERE u.id=actor AND u.tenant_id=realm AND u.status AND NOT u.bootstrap_admin AND u.authz_version=p_version AND t.session_epoch=p_epoch
        AND EXISTS(SELECT FROM data.principal_effective_apis e WHERE e.user_id=u.id AND e.api_code=v_api_code) FOR SHARE OF t,u;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    IF p_action='issue' THEN
        IF p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 100 OR p_name ~ '[[:cntrl:]]'
            OR length(p_description)>200 OR p_description ~ '[[:cntrl:]]' OR (p_expires_ms IS NOT NULL AND
            (p_expires_ms<=extract(epoch FROM clock_timestamp())*1000 OR p_expires_ms>253402300799999)) THEN RAISE invalid_parameter_value; END IF;
        INSERT INTO data.personal_apps(id,tenant_id,owner_id,name,description,expires_at)
            VALUES(p_id,realm,actor,btrim(p_name),nullif(btrim(p_description),''),to_timestamp(p_expires_ms/1000.0)) RETURNING access_key INTO public_key;
    ELSE
        IF p_name IS NOT NULL OR p_description IS NOT NULL OR p_expires_ms IS NOT NULL THEN RAISE invalid_parameter_value; END IF;
        UPDATE data.personal_apps SET enabled=(p_action<>'disable'),updated_at=clock_timestamp()
            WHERE id=p_id AND tenant_id=realm AND owner_id=actor AND enabled AND (p_action='disable' OR expires_at IS NULL OR expires_at>clock_timestamp())
            RETURNING access_key INTO public_key;
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;
    IF p_action='disable' THEN
        DELETE FROM data.personal_app_keys WHERE app_id=p_id AND tenant_id=realm AND owner_id=actor;
    ELSE
        INSERT INTO data.personal_app_keys(app_id,tenant_id,owner_id,digest,authz_version,session_epoch)
            VALUES(p_id,realm,actor,p_digest,p_version,p_epoch) ON CONFLICT(app_id) DO UPDATE SET digest=excluded.digest,
            authz_version=excluded.authz_version,session_epoch=excluded.session_epoch;
    END IF;
    PERFORM audit.append_command_audit('personal.app.'||p_action,'personal_app',p_id::text,'{}'::jsonb,(extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN public_key;
END $$;
REVOKE ALL ON FUNCTION api.change_personal_app_key(text,uuid,text,text,text,bigint,bigint,bigint) FROM PUBLIC;
