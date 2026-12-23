-- 摘要仅可由服务端凭据计算。查找策略仅对迁移所有者的精确摘要读取生效，运行角色不能读取表。
CREATE UNIQUE INDEX personal_app_key_digest ON data.personal_app_keys(digest);
CREATE POLICY presented_personal_digest ON data.personal_app_keys FOR SELECT TO CURRENT_USER
    USING(digest=nullif(current_setting('adms.presented_app_digest',true),''));

-- 机器事务禁止携带现有身份；成功或拒绝时清空租户、操作者与查找条件，异常由事务回滚，不把机器身份留给后续池连接或人类操作。
CREATE FUNCTION api.read_personal_app_identity(p_access uuid,p_digest text,p_request text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE cred data.personal_app_keys%ROWTYPE; result jsonb;
BEGIN
    IF data.session_tenant() IS NOT NULL OR nullif(current_setting('adms.actor_id',true),'') IS NOT NULL THEN RETURN NULL; END IF;
    IF p_access IS NULL OR p_digest IS NULL OR p_digest COLLATE "C" !~ '^[A-Za-z0-9_-]{43}$' THEN RETURN NULL; END IF;
    IF NOT row_security_active('data.personal_app_keys') OR NOT row_security_active('data.personal_apps') THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.presented_app_digest',p_digest,true);
    SELECT * INTO cred FROM data.personal_app_keys WHERE digest=p_digest;
    PERFORM set_config('adms.presented_app_digest','',true);
    IF cred.app_id IS NULL THEN RETURN NULL; END IF;
    PERFORM set_config('adms.tenant_id',cred.tenant_id::text,true),set_config('adms.actor_id',cred.owner_id,true),
        set_config('adms.request_id',coalesce(p_request,''),true);
    SELECT jsonb_build_object('accessKey',a.access_key,'name',a.name,'tenantCode',t.code) INTO result
    FROM data.personal_apps a JOIN data.personal_app_keys k ON (k.tenant_id,k.owner_id,k.app_id)=(a.tenant_id,a.owner_id,a.id)
    JOIN data.tenants t ON t.id=k.tenant_id AND t.enabled AND t.session_epoch=k.session_epoch
    JOIN data.iam_users u ON u.tenant_id=t.id AND u.id=k.owner_id AND u.status AND NOT u.bootstrap_admin AND u.authz_version=k.authz_version
    WHERE a.access_key=p_access AND a.id=cred.app_id AND k.digest=p_digest AND a.enabled
        AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp()) AND EXISTS(SELECT FROM data.principal_effective_apis e
        WHERE e.user_id=k.owner_id AND e.api_code='GET:/api/v1/open/app/self') FOR SHARE OF t,u,a,k;
    IF FOUND THEN PERFORM audit.append_command_audit('personal.app.invoke','personal_app',cred.app_id::text,'{}'::jsonb,(extract(epoch FROM clock_timestamp())*1000)::bigint); END IF;
    PERFORM set_config('adms.actor_id','',true),set_config('adms.tenant_id','',true),set_config('adms.request_id','',true);
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.read_personal_app_identity(uuid,text,text) FROM PUBLIC;
