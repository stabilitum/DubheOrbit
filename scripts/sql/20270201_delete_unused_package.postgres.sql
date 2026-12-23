CREATE FUNCTION api.delete_tenant_package(p_id uuid,p_revision bigint,p_reason text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE pkg data.tenant_packages%ROWTYPE;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.iam_users u
        JOIN data.platform_administrators pa ON pa.id=u.id
        WHERE u.id=current_setting('adms.actor_id',true) AND u.bootstrap_admin AND u.status FOR SHARE OF u) THEN
        RAISE EXCEPTION 'platform administrator required' USING ERRCODE='42501';
    END IF;
    SELECT * INTO STRICT pkg FROM data.tenant_packages WHERE id=p_id FOR UPDATE;
    IF pkg.code='default' THEN RAISE EXCEPTION 'protected package' USING ERRCODE='42501'; END IF;
    IF p_revision IS NULL OR p_revision<1 OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid parameters' USING ERRCODE='22023';
    END IF;
    IF pkg.revision<>p_revision THEN RAISE EXCEPTION 'stale package' USING ERRCODE='P0001'; END IF;
    -- 租户外键同时保护已停用租户和并发新增的绑定；不以目录页的可见行数判断是否可删。
    DELETE FROM data.tenant_packages WHERE id=p_id;
    PERFORM audit.append_command_audit('package.deleted','tenant_package',p_id::text,
        jsonb_build_object('reason',btrim(p_reason),'code',pkg.code,'name',pkg.name,'revision',pkg.revision),
        (extract(epoch FROM clock_timestamp())*1000)::bigint);
END; $$;
REVOKE EXECUTE ON FUNCTION api.delete_tenant_package(uuid,bigint,text) FROM PUBLIC;
