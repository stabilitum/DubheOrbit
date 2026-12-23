-- 详情复用名册的用户、角色及套餐校验。同一个快照中只返回当前签发的公开标签，摘要不出数据库。
CREATE FUNCTION api.personal_app_detail(p_id uuid) RETURNS jsonb
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE item jsonb; issuance text;
BEGIN
    item := api.personal_app_directory(p_id,'',NULL,1,0);
    IF item IS NULL THEN RETURN NULL; END IF;
    IF NOT row_security_active('data.personal_app_keys') THEN RAISE insufficient_privilege; END IF;
    SELECT encode(sha256(convert_to('ADMS personal app issuance v1:' || k.digest,'UTF8')),'hex') INTO issuance
    FROM data.personal_app_keys k JOIN data.personal_apps a ON (a.tenant_id,a.owner_id,a.id)=(k.tenant_id,k.owner_id,k.app_id)
    JOIN data.tenants t ON t.id=k.tenant_id AND t.enabled AND t.session_epoch=k.session_epoch
    JOIN data.iam_users u ON u.tenant_id=t.id AND u.id=k.owner_id AND u.status AND u.authz_version=k.authz_version
    WHERE k.app_id=p_id AND k.tenant_id=data.session_tenant() AND k.owner_id=current_setting('adms.actor_id',true)
        AND a.enabled AND (a.expires_at IS NULL OR a.expires_at>statement_timestamp());
    RETURN item || jsonb_build_object('issuance',issuance);
END $$;
REVOKE ALL ON FUNCTION api.personal_app_detail(uuid) FROM PUBLIC;
