-- 代办不复制统计逻辑；复核两方身份后仅以授权人身份读取已有视图。
CREATE FUNCTION api.consented_dashboard_overview(p_id uuid,p_parent text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE g data.business_consents; old_realm text:=current_setting('adms.tenant_id',true); result jsonb;
BEGIN
    g:=data.lock_accepted_business_consent(p_id,p_parent);
    IF g.id IS NULL THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.tenant_id',g.subject_tenant::text,true),set_config('adms.actor_id',g.subject_id,true);
    IF NOT row_security_active('data.tenant_notices') THEN RAISE insufficient_privilege; END IF;
    SELECT overview INTO result FROM data.current_dashboard_overview;
    IF result->>'scope' IS DISTINCT FROM 'tenant' THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.tenant_id',coalesce(old_realm,''),true),set_config('adms.actor_id',g.operator_id,true);
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.consented_dashboard_overview(uuid,text) FROM PUBLIC;
