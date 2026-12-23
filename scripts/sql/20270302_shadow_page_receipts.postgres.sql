-- 访问登记与实际审计在同一事务中完成。回执丢失时允许同一导航安全重试。
CREATE TABLE audit.shadow_page_receipts (
    shadow_id uuid NOT NULL REFERENCES audit.shadow_sessions(id) ON DELETE CASCADE,
    navigation_id uuid NOT NULL,
    page text NOT NULL CHECK (length(page) BETWEEN 1 AND 192),
    PRIMARY KEY (shadow_id,navigation_id)
);
CREATE FUNCTION api.register_shadow_page(sid uuid, navigation uuid, route text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF sid IS DISTINCT FROM nullif(current_setting('adms.shadow_id',true),'')::uuid OR sid IS NULL
        OR NOT EXISTS (SELECT FROM api.shadow_binding(sid) WHERE tenant_id=data.session_tenant()
            AND subject_id=current_setting('adms.actor_id',true)) THEN RAISE insufficient_privilege; END IF;
    INSERT INTO audit.shadow_page_receipts VALUES(sid,navigation,route) ON CONFLICT DO NOTHING;
    IF FOUND THEN RETURN true; END IF;
    IF NOT EXISTS (SELECT FROM audit.shadow_page_receipts
        WHERE shadow_id=sid AND navigation_id=navigation AND page=route) THEN
        RAISE invalid_parameter_value;
    END IF;
    RETURN false;
END $$;
REVOKE ALL ON FUNCTION api.register_shadow_page(uuid,uuid,text) FROM PUBLIC;
