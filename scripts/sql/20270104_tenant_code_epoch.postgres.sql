-- 改码、套餐变更和停用等撤权路径都推进代次。重新启用不能恢复旧会话。
CREATE OR REPLACE FUNCTION data.advance_tenant_epoch() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.id <> NEW.id THEN
        RAISE EXCEPTION '租户内部标识不可修改' USING ERRCODE='23514';
    END IF;
    NEW.session_epoch := OLD.session_epoch + CASE WHEN (OLD.enabled AND NOT NEW.enabled)
        OR OLD.package_id IS DISTINCT FROM NEW.package_id OR OLD.code IS DISTINCT FROM NEW.code
        OR NEW.session_epoch > OLD.session_epoch THEN 1 ELSE 0 END;
    RETURN NEW;
END; $$;
DROP TRIGGER advance_tenant_epoch ON data.tenants;
CREATE TRIGGER advance_tenant_epoch BEFORE UPDATE ON data.tenants
FOR EACH ROW EXECUTE FUNCTION data.advance_tenant_epoch();
