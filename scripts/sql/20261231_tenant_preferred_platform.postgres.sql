-- 默认标记与租户自己的选型共存。删除选型时自然失效，变更系统类型时不带入新系统。
ALTER TABLE data.device_platforms ADD COLUMN preferred boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX device_platforms_one_preferred ON data.device_platforms(tenant_id,(defaults->>'systemType')) WHERE preferred;
CREATE FUNCTION data.reset_changed_platform_preference() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN NEW.preferred := false; RETURN NEW; END; $$;
CREATE TRIGGER reset_platform_preference BEFORE UPDATE OF defaults ON data.device_platforms FOR EACH ROW
 WHEN (OLD.preferred AND (OLD.defaults->>'systemType') IS DISTINCT FROM (NEW.defaults->>'systemType'))
 EXECUTE FUNCTION data.reset_changed_platform_preference();
REVOKE ALL ON FUNCTION data.reset_changed_platform_preference() FROM PUBLIC;

CREATE FUNCTION api.set_preferred_device_platform(p_system text,p_previous text,p_next text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); current_name text;
BEGIN
 IF realm IS NULL OR NOT EXISTS (SELECT FROM data.principal_role_features f
   JOIN data.iam_role_effective_api_grants g ON g.role_id=f.role_id
   JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,g.api_code)
   WHERE f.tenant_id=realm AND f.user_id=current_setting('adms.actor_id',true)
   AND f.feature_key='feature.my-assets.device-management.manage' AND g.api_code='POST:/api/v1/my-assets/platforms/default') THEN
   RAISE EXCEPTION '缺少租户设备管理权限' USING ERRCODE='42501'; END IF;
 IF p_system IS NULL OR octet_length(p_system) NOT BETWEEN 1 AND 128 THEN RAISE EXCEPTION '系统类型无效' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('platform-default:'||realm::text||':'||p_system,0));
 PERFORM 1 FROM data.device_platforms WHERE tenant_id=realm AND defaults->>'systemType'=p_system ORDER BY name FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION '系统类型不可用' USING ERRCODE='22023'; END IF;
 SELECT name INTO current_name FROM data.device_platforms WHERE tenant_id=realm AND defaults->>'systemType'=p_system AND preferred;
 IF current_name IS DISTINCT FROM p_previous THEN RAISE EXCEPTION '默认选型已更改' USING ERRCODE='P0001'; END IF;
 UPDATE data.device_platforms SET preferred=false WHERE tenant_id=realm AND name=current_name;
 IF p_next IS NOT NULL THEN
   UPDATE data.device_platforms SET preferred=true WHERE tenant_id=realm AND name=p_next AND defaults->>'systemType'=p_system;
   IF NOT FOUND THEN RAISE EXCEPTION '选型不可用于此系统' USING ERRCODE='22023'; END IF;
 END IF;
END; $$;
REVOKE ALL ON FUNCTION api.set_preferred_device_platform(text,text,text) FROM PUBLIC;
