ALTER TABLE data.tenant_packages ADD COLUMN revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0);
CREATE INDEX tenants_by_package ON data.tenants(package_id,id);

-- 代次只能向前一步；重新启用租户或只改套餐名称不恢复或撤销任何会话。
CREATE OR REPLACE FUNCTION data.advance_tenant_epoch() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog AS $$
BEGIN
    NEW.session_epoch := OLD.session_epoch + CASE WHEN (OLD.enabled AND NOT NEW.enabled)
        OR OLD.package_id IS DISTINCT FROM NEW.package_id OR NEW.session_epoch > OLD.session_epoch THEN 1 ELSE 0 END;
    RETURN NEW;
END; $$;

CREATE FUNCTION api.update_tenant_package(p_id uuid,p_revision bigint,p_name text,p_features text[],p_reason text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE pkg data.tenant_packages%ROWTYPE; old_keys text[]; new_keys text[]; affected bigint := 0;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.iam_users u
        WHERE u.id=current_setting('adms.actor_id',true) AND u.bootstrap_admin AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id) AND u.status FOR SHARE) THEN
        RAISE EXCEPTION 'platform administrator required' USING ERRCODE='42501';
    END IF;
    SELECT * INTO STRICT pkg FROM data.tenant_packages WHERE id=p_id FOR UPDATE;
    IF pkg.code='default' THEN RAISE EXCEPTION 'protected package' USING ERRCODE='42501'; END IF;
    IF p_revision IS NULL OR p_revision<1 OR p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 128 OR p_name ~ '[[:cntrl:]]'
       OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]'
       OR p_features IS NULL OR cardinality(p_features)>256 OR cardinality(p_features)<>(SELECT count(DISTINCT f.feature_key)
           FROM unnest(p_features) k(key) JOIN data.assignable_package_features f ON f.feature_key=k.key) THEN
        RAISE EXCEPTION 'invalid package parameters' USING ERRCODE='22023';
    END IF;
    IF pkg.revision<>p_revision THEN RAISE EXCEPTION 'stale package' USING ERRCODE='P0001'; END IF;
    old_keys := ARRAY(SELECT feature_key FROM data.tenant_package_features WHERE package_id=p_id ORDER BY feature_key);
    new_keys := ARRAY(SELECT key FROM unnest(p_features) k(key) ORDER BY key);
    IF old_keys=new_keys AND pkg.name=btrim(p_name) THEN RETURN; END IF;
    UPDATE data.tenant_packages SET name=btrim(p_name),revision=revision+1 WHERE id=p_id;
    IF old_keys<>new_keys THEN
        DELETE FROM data.tenant_package_features WHERE package_id=p_id AND NOT (feature_key=ANY(new_keys));
        INSERT INTO data.tenant_package_features(package_id,feature_key)
            SELECT p_id,key FROM unnest(new_keys) k(key) WHERE NOT (key=ANY(old_keys));
        UPDATE data.tenants SET session_epoch=session_epoch+1 WHERE package_id=p_id;
        GET DIAGNOSTICS affected = ROW_COUNT;
    END IF;
    PERFORM audit.append_command_audit('package.updated','tenant_package',p_id::text,
        jsonb_build_object('reason',btrim(p_reason),'oldName',pkg.name,'name',btrim(p_name),'oldFeatures',old_keys,
            'features',new_keys,'revision',pkg.revision+1,'affectedTenants',affected),(extract(epoch FROM clock_timestamp())*1000)::bigint);
END; $$;
REVOKE EXECUTE ON FUNCTION api.update_tenant_package(uuid,bigint,text,text[],text) FROM PUBLIC;
