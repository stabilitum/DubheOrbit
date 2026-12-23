-- 只维护读取投影版本。与源数据同事务提交，服务重启或通知丢失后仍可追赶。
CREATE TABLE data.read_model_versions (
    model text PRIMARY KEY,
    object_uuid uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0)
);
INSERT INTO data.read_model_versions(model) VALUES ('tenants'),('packages'),('features'),('site');

CREATE FUNCTION data.advance_read_model() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    UPDATE data.read_model_versions SET revision=revision+1 WHERE model=ANY(TG_ARGV);
    PERFORM pg_notify('adms_read_model', TG_TABLE_NAME);
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.advance_read_model() FROM PUBLIC;
CREATE TRIGGER tenant_directory_revision AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON data.tenants
    FOR EACH STATEMENT EXECUTE FUNCTION data.advance_read_model('tenants');
CREATE TRIGGER package_directory_revision AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON data.tenant_packages
    FOR EACH STATEMENT EXECUTE FUNCTION data.advance_read_model('packages','tenants','features');
CREATE TRIGGER package_feature_revision AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON data.tenant_package_features
    FOR EACH STATEMENT EXECUTE FUNCTION data.advance_read_model('features');
CREATE TRIGGER feature_directory_revision AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON data.iam_feature_catalog
    FOR EACH STATEMENT EXECUTE FUNCTION data.advance_read_model('features');
CREATE TRIGGER site_settings_revision AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON data.system_settings
    FOR EACH STATEMENT EXECUTE FUNCTION data.advance_read_model('site');
