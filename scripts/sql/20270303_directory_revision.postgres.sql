-- 用户业务标识可重复使用，读取范围必须绑定创建时生成的 UUID。
CREATE FUNCTION data.guard_object_uuid() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.object_uuid IS DISTINCT FROM OLD.object_uuid THEN RAISE invalid_parameter_value; END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION data.guard_object_uuid() FROM PUBLIC;
ALTER TABLE data.iam_users ADD object_uuid uuid NOT NULL UNIQUE DEFAULT gen_random_uuid();
ALTER TABLE data.iam_user_groups ADD object_uuid uuid NOT NULL UNIQUE DEFAULT gen_random_uuid();
ALTER TABLE data.iam_roles ADD object_uuid uuid NOT NULL UNIQUE DEFAULT gen_random_uuid();
CREATE TRIGGER immutable_uuid BEFORE UPDATE OF object_uuid ON data.iam_users
    FOR EACH ROW EXECUTE FUNCTION data.guard_object_uuid();
CREATE TRIGGER immutable_uuid BEFORE UPDATE OF object_uuid ON data.iam_user_groups
    FOR EACH ROW EXECUTE FUNCTION data.guard_object_uuid();
CREATE TRIGGER immutable_uuid BEFORE UPDATE OF object_uuid ON data.iam_roles
    FOR EACH ROW EXECUTE FUNCTION data.guard_object_uuid();

CREATE TABLE data.directory_versions (
    tenant_id uuid PRIMARY KEY REFERENCES data.tenants(id) ON DELETE CASCADE,
    revision bigint NOT NULL CHECK (revision>0)
);
ALTER TABLE data.directory_versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY directory_realm ON data.directory_versions FOR SELECT USING (tenant_id=data.session_tenant());
CREATE FUNCTION data.advance_directory() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE previous uuid; current_realm uuid;
BEGIN
    -- 原值更新也会触发管理员约束，目录未变化时避免提前锁住整个租户的版本行。
    IF TG_OP = 'UPDATE' AND OLD IS NOT DISTINCT FROM NEW THEN RETURN NULL; END IF;
    IF TG_OP <> 'INSERT' THEN previous:=OLD.tenant_id; END IF;
    IF TG_OP <> 'DELETE' THEN current_realm:=NEW.tenant_id; END IF;
    INSERT INTO data.directory_versions(tenant_id,revision)
        SELECT id,1 FROM data.tenants WHERE id IN (previous,current_realm) ORDER BY id
        ON CONFLICT(tenant_id) DO UPDATE SET revision=data.directory_versions.revision+1;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.advance_directory() FROM PUBLIC;
CREATE TRIGGER directory_users AFTER INSERT OR DELETE OR UPDATE OF username,nickname,updated_at,status,default_scope,authz_version,tenant_id ON data.iam_users
    FOR EACH ROW EXECUTE FUNCTION data.advance_directory();
CREATE TRIGGER directory_groups AFTER INSERT OR DELETE OR UPDATE ON data.iam_user_groups
    FOR EACH ROW EXECUTE FUNCTION data.advance_directory();
CREATE TRIGGER directory_roles AFTER INSERT OR DELETE OR UPDATE ON data.iam_roles
    FOR EACH ROW EXECUTE FUNCTION data.advance_directory();
CREATE TRIGGER directory_members AFTER INSERT OR DELETE OR UPDATE ON data.iam_user_group_members
    FOR EACH ROW EXECUTE FUNCTION data.advance_directory();
CREATE TRIGGER directory_bindings AFTER INSERT OR DELETE OR UPDATE ON data.iam_user_role_bindings
    FOR EACH ROW EXECUTE FUNCTION data.advance_directory();
CREATE TRIGGER directory_selection AFTER INSERT OR DELETE OR UPDATE ON data.role_selected_departments
    FOR EACH ROW EXECUTE FUNCTION data.advance_directory();

-- 跨租户共享的目录映射和无租户列的授权表用独立版本，避免逐用户扇出。
INSERT INTO data.read_model_versions(model) VALUES ('policy');
CREATE TRIGGER directory_role_features AFTER INSERT OR DELETE OR UPDATE OR TRUNCATE ON data.iam_role_feature_grants
    FOR EACH STATEMENT EXECUTE FUNCTION data.advance_read_model('policy');
CREATE TRIGGER directory_role_apis AFTER INSERT OR DELETE OR UPDATE OR TRUNCATE ON data.iam_role_effective_api_grants
    FOR EACH STATEMENT EXECUTE FUNCTION data.advance_read_model('policy');
CREATE TRIGGER directory_feature_apis AFTER INSERT OR DELETE OR UPDATE OR TRUNCATE ON data.iam_feature_api_links
    FOR EACH STATEMENT EXECUTE FUNCTION data.advance_read_model('policy');
