-- 批量授权只为实际变更的每个租户推进一次版本，登录时间变化不影响目录。
CREATE FUNCTION data.advance_user_batch() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $$
BEGIN
  INSERT INTO data.directory_versions(tenant_id,revision)
    SELECT id,1 FROM data.tenants WHERE id IN (
      SELECT unnest(ARRAY[o.tenant_id,n.tenant_id]) FROM previous_users o FULL JOIN current_users n USING(id)
      WHERE (o.tenant_id,o.username,o.nickname,o.updated_at,o.status,o.default_scope,o.authz_version)
        IS DISTINCT FROM (n.tenant_id,n.username,n.nickname,n.updated_at,n.status,n.default_scope,n.authz_version)
    ) ORDER BY id
    ON CONFLICT(tenant_id) DO UPDATE SET revision=data.directory_versions.revision+1;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.advance_user_batch() FROM PUBLIC;
CREATE TRIGGER directory_user_batch AFTER UPDATE ON data.iam_users
  REFERENCING OLD TABLE AS previous_users NEW TABLE AS current_users
  FOR EACH STATEMENT EXECUTE FUNCTION data.advance_user_batch();

-- 每条语句按租户排序后只更新一次。多租户批量写采用相同的加锁顺序。
CREATE FUNCTION data.advance_directory_batch() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $$
DECLARE realms uuid[];
BEGIN
  IF TG_OP='INSERT' THEN
    SELECT array_agg(DISTINCT tenant_id) INTO realms FROM added;
  ELSIF TG_OP='DELETE' THEN
    SELECT array_agg(DISTINCT tenant_id) INTO realms FROM removed;
  ELSE
    SELECT array_agg(DISTINCT tenant_id) INTO realms FROM (
      (SELECT * FROM added EXCEPT ALL SELECT * FROM removed)
      UNION ALL (SELECT * FROM removed EXCEPT ALL SELECT * FROM added)
    ) changed;
  END IF;
  IF realms IS NULL THEN RETURN NULL; END IF;
  INSERT INTO data.directory_versions(tenant_id,revision)
    SELECT id,1 FROM data.tenants WHERE id=ANY(realms) ORDER BY id
    ON CONFLICT(tenant_id) DO UPDATE SET revision=data.directory_versions.revision+1;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.advance_directory_batch() FROM PUBLIC;
DO $$
DECLARE item record;
BEGIN
  FOR item IN SELECT * FROM (VALUES
    ('iam_users','directory_users'),('iam_user_groups','directory_groups'),('iam_roles','directory_roles'),
    ('iam_user_group_members','directory_members'),('iam_user_role_bindings','directory_bindings'),
    ('role_selected_departments','directory_selection')
  ) AS mapping(relation_name,trigger_name) LOOP
    EXECUTE format('DROP TRIGGER %I ON data.%I',item.trigger_name,item.relation_name);
    EXECUTE format('CREATE TRIGGER directory_insert AFTER INSERT ON data.%I REFERENCING NEW TABLE AS added
      FOR EACH STATEMENT EXECUTE FUNCTION data.advance_directory_batch()',item.relation_name);
    EXECUTE format('CREATE TRIGGER directory_delete AFTER DELETE ON data.%I REFERENCING OLD TABLE AS removed
      FOR EACH STATEMENT EXECUTE FUNCTION data.advance_directory_batch()',item.relation_name);
    IF item.relation_name<>'iam_users' THEN
      EXECUTE format('CREATE TRIGGER directory_update AFTER UPDATE ON data.%I
        REFERENCING OLD TABLE AS removed NEW TABLE AS added
        FOR EACH STATEMENT EXECUTE FUNCTION data.advance_directory_batch()',item.relation_name);
    END IF;
  END LOOP;
END $$;
DROP FUNCTION data.advance_directory();

-- 授权行只含角色 ID，按角色找到实际租户。角色被级联删除时由角色表自身推进版本。
CREATE FUNCTION data.advance_grant_batch() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $$
DECLARE roles text[];
BEGIN
  IF TG_OP='INSERT' THEN
    SELECT array_agg(DISTINCT role_id) INTO roles FROM added;
  ELSIF TG_OP='DELETE' THEN
    SELECT array_agg(DISTINCT role_id) INTO roles FROM removed;
  ELSE
    SELECT array_agg(role_id) INTO roles FROM (
      SELECT role_id FROM added UNION SELECT role_id FROM removed
    ) changed;
  END IF;
  IF roles IS NOT NULL THEN
    INSERT INTO data.directory_versions(tenant_id,revision)
      SELECT DISTINCT r.tenant_id,1 FROM data.iam_roles r WHERE r.id=ANY(roles) ORDER BY r.tenant_id
      ON CONFLICT(tenant_id) DO UPDATE SET revision=data.directory_versions.revision+1;
  END IF;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.advance_grant_batch() FROM PUBLIC;
DROP TRIGGER directory_role_features ON data.iam_role_feature_grants;
DROP TRIGGER directory_role_apis ON data.iam_role_effective_api_grants;
DO $$ DECLARE relation_name text;
BEGIN
  FOREACH relation_name IN ARRAY ARRAY['iam_role_feature_grants','iam_role_effective_api_grants','iam_role_api_overrides'] LOOP
    EXECUTE format('CREATE TRIGGER grants_insert AFTER INSERT ON data.%I REFERENCING NEW TABLE AS added
      FOR EACH STATEMENT EXECUTE FUNCTION data.advance_grant_batch()',relation_name);
    EXECUTE format('CREATE TRIGGER grants_update AFTER UPDATE ON data.%I REFERENCING OLD TABLE AS removed NEW TABLE AS added
      FOR EACH STATEMENT EXECUTE FUNCTION data.advance_grant_batch()',relation_name);
    EXECUTE format('CREATE TRIGGER grants_delete AFTER DELETE ON data.%I REFERENCING OLD TABLE AS removed
      FOR EACH STATEMENT EXECUTE FUNCTION data.advance_grant_batch()',relation_name);
    EXECUTE format('CREATE TRIGGER grants_truncate AFTER TRUNCATE ON data.%I
      FOR EACH STATEMENT EXECUTE FUNCTION data.advance_read_model(''policy'')',relation_name);
  END LOOP;
END $$;
