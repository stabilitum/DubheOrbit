-- IAM 表按租户隔离：默认拒绝，只有显式租户或平台管理员作用域可见。
-- 运行角色只有 SELECT；登录、会话恢复等跨租户查询经 SECURITY DEFINER 函数完成，
-- 函数属主绕过本层非 FORCE 的行级安全，返回的最小字段与改造前一致。
-- 注意：证书式认证路径（AuthExecutor）不读这些表，本迁移不改变其契约。

-- 会话恢复：按登录后确认的主体 ID 读取最小快照。
CREATE OR REPLACE FUNCTION api.auth_find_user(p_user_id text)
RETURNS TABLE(id text, username text, avatar text, status boolean, bootstrap_admin boolean, authz_version bigint)
LANGUAGE sql STABLE STRICT SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT u.id::text, u.username::text, u.avatar::text, u.status, u.bootstrap_admin, u.authz_version
    FROM data.iam_users AS u
    WHERE u.id = p_user_id
$$;

-- 登录定位：用户名全局唯一；平台入口只允许平台管理员，租户入口按租户代码或默认租户定位。
CREATE OR REPLACE FUNCTION api.auth_login_principal(p_username text, p_tenant_code text, p_platform boolean)
RETURNS TABLE(id text, session_epoch bigint)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT u.id::text, t.session_epoch
    FROM data.iam_users AS u JOIN data.tenants AS t ON t.id = u.tenant_id
    WHERE translate(u.username, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz') = p_username
      AND CASE WHEN p_platform THEN p_tenant_code IS NULL AND EXISTS
                 (SELECT FROM data.platform_administrators pa WHERE pa.id = u.id)
          ELSE t.enabled AND NOT u.bootstrap_admin
              AND CASE WHEN p_tenant_code IS NULL THEN t.id = coalesce(u.default_login_tenant, u.tenant_id)
                       ELSE lower(t.code COLLATE "C") = lower(p_tenant_code COLLATE "C") END
          END
$$;

-- 有效客户返回一行租户，有效平台返回一行 NULL；身份或代次失效必须返回零行。
CREATE OR REPLACE FUNCTION api.auth_session_scope(p_user_id text, p_session_epoch bigint)
RETURNS TABLE(tenant_id uuid)
LANGUAGE sql STABLE STRICT SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT CASE WHEN u.bootstrap_admin THEN NULL ELSE u.tenant_id END
    FROM data.iam_users AS u
    JOIN data.tenants AS t ON t.id = u.tenant_id AND t.enabled AND t.session_epoch = p_session_epoch
    WHERE u.id = p_user_id AND u.status
      AND (NOT u.bootstrap_admin OR EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id = u.id))
$$;

REVOKE ALL ON FUNCTION api.auth_find_user(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION api.auth_login_principal(text, text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION api.auth_session_scope(text, bigint) FROM PUBLIC;

-- 租户表：租户上下文匹配，或显式平台管理员作用域。
ALTER TABLE data.iam_users ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_users_scope ON data.iam_users;
CREATE POLICY iam_users_scope ON data.iam_users
    USING (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true')
    WITH CHECK (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true');

ALTER TABLE data.iam_user_groups ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_user_groups_scope ON data.iam_user_groups;
CREATE POLICY iam_user_groups_scope ON data.iam_user_groups
    USING (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true')
    WITH CHECK (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true');

ALTER TABLE data.iam_roles ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_roles_scope ON data.iam_roles;
CREATE POLICY iam_roles_scope ON data.iam_roles
    USING (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true')
    WITH CHECK (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true');

ALTER TABLE data.iam_user_group_members ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_user_group_members_scope ON data.iam_user_group_members;
CREATE POLICY iam_user_group_members_scope ON data.iam_user_group_members
    USING (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true')
    WITH CHECK (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true');

ALTER TABLE data.iam_user_role_bindings ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_user_role_bindings_scope ON data.iam_user_role_bindings;
CREATE POLICY iam_user_role_bindings_scope ON data.iam_user_role_bindings
    USING (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true')
    WITH CHECK (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true');

ALTER TABLE data.iam_invitation_codes ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_invitation_codes_scope ON data.iam_invitation_codes;
CREATE POLICY iam_invitation_codes_scope ON data.iam_invitation_codes
    USING (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true')
    WITH CHECK (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true');

ALTER TABLE data.iam_invitation_code_roles ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_invitation_code_roles_scope ON data.iam_invitation_code_roles;
CREATE POLICY iam_invitation_code_roles_scope ON data.iam_invitation_code_roles
    USING (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true')
    WITH CHECK (tenant_id = nullif(current_setting('adms.tenant_id', true), '')::uuid OR current_setting('adms.platform_scope', true) = 'true');

-- 角色子表没有 tenant_id：可见性继承所属角色，避免另造一份需要同步的租户列。
ALTER TABLE data.iam_role_feature_grants ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_role_feature_grants_scope ON data.iam_role_feature_grants;
CREATE POLICY iam_role_feature_grants_scope ON data.iam_role_feature_grants
    USING (EXISTS (SELECT 1 FROM data.iam_roles r WHERE r.id = role_id))
    WITH CHECK (EXISTS (SELECT 1 FROM data.iam_roles r WHERE r.id = role_id));

ALTER TABLE data.iam_role_api_overrides ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_role_api_overrides_scope ON data.iam_role_api_overrides;
CREATE POLICY iam_role_api_overrides_scope ON data.iam_role_api_overrides
    USING (EXISTS (SELECT 1 FROM data.iam_roles r WHERE r.id = role_id))
    WITH CHECK (EXISTS (SELECT 1 FROM data.iam_roles r WHERE r.id = role_id));

ALTER TABLE data.iam_role_effective_api_grants ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_role_effective_api_grants_scope ON data.iam_role_effective_api_grants;
CREATE POLICY iam_role_effective_api_grants_scope ON data.iam_role_effective_api_grants
    USING (EXISTS (SELECT 1 FROM data.iam_roles r WHERE r.id = role_id))
    WITH CHECK (EXISTS (SELECT 1 FROM data.iam_roles r WHERE r.id = role_id));
