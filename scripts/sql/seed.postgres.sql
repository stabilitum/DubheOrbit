SET client_encoding = 'UTF8';

-- Manual seed for a clean ADMS_RDaemon database.
-- This file creates only the bootstrap IAM identity. IdentityExecutor receives the password through
-- its one-shot stdin bootstrap command during the controlled deployment lifecycle.
-- Run scripts/sql/seed.iam-catalog.postgres.sql before this script.

START TRANSACTION;

INSERT INTO data.tenant_packages(code, name) VALUES ('default', '默认套餐')
ON CONFLICT (code) DO NOTHING;
-- 仅初始化已审查的业务功能；新目录项不会自动对所有租户开放。
INSERT INTO data.tenant_package_features(package_id, feature_key)
SELECT p.id, f.key FROM data.tenant_packages p CROSS JOIN (VALUES
    ('feature.system.customer-operations.view'),
    ('feature.system.customer-operations.emergency'),
    ('feature.system.customer-operations.followup'),
    ('feature.system.customer-operations.transfer'),
    ('feature.system.customer-operations.propose-code'),
    ('feature.system.customer-operations.package'),
    ('feature.system.tenant-code.request'),
    ('feature.system.diagnostics.approve'),
    ('feature.system.diagnostics.read'),
    ('feature.dashboard.notice.publish'),
    ('feature.dashboard.view'),
    ('feature.alert-panel'),
    ('feature.alert-panel.live.view'),
    ('feature.alert-panel.records.view'),
    ('feature.alert-panel.trigger-rules.view'),
    ('feature.alert-panel.trigger-rules.manage'),
    ('feature.alert-panel.action-rules.view'),
    ('feature.alert-panel.action-rules.manage'),
    ('feature.my-assets'),
    ('feature.my-assets.device-management.view'),
    ('feature.my-assets.device-management.create'),
    ('feature.my-assets.device-management.manage'),
    ('asset.grant.manage'),
    ('asset.device.import'),
    ('feature.system.customer-operations.device-create'),
    ('asset.self-grants.configure'),
    ('asset.ownership.claim'),
    ('asset.transfer.request'),
    ('asset.capability.request'),
    ('asset.capability.approve'),
    ('asset.cross.review'),
    ('tenant.session.supervise'),
    ('asset.transfer.review'),
    ('asset.transfer.execute'),
    ('asset.deny.manage'),
    ('feature.my-assets.device-management.test-connection'),
    ('asset.credential.use'),
    ('feature.my-assets.credential-management.view'),
    ('feature.my-assets.credential-management.create'),
    ('feature.my-assets.credential-management.manage'),
    ('feature.usage-management'),
    ('feature.usage-management.department-management.view'),
    ('feature.usage-management.department-management.create'),
    ('feature.usage-management.department-management.update'),
    ('feature.usage-management.department-management.delete'),
    ('feature.usage-management.user-management.view'),
    ('feature.usage-management.user-management.create'),
    ('feature.usage-management.user-management.update'),
    ('feature.usage-management.user-management.delete'),
    ('feature.usage-management.user-management.status.update'),
    ('feature.usage-management.user-management.password.reset'),
    ('feature.usage-management.role-management.view'),
    ('feature.usage-management.role-management.create'),
    ('feature.usage-management.role-management.update'),
    ('feature.usage-management.role-management.delete'),
    ('feature.usage-management.invitation-management.view'),
    ('feature.usage-management.invitation-management.create'),
    ('feature.usage-management.invitation-management.revoke'),
    ('feature.remote-connection'),
    ('feature.remote-connection.protocol.ssh'),
    ('feature.remote-connection.protocol.telnet'),
    ('feature.remote-connection.protocol.rdp'),
    ('feature.remote-connection.protocol.database'),
    ('feature.remote-connection.protocol.vnc'),
    ('feature.remote-connection.files'),
    ('feature.remote-connection.recording.playback'),
    ('feature.remote-connection.recording.audit'),
    ('feature.remote-connection.recording.manage'),
    ('feature.remote-connection.device-type.server'),
    ('feature.remote-connection.device-type.router'),
    ('feature.remote-connection.device-type.switch'),
    ('feature.remote-connection.device-type.camera'),
    ('feature.remote-connection.device-type.sensor'),
    ('feature.remote-connection.device-type.gateway'),
    ('feature.remote-connection.device-type.terminal'),
    ('feature.remote-connection.device-type.other'),
    ('feature.idcl'),
    ('feature.idcl.scripts.view'),
    ('feature.idcl.scripts.manage'),
    ('feature.system'),
    ('feature.system.audit-log.view')
) AS f(key) WHERE p.code = 'default' ON CONFLICT DO NOTHING;
-- 不按可变代码识别系统租户；改名后重复 seed 不会恢复原名或创建第二个系统租户。
INSERT INTO data.tenants(code, name, package_id, is_system)
SELECT 'SysAdmin', '平台运营', p.id, true FROM data.tenant_packages p
WHERE p.code='default' AND NOT EXISTS (SELECT FROM data.tenants WHERE is_system)
ON CONFLICT (is_system) WHERE is_system DO NOTHING;
INSERT INTO data.tenants(code, name, package_id)
SELECT 'default', '默认租户', id FROM data.tenant_packages WHERE code = 'default'
    AND NOT EXISTS (SELECT FROM data.reserved_tenant_codes WHERE code_key='default')
ON CONFLICT (lower(code COLLATE "C")) DO NOTHING;

-- 与正式开通共用角色模板，重复初始化保留已有绑定和套餐授权。
DO $$
DECLARE customer record; root_id text; ts bigint := (extract(epoch FROM now())*1000)::bigint;
BEGIN
    SELECT id,package_id INTO customer FROM data.tenants WHERE code='default' AND NOT is_system;
    IF NOT FOUND THEN RETURN; END IF;
    PERFORM set_config('adms.tenant_id',customer.id::text,true);
    SELECT id INTO root_id FROM data.iam_user_groups WHERE tenant_id=customer.id AND parent_id IS NULL
        ORDER BY created_at,id LIMIT 1;
    IF root_id IS NULL THEN
        root_id:='grp-'||gen_random_uuid();
        INSERT INTO data.iam_user_groups(tenant_id,id,name,code,path,depth,sort_order,status,hidden,system_builtin,
            editable,deletable,allow_member_bind,created_at,updated_at)
        VALUES(customer.id,root_id,'默认部门','default-root','/default-root',0,0,true,false,true,false,false,true,ts,ts);
    END IF;
    PERFORM data.provision_tenant_roles(customer.id,root_id,customer.package_id,ts);
END $$;

SELECT set_config('adms.tenant_id', (SELECT id::text FROM data.tenants WHERE is_system), true);
INSERT INTO iam_user_groups (
  id, name, code, parent_id, path, depth, sort_order, status, hidden,
  system_builtin, editable, deletable, allow_member_bind, owner_user_id,
  remark, created_at, updated_at
) VALUES (
  'grp-root-admins', 'System Administrators', 'system-admins', NULL,
  '/system-admins', 0, 0, TRUE, FALSE,
  TRUE, FALSE, FALSE, TRUE, NULL,
  'Built-in administrator group seeded before installation.', (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT, (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT
) ON CONFLICT ON CONSTRAINT uk_iam_user_groups_code DO UPDATE SET
  name = EXCLUDED.name,
  parent_id = EXCLUDED.parent_id,
  path = EXCLUDED.path,
  depth = EXCLUDED.depth,
  status = EXCLUDED.status,
  hidden = EXCLUDED.hidden,
  system_builtin = EXCLUDED.system_builtin,
  editable = EXCLUDED.editable,
  deletable = EXCLUDED.deletable,
  allow_member_bind = EXCLUDED.allow_member_bind,
  updated_at = EXCLUDED.updated_at;

INSERT INTO iam_roles (
  id, name, code, description, group_id, status, system_builtin,
  editable, deletable, assignable, data_scope, created_at, updated_at
) VALUES (
  'role-super-admin', 'Super Administrator', 'super-admin',
  'Built-in role for bootstrap administration.', 'grp-root-admins', TRUE, TRUE,
  FALSE, FALSE, FALSE, 2, (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT, (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT
) ON CONFLICT ON CONSTRAINT uk_iam_roles_code DO UPDATE SET
  data_scope = EXCLUDED.data_scope,
  name = EXCLUDED.name,
  system_builtin = EXCLUDED.system_builtin,
  editable = EXCLUDED.editable,
  deletable = EXCLUDED.deletable,
  assignable = EXCLUDED.assignable,
  status = EXCLUDED.status,
  updated_at = EXCLUDED.updated_at;

DELETE FROM iam_role_feature_grants
WHERE role_id = 'role-super-admin';

INSERT INTO iam_role_feature_grants (role_id, feature_key, created_at)
SELECT 'role-super-admin', feature_key, (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT
FROM iam_feature_catalog;

DELETE FROM iam_role_effective_api_grants
WHERE role_id = 'role-super-admin';

INSERT INTO iam_role_effective_api_grants (
  role_id, api_code, created_at
)
SELECT 'role-super-admin', code, (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT
FROM iam_api_catalog;

INSERT INTO iam_users (
  id, username, email, phone, avatar, status,
  bootstrap_admin, invitation_code_id, created_at, updated_at,
  last_login_at, authz_version
) VALUES (
  'user-bootstrap-admin', 'admin', NULL, NULL, NULL, TRUE,
  TRUE, NULL, (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT, (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT,
  NULL, 1
) ON CONFLICT (id) DO UPDATE SET
  username = EXCLUDED.username,
  status = EXCLUDED.status,
  bootstrap_admin = EXCLUDED.bootstrap_admin,
  updated_at = EXCLUDED.updated_at,
  authz_version = EXCLUDED.authz_version;

INSERT INTO iam_user_group_members (
  user_id, group_id, primary_group, created_at
) VALUES (
  'user-bootstrap-admin', 'grp-root-admins', TRUE, (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT
) ON CONFLICT ON CONSTRAINT uk_iam_user_group_members_user_group DO UPDATE SET
  primary_group = EXCLUDED.primary_group;

INSERT INTO iam_user_role_bindings (
  user_id, role_id, group_id, created_at
) VALUES (
  'user-bootstrap-admin', 'role-super-admin', 'grp-root-admins', (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT
) ON CONFLICT ON CONSTRAINT uk_iam_user_role_bindings_user_role_group DO UPDATE SET
  group_id = EXCLUDED.group_id;

SELECT set_config('adms.tenant_id', '', true);
\ir seed.device-platforms.postgres.sql

COMMIT;
