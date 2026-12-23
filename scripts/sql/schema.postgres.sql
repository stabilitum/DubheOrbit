-- ADMS PostgreSQL schema.
-- PG-native conventions: BOOLEAN for boolean flags (was TINYINT(1)); BIGINT GENERATED ALWAYS AS
-- IDENTITY for surrogate keys (was AUTO_INCREMENT); TEXT for large text (was MEDIUMTEXT/LONGTEXT);
-- separate CREATE INDEX statements (was inline KEY); no ENGINE/CHARSET/COLLATE clauses. Epoch-millis
-- columns stay BIGINT. Admin-run only; the application never executes this file.

CREATE SCHEMA IF NOT EXISTS api;
CREATE SCHEMA IF NOT EXISTS data;
CREATE SCHEMA IF NOT EXISTS audit;
SET search_path = data, audit, api, pg_catalog;

CREATE TABLE user_resources (
  id BIGINT GENERATED ALWAYS AS IDENTITY,
  user_id VARCHAR(64) NOT NULL,
  resource_id VARCHAR(64) NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_user_resources_user_resource UNIQUE (user_id, resource_id)
);
CREATE INDEX idx_user_resources_resource_id ON user_resources (resource_id);

CREATE TABLE op_tokens (
  token_id VARCHAR(128) NOT NULL,
  main_session_id VARCHAR(128) NOT NULL,
  token_hash VARCHAR(255) NOT NULL,
  expires_at BIGINT NOT NULL,
  op_type VARCHAR(128) NULL,
  auth_mode VARCHAR(32) NOT NULL,
  PRIMARY KEY (token_id),
  CONSTRAINT uk_op_tokens_token_hash UNIQUE (token_hash)
);
CREATE INDEX idx_op_tokens_main_session_id ON op_tokens (main_session_id);
CREATE INDEX idx_op_tokens_expires_at ON op_tokens (expires_at);

-- Remote session lifecycle records. One row per opened remote session; the state machine is
-- CREATED -> CONNECTING -> ACTIVE -> CLOSED, with CREATED -> EXPIRED and CONNECTING -> FAILED.
CREATE TABLE remote_sessions (
  session_id VARCHAR(128) NOT NULL,
  main_session_id VARCHAR(128) NOT NULL,
  user_id VARCHAR(64) NOT NULL,
  device_id VARCHAR(64) NOT NULL,
  protocol VARCHAR(32) NOT NULL,
  state VARCHAR(32) NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  connected_at BIGINT NULL,
  activated_at BIGINT NULL,
  closed_at BIGINT NULL,
  close_reason VARCHAR(255) NULL,
  PRIMARY KEY (session_id)
);
CREATE INDEX idx_remote_sessions_main_session_id ON remote_sessions (main_session_id);
CREATE INDEX idx_remote_sessions_user_id ON remote_sessions (user_id);
CREATE INDEX idx_remote_sessions_device_id ON remote_sessions (device_id);
CREATE INDEX idx_remote_sessions_state ON remote_sessions (state);
CREATE INDEX idx_remote_sessions_expires_at ON remote_sessions (expires_at);

-- 录像业务元数据由 RDaemon 独占；密文分块与副本状态由 adms_storage 独占。
-- wrapped_dek 使用 RDaemon 的应用层 KEK 加密，任何浏览器或执行面均不得持有 KEK。
CREATE TABLE remote_recordings (
  recording_id VARCHAR(128) NOT NULL,
  session_id VARCHAR(128) NOT NULL,
  user_id VARCHAR(64) NOT NULL,
  device_id VARCHAR(64) NOT NULL,
  protocol VARCHAR(32) NOT NULL,
  storage_operation_id UUID NOT NULL,
  wrapped_dek TEXT NOT NULL,
  state VARCHAR(32) NOT NULL CHECK (state IN ('STARTING', 'RECORDING', 'PENDING_REPLICATION', 'COMPLETED', 'FAILED')),
  created_at BIGINT NOT NULL,
  started_at BIGINT NULL,
  finished_at BIGINT NULL,
  failure_reason VARCHAR(255) NULL,
  PRIMARY KEY (recording_id),
  CONSTRAINT uk_remote_recordings_session_id UNIQUE (session_id),
  CONSTRAINT uk_remote_recordings_storage_operation_id UNIQUE (storage_operation_id)
);
CREATE INDEX idx_remote_recordings_user_id ON remote_recordings (user_id);
CREATE INDEX idx_remote_recordings_device_id ON remote_recordings (device_id);
CREATE INDEX idx_remote_recordings_state ON remote_recordings (state);
CREATE INDEX idx_remote_recordings_created_at ON remote_recordings (created_at);

  -- 视频票据绑定主会话、用户和录像；每个分段重新鉴权，原始值不落库。
CREATE TABLE recording_playback_tokens (
  token_id VARCHAR(128) NOT NULL,
  token_hash VARCHAR(255) NOT NULL,
  main_session_id VARCHAR(128) NOT NULL,
  user_id VARCHAR(64) NOT NULL,
  recording_id VARCHAR(128) NOT NULL REFERENCES remote_recordings(recording_id) ON DELETE CASCADE,
  expires_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (token_id),
  CONSTRAINT uk_recording_playback_tokens_hash UNIQUE (token_hash)
);
CREATE INDEX idx_recording_playback_tokens_session ON recording_playback_tokens (main_session_id);
CREATE INDEX idx_recording_playback_tokens_recording ON recording_playback_tokens (recording_id);
CREATE INDEX idx_recording_playback_tokens_expiry ON recording_playback_tokens (expires_at);

CREATE TABLE captchas (
  captcha_id VARCHAR(128) NOT NULL,
  code_hash VARCHAR(255) NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  PRIMARY KEY (captcha_id)
);
CREATE INDEX idx_captchas_expires_at ON captchas (expires_at);

CREATE DOMAIN data.member_scope AS text CHECK (VALUE IN ('SELF','DEPT','DEPT_SUBTREE'));

CREATE TABLE iam_users (
  default_scope data.member_scope NOT NULL DEFAULT 'SELF',
  id VARCHAR(64) NOT NULL,
  username VARCHAR(128) NOT NULL CHECK (username = btrim(username) AND username <> ''),
  nickname VARCHAR(64) CHECK (nickname = btrim(nickname) AND nickname <> '' AND nickname !~ '[[:cntrl:]]'),
  email VARCHAR(255) NULL,
  phone VARCHAR(64) NULL,
  avatar VARCHAR(1024) NULL,
  status BOOLEAN NOT NULL DEFAULT TRUE,
  bootstrap_admin BOOLEAN NOT NULL DEFAULT FALSE,
  invitation_code_id VARCHAR(64) NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  last_login_at BIGINT NULL,
  authz_version BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (id)
);
CREATE INDEX idx_iam_users_status ON iam_users (status);
CREATE INDEX idx_iam_users_bootstrap_admin ON iam_users (bootstrap_admin);
CREATE INDEX idx_iam_users_invitation_code_id ON iam_users (invitation_code_id);
CREATE INDEX idx_iam_users_last_login_at ON iam_users (last_login_at);

CREATE TABLE iam_user_groups (
  dept_version bigint NOT NULL DEFAULT 1 CHECK (dept_version>0),
  id VARCHAR(64) NOT NULL,
  name VARCHAR(128) NOT NULL,
  code VARCHAR(128) NOT NULL,
  parent_id VARCHAR(64) NULL,
  path VARCHAR(1024) NOT NULL,
  depth INT NOT NULL,
  sort_order INT NOT NULL DEFAULT 0,
  status BOOLEAN NOT NULL DEFAULT TRUE,
  hidden BOOLEAN NOT NULL DEFAULT FALSE,
  system_builtin BOOLEAN NOT NULL DEFAULT FALSE,
  editable BOOLEAN NOT NULL DEFAULT TRUE,
  deletable BOOLEAN NOT NULL DEFAULT TRUE,
  allow_member_bind BOOLEAN NOT NULL DEFAULT TRUE,
  owner_user_id VARCHAR(64) NULL,
  remark VARCHAR(1000) NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_user_groups_code UNIQUE (code)
);
CREATE INDEX idx_iam_user_groups_parent_id ON iam_user_groups (parent_id);
CREATE INDEX idx_iam_user_groups_path ON iam_user_groups (path);
CREATE INDEX idx_iam_user_groups_status ON iam_user_groups (status);
CREATE INDEX idx_iam_user_groups_hidden ON iam_user_groups (hidden);

CREATE TABLE iam_roles (
  department_template boolean NOT NULL DEFAULT false,
  data_scope integer NOT NULL DEFAULT 4 CHECK (data_scope IN (1,2,3,4,5)),
  id VARCHAR(64) NOT NULL,
  name VARCHAR(128) NOT NULL,
  code VARCHAR(128) NOT NULL,
  description VARCHAR(1000) NULL,
  group_id VARCHAR(64) NOT NULL,
  status BOOLEAN NOT NULL DEFAULT TRUE,
  system_builtin BOOLEAN NOT NULL DEFAULT FALSE,
  editable BOOLEAN NOT NULL DEFAULT TRUE,
  deletable BOOLEAN NOT NULL DEFAULT TRUE,
  assignable BOOLEAN NOT NULL DEFAULT TRUE,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_roles_code UNIQUE (code)
);
ALTER TABLE iam_roles ADD tenant_role_key text GENERATED ALWAYS AS (
    CASE WHEN system_builtin THEN CASE code WHEN 'admin' THEN 'tenant.owner'
        WHEN 'tenant.owner' THEN 'tenant.owner' WHEN 'tenant.admin' THEN 'tenant.admin'
        WHEN 'tenant.auditor' THEN 'tenant.auditor' WHEN 'dept.manager' THEN 'dept.manager'
        WHEN 'tenant.member' THEN 'tenant.member' END END
) STORED;
CREATE INDEX idx_iam_roles_group_id ON iam_roles (group_id);
CREATE INDEX idx_iam_roles_status ON iam_roles (status);
CREATE INDEX idx_iam_roles_system_builtin ON iam_roles (system_builtin);

CREATE TABLE iam_feature_catalog (
  feature_key VARCHAR(128) NOT NULL,
  name VARCHAR(128) NOT NULL,
  module_code VARCHAR(64) NOT NULL,
  parent_key VARCHAR(128) NULL,
  feature_type VARCHAR(32) NOT NULL,
  description VARCHAR(500) NULL,
  sort_order INT NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (feature_key)
);
CREATE INDEX idx_iam_feature_catalog_module ON iam_feature_catalog (module_code);
CREATE INDEX idx_iam_feature_catalog_parent ON iam_feature_catalog (parent_key);
CREATE INDEX idx_iam_feature_catalog_type ON iam_feature_catalog (feature_type);

CREATE TABLE iam_feature_dependencies (
  id BIGINT GENERATED ALWAYS AS IDENTITY,
  feature_key VARCHAR(128) NOT NULL,
  depends_on_key VARCHAR(128) NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_feature_dependencies_feature_dep UNIQUE (feature_key, depends_on_key)
);
CREATE INDEX idx_iam_feature_dependencies_feature ON iam_feature_dependencies (feature_key);
CREATE INDEX idx_iam_feature_dependencies_depends_on ON iam_feature_dependencies (depends_on_key);

CREATE TABLE iam_api_catalog (
  code VARCHAR(128) NOT NULL,
  name VARCHAR(128) NOT NULL,
  module_code VARCHAR(64) NOT NULL,
  method VARCHAR(16) NOT NULL,
  path VARCHAR(255) NOT NULL,
  description VARCHAR(500) NULL,
  sort_order INT NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (code)
);
CREATE INDEX idx_iam_api_catalog_module ON iam_api_catalog (module_code);
CREATE INDEX idx_iam_api_catalog_method ON iam_api_catalog (method);

CREATE TABLE iam_feature_api_links (
  id BIGINT GENERATED ALWAYS AS IDENTITY,
  feature_key VARCHAR(128) NOT NULL,
  api_code VARCHAR(128) NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_feature_api_links_feature_api UNIQUE (feature_key, api_code)
);
CREATE INDEX idx_iam_feature_api_links_feature ON iam_feature_api_links (feature_key);
CREATE INDEX idx_iam_feature_api_links_api ON iam_feature_api_links (api_code);

CREATE TABLE iam_role_feature_grants (
  id BIGINT GENERATED ALWAYS AS IDENTITY,
  role_id VARCHAR(64) NOT NULL,
  feature_key VARCHAR(128) NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_role_feature_grants_role_feature UNIQUE (role_id, feature_key)
);
CREATE INDEX idx_iam_role_feature_grants_role ON iam_role_feature_grants (role_id);
CREATE INDEX idx_iam_role_feature_grants_feature ON iam_role_feature_grants (feature_key);

CREATE TABLE iam_role_api_overrides (
  id BIGINT GENERATED ALWAYS AS IDENTITY,
  role_id VARCHAR(64) NOT NULL,
  api_code VARCHAR(128) NOT NULL,
  override_mode VARCHAR(16) NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_role_api_overrides_role_api UNIQUE (role_id, api_code)
);
CREATE INDEX idx_iam_role_api_overrides_role ON iam_role_api_overrides (role_id);
CREATE INDEX idx_iam_role_api_overrides_api ON iam_role_api_overrides (api_code);

CREATE TABLE iam_role_effective_api_grants (
  id BIGINT GENERATED ALWAYS AS IDENTITY,
  role_id VARCHAR(64) NOT NULL,
  api_code VARCHAR(128) NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_role_effective_api_grants_role_api UNIQUE (role_id, api_code)
);
CREATE INDEX idx_iam_role_effective_api_grants_role ON iam_role_effective_api_grants (role_id);
CREATE INDEX idx_iam_role_effective_api_grants_api ON iam_role_effective_api_grants (api_code);

CREATE TABLE iam_user_group_members (
  id BIGINT GENERATED ALWAYS AS IDENTITY,
  user_id VARCHAR(64) NOT NULL,
  group_id VARCHAR(64) NOT NULL,
  primary_group BOOLEAN NOT NULL DEFAULT FALSE,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_user_group_members_user_group UNIQUE (user_id, group_id)
);
CREATE INDEX idx_iam_user_group_members_group_id ON iam_user_group_members (group_id);
CREATE INDEX idx_iam_user_group_members_primary_group ON iam_user_group_members (primary_group);

CREATE TABLE iam_user_role_bindings (
  id BIGINT GENERATED ALWAYS AS IDENTITY,
  user_id VARCHAR(64) NOT NULL,
  role_id VARCHAR(64) NOT NULL,
  group_id VARCHAR(64) NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_user_role_bindings_user_role_group UNIQUE (user_id, role_id, group_id)
);
CREATE INDEX idx_iam_user_role_bindings_role_id ON iam_user_role_bindings (role_id);
CREATE INDEX idx_iam_user_role_bindings_group_id ON iam_user_role_bindings (group_id);

CREATE TABLE iam_invitation_codes (
  issuer_authz_version bigint NOT NULL,
  department_version bigint NOT NULL,
  tenant_epoch bigint NOT NULL,
  default_scope data.member_scope NOT NULL DEFAULT 'SELF',
  id VARCHAR(64) NOT NULL,
  code_hash VARCHAR(255) NOT NULL,
  name VARCHAR(128) NOT NULL,
  description VARCHAR(1000) NULL,
  target_group_id VARCHAR(64) NOT NULL,
  status VARCHAR(32) NOT NULL,
  usage_limit INT NOT NULL DEFAULT 1,
  usage_count INT NOT NULL DEFAULT 0,
  expires_at BIGINT NULL,
  created_by_user_id VARCHAR(64) NOT NULL,
  created_by_group_id VARCHAR(64) NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_invitation_codes_code_hash UNIQUE (code_hash)
);
CREATE INDEX idx_iam_invitation_codes_target_group_id ON iam_invitation_codes (target_group_id);
CREATE INDEX idx_iam_invitation_codes_status ON iam_invitation_codes (status);
CREATE INDEX idx_iam_invitation_codes_expires_at ON iam_invitation_codes (expires_at);
CREATE INDEX idx_iam_invitation_codes_created_by_user_id ON iam_invitation_codes (created_by_user_id);

CREATE TABLE iam_invitation_code_roles (
  id BIGINT GENERATED ALWAYS AS IDENTITY,
  invitation_code_id VARCHAR(64) NOT NULL,
  role_id VARCHAR(64) NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_iam_invitation_code_roles_inv_role UNIQUE (invitation_code_id, role_id)
);
CREATE INDEX idx_iam_invitation_code_roles_role_id ON iam_invitation_code_roles (role_id);

CREATE TABLE device_credentials (
  id VARCHAR(64) NOT NULL,
  category VARCHAR(64) NOT NULL,
  protocol VARCHAR(64) NOT NULL,
  auth_type VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  description VARCHAR(1000) NULL,
  type VARCHAR(64) NOT NULL,
  username VARCHAR(255) NOT NULL,
  encrypted_password TEXT NULL,
  encrypted_private_key TEXT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (id)
);
CREATE INDEX idx_device_credentials_name ON device_credentials (name);
CREATE INDEX idx_device_credentials_protocol ON device_credentials (protocol);
CREATE INDEX idx_device_credentials_auth_type ON device_credentials (auth_type);
CREATE INDEX idx_device_credentials_updated_at ON device_credentials (updated_at);

CREATE TABLE devices (
  -- 状态与单调版本属于设备本身；与租户及部门关联的约束在两者建表后增加。
  ownership_state text NOT NULL DEFAULT 'OWNED'
    CHECK (ownership_state IN ('OWNED','ORPHANED','FROZEN','ARCHIVED')),
  ownership_version bigint NOT NULL DEFAULT 1 CHECK (ownership_version > 0),
  id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  type VARCHAR(64) NOT NULL,
  status VARCHAR(64) NOT NULL,
  probe_config TEXT NOT NULL DEFAULT '{"tcp":true,"http":false,"httpPort":80,"https":false,"arp":false,"udp":false,"syn":false,"udpPort":33434}',
  status_source VARCHAR(32) NOT NULL DEFAULT 'none',
  status_reason VARCHAR(64) NOT NULL DEFAULT 'not_probed',
  status_checked_at BIGINT NULL,
  ip VARCHAR(255) NULL,
  ssh_port INT NULL,
  ssh_username VARCHAR(255) NULL,
  credential_id VARCHAR(64) NULL,
  auth_type VARCHAR(64) NULL,
  protocol VARCHAR(64) NULL,
  -- SSH host-key TOFU pin (strict pre-registration): normalized SHA-256 fingerprint,
  -- base64（无填充、无 "SHA256:" 前缀）。NULL 表示未预录入密钥；统一 Base-Connection SSH
  -- 链路必须拒绝此类设备（fail-closed），不得信任未经验证的主机。
  ssh_host_key_fingerprint VARCHAR(255) NULL,
  -- 同一密钥的 OpenSSH known_hosts 形态（`<algo> <base64>`）与摘要并存，因为摘要无法反推公钥。
  -- Base-Connection 经 guacd 将该行传给 libssh2_knownhost_readline；NULL 表示未预录入。
  ssh_host_key_line VARCHAR(1024) NULL,
  rdp_validate_certificate BOOLEAN NOT NULL DEFAULT TRUE,
  capabilities_json VARCHAR(2000) NULL,
  last_seen_at BIGINT NULL,
  description VARCHAR(1000) NULL,
  address VARCHAR(255) NULL,
  address_type VARCHAR(32) NULL,
  node_id VARCHAR(64) NULL,
  node_name VARCHAR(255) NULL,
  node_location VARCHAR(128) NULL,
  created_at BIGINT NOT NULL DEFAULT 0,
  updated_at BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  CONSTRAINT uk_devices_name UNIQUE (name)
);
CREATE INDEX idx_devices_node_id ON devices (node_id);
CREATE INDEX idx_devices_credential_id ON devices (credential_id);
CREATE INDEX idx_devices_status ON devices (status);
CREATE INDEX idx_devices_protocol ON devices (protocol);
CREATE INDEX idx_devices_auth_type ON devices (auth_type);
CREATE INDEX idx_devices_ip ON devices (ip);

CREATE TABLE nodes (
  id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  type VARCHAR(64) NOT NULL,
  status VARCHAR(64) NOT NULL,
  host VARCHAR(255) NOT NULL,
  port INT NOT NULL,
  location VARCHAR(128) NULL,
  cpu_usage INT NOT NULL DEFAULT 0,
  mem_usage INT NOT NULL DEFAULT 0,
  uptime INT NOT NULL DEFAULT 0,
  last_heartbeat_at BIGINT NULL,
  description VARCHAR(1000) NULL,
  use_relay BOOLEAN NULL,
  relay_node_id VARCHAR(64) NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_nodes_name UNIQUE (name)
);
-- 虚拟节点共用占位地址；其他类型和地址仍由数据库阻止并发重复写入。
CREATE UNIQUE INDEX uk_nodes_host_port ON nodes (host, port)
  WHERE NOT (type = 'virtual' AND host = '255.255.255.255' AND port = 784);
CREATE INDEX idx_nodes_status ON nodes (status);
CREATE INDEX idx_nodes_type ON nodes (type);

ALTER TABLE devices
  ADD CONSTRAINT fk_devices_node FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_devices_credential FOREIGN KEY (credential_id) REFERENCES device_credentials(id) ON DELETE RESTRICT;

CREATE INDEX idx_devices_name_id ON devices (name, id);

CREATE TABLE device_cleanup_jobs (
  device_id VARCHAR(64) PRIMARY KEY,
  available_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  lease_id UUID
);
CREATE INDEX idx_device_cleanup_available ON device_cleanup_jobs (available_at, device_id);


CREATE TABLE audit_logs (
  id VARCHAR(64) NOT NULL,
  level VARCHAR(16) NOT NULL,
  source VARCHAR(64) NOT NULL,
  source_name VARCHAR(255) NOT NULL,
  event_type VARCHAR(255) NOT NULL,
  summary VARCHAR(255) NOT NULL,
  username VARCHAR(128) NULL,
  ip VARCHAR(128) NULL,
  detail VARCHAR(4000) NULL,
  timestamp BIGINT NOT NULL,
  fingerprint VARCHAR(255) NULL,
  related_resource VARCHAR(128) NULL,
  PRIMARY KEY (id)
);
CREATE INDEX idx_audit_logs_timestamp ON audit_logs (timestamp);
CREATE INDEX idx_audit_logs_source ON audit_logs (source);
CREATE INDEX idx_audit_logs_event_type ON audit_logs (event_type);
CREATE INDEX idx_audit_logs_username ON audit_logs (username);

CREATE TABLE system_settings (
  setting_key VARCHAR(128) NOT NULL,
  setting_value TEXT NOT NULL,
  updated_by_user_id VARCHAR(64) NULL,
  updated_by_username VARCHAR(128) NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (setting_key)
);
CREATE INDEX idx_system_settings_updated_at ON system_settings (updated_at);

-- Alert events surfaced by the alert panel and the global live-notification stream. Columns mirror
-- the frontend AlertEventItem contract. Producers (e.g. future SNMP threshold evaluation) insert
-- rows; the read APIs page/filter them and the SSE stream broadcasts new ones. Epoch-millis times
-- stay BIGINT. `repeat_count`/`first_seen_at`/`last_seen_at` support de-duplicated repeated alerts.
CREATE TABLE alerts (
  id VARCHAR(64) NOT NULL,
  event_time BIGINT NOT NULL,
  level VARCHAR(16) NOT NULL,
  source_type VARCHAR(64) NOT NULL,
  source_name VARCHAR(255) NOT NULL,
  event_type VARCHAR(255) NOT NULL,
  content VARCHAR(4000) NOT NULL,
  username VARCHAR(128) NULL,
  ip VARCHAR(128) NULL,
  related_resource VARCHAR(255) NULL,
  device_id VARCHAR(64) NULL,
  device_name VARCHAR(255) NULL,
  profile_id VARCHAR(64) NULL,
  oid_name VARCHAR(255) NULL,
  oid VARCHAR(512) NULL,
  formatted_value VARCHAR(4096) NULL,
  repeat_count INT NOT NULL DEFAULT 1,
  first_seen_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'active',
  detail_text TEXT NULL,
  raw_payload_json TEXT NULL,
  raw_oid_json TEXT NULL,
  PRIMARY KEY (id)
);
CREATE INDEX idx_alerts_event_time ON alerts (event_time);
CREATE INDEX idx_alerts_level ON alerts (level);
CREATE INDEX idx_alerts_event_type ON alerts (event_type);
CREATE INDEX idx_alerts_device_id ON alerts (device_id);
CREATE INDEX idx_alerts_status ON alerts (status);

-- 只用于干净安装。非空业务主体不能默认落入平台域。
CREATE TABLE data.tenant_packages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    code text NOT NULL UNIQUE CHECK (code ~ '^[a-z][a-z0-9_-]{0,47}$'),
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 128)
);
CREATE TABLE data.tenants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    code text NOT NULL CHECK (code COLLATE "C" ~ '^[A-Za-z][A-Za-z0-9_-]{0,47}$'),
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 128),
    package_id uuid NOT NULL REFERENCES data.tenant_packages(id),
    enabled boolean NOT NULL DEFAULT true,
    is_system boolean NOT NULL DEFAULT false,
    session_epoch bigint NOT NULL DEFAULT 1 CHECK (session_epoch > 0)
);
-- 系统租户身份只在安装时创建。改名不会释放身份，也不会允许另一个租户冒用。
CREATE UNIQUE INDEX tenants_single_system ON data.tenants (is_system) WHERE is_system;
CREATE FUNCTION data.protect_system_tenant() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF NOT OLD.is_system THEN RETURN OLD; END IF;
    ELSIF NEW.id IS DISTINCT FROM OLD.id THEN
        RAISE EXCEPTION '租户内部标识不可修改' USING ERRCODE='23514';
    ELSIF OLD.is_system = NEW.is_system AND (NOT OLD.is_system OR
        (NEW.enabled AND OLD.package_id = NEW.package_id)) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION '系统租户受保护' USING ERRCODE='42501';
END; $$;
CREATE TRIGGER protect_system_tenant BEFORE DELETE OR UPDATE ON data.tenants
FOR EACH ROW EXECUTE FUNCTION data.protect_system_tenant();
CREATE UNIQUE INDEX tenants_code_key ON data.tenants (lower(code COLLATE "C"));
-- 保留用过的代码，即使原租户被删除也不释放。账本不参与当前代码查找。
CREATE TABLE data.reserved_tenant_codes (code_key text COLLATE "C" PRIMARY KEY);
-- 无读取策略：运行账号即使有通用 SELECT 授权，也不可枚举历史代码。
ALTER TABLE data.reserved_tenant_codes ENABLE ROW LEVEL SECURITY;
CREATE FUNCTION data.reserve_tenant_code() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' OR lower(OLD.code COLLATE "C") <> lower(NEW.code COLLATE "C") THEN
        INSERT INTO data.reserved_tenant_codes VALUES (lower(NEW.code COLLATE "C"));
    END IF;
    RETURN NULL;
END; $$;
-- AFTER 使重复 seed 的 ON CONFLICT DO NOTHING 和回滚都不会误占新代码。
CREATE TRIGGER reserve_tenant_code AFTER INSERT OR UPDATE OF code ON data.tenants
FOR EACH ROW EXECUTE FUNCTION data.reserve_tenant_code();
-- 所有停用路径都推进代次。重新启用不能恢复旧会话。
CREATE FUNCTION data.advance_tenant_epoch() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    NEW.session_epoch := OLD.session_epoch + CASE WHEN (OLD.enabled AND NOT NEW.enabled) OR OLD.package_id IS DISTINCT FROM NEW.package_id THEN 1 ELSE 0 END;
    RETURN NEW;
END; $$;
CREATE TRIGGER advance_tenant_epoch BEFORE UPDATE OF enabled,session_epoch,package_id ON data.tenants
FOR EACH ROW EXECUTE FUNCTION data.advance_tenant_epoch();
ALTER TABLE data.iam_users ADD COLUMN tenant_id uuid NOT NULL REFERENCES data.tenants(id);
-- 登录偏好只定位本人已有的租户，不能通过修改偏好取得另一个租户的身份。
ALTER TABLE data.iam_users ADD COLUMN default_login_tenant uuid REFERENCES data.tenants(id)
    CHECK (default_login_tenant IS NULL OR (default_login_tenant=tenant_id AND NOT bootstrap_admin));
ALTER TABLE data.iam_users ADD CONSTRAINT iam_user_identity_domain CHECK (
    bootstrap_admin = (id = 'user-bootstrap-admin')
);
ALTER TABLE data.iam_users ADD CONSTRAINT iam_user_tenant_identity UNIQUE (tenant_id, id);
CREATE UNIQUE INDEX iam_user_login ON data.iam_users
    (translate(username, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'));

-- 会话和审计绑定主体 ID；换租户必须创建新主体，不能让旧票据指向新租户。
CREATE FUNCTION data.keep_principal_tenant() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.id IS DISTINCT FROM OLD.id THEN
        RAISE EXCEPTION 'immutable principal identity' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER keep_principal_tenant BEFORE UPDATE OF tenant_id, id ON data.iam_users
FOR EACH ROW EXECUTE FUNCTION data.keep_principal_tenant();

-- 所有 IAM 主体归属租户，创建时继承可信事务归属。平台执行上下文可以没有客户目标。
CREATE FUNCTION data.session_tenant() RETURNS uuid LANGUAGE sql STABLE
SET search_path = pg_catalog AS $$ SELECT NULLIF(current_setting('adms.tenant_id', true), '')::uuid $$;
ALTER TABLE data.iam_users ALTER tenant_id SET DEFAULT data.session_tenant();
ALTER TABLE data.iam_user_groups ADD tenant_id uuid NOT NULL DEFAULT data.session_tenant() REFERENCES data.tenants(id);
ALTER TABLE data.iam_roles ADD tenant_id uuid NOT NULL DEFAULT data.session_tenant() REFERENCES data.tenants(id);
ALTER TABLE data.iam_user_group_members ADD tenant_id uuid NOT NULL DEFAULT data.session_tenant() REFERENCES data.tenants(id);
ALTER TABLE data.iam_user_role_bindings ADD tenant_id uuid NOT NULL DEFAULT data.session_tenant() REFERENCES data.tenants(id);
ALTER TABLE data.iam_invitation_codes ADD tenant_id uuid NOT NULL DEFAULT data.session_tenant() REFERENCES data.tenants(id);
ALTER TABLE data.iam_invitation_code_roles ADD tenant_id uuid NOT NULL DEFAULT data.session_tenant() REFERENCES data.tenants(id);
ALTER TABLE data.iam_users ADD identity_scope uuid GENERATED ALWAYS AS
    (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)) STORED;
ALTER TABLE data.iam_users ADD UNIQUE (identity_scope, id);
ALTER TABLE data.iam_user_groups ADD identity_scope uuid GENERATED ALWAYS AS
    (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)) STORED;
ALTER TABLE data.iam_user_groups ADD UNIQUE (identity_scope, id);
CREATE UNIQUE INDEX unique_department_template ON data.iam_roles(tenant_id,group_id,data_scope) WHERE department_template;
ALTER TABLE data.iam_roles ADD identity_scope uuid GENERATED ALWAYS AS
    (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)) STORED;
ALTER TABLE data.iam_roles ADD UNIQUE (identity_scope, id);
ALTER TABLE data.iam_user_group_members ADD identity_scope uuid GENERATED ALWAYS AS
    (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)) STORED;
ALTER TABLE data.iam_user_role_bindings ADD identity_scope uuid GENERATED ALWAYS AS
    (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)) STORED;
ALTER TABLE data.iam_invitation_codes ADD identity_scope uuid GENERATED ALWAYS AS
    (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)) STORED;
ALTER TABLE data.iam_invitation_codes ADD UNIQUE (identity_scope, id);
ALTER TABLE data.iam_invitation_code_roles ADD identity_scope uuid GENERATED ALWAYS AS
    (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)) STORED;
ALTER TABLE data.iam_roles DROP CONSTRAINT uk_iam_roles_code,
    ADD CONSTRAINT uk_iam_roles_code UNIQUE (identity_scope, code);
ALTER TABLE data.iam_user_groups DROP CONSTRAINT uk_iam_user_groups_code,
    ADD CONSTRAINT uk_iam_user_groups_code UNIQUE (identity_scope, code);
ALTER TABLE data.iam_user_groups ADD FOREIGN KEY (identity_scope, parent_id)
    REFERENCES data.iam_user_groups(identity_scope, id);
ALTER TABLE data.iam_user_groups ADD FOREIGN KEY (identity_scope, owner_user_id)
    REFERENCES data.iam_users(identity_scope, id);
ALTER TABLE data.iam_roles ADD FOREIGN KEY (identity_scope, group_id)
    REFERENCES data.iam_user_groups(identity_scope, id);
ALTER TABLE data.iam_user_group_members ADD FOREIGN KEY (identity_scope, user_id)
    REFERENCES data.iam_users(identity_scope, id);
ALTER TABLE data.iam_user_group_members ADD FOREIGN KEY (identity_scope, group_id)
    REFERENCES data.iam_user_groups(identity_scope, id);
ALTER TABLE data.iam_user_role_bindings ADD FOREIGN KEY (identity_scope, user_id)
    REFERENCES data.iam_users(identity_scope, id);
ALTER TABLE data.iam_user_role_bindings ADD FOREIGN KEY (identity_scope, role_id)
    REFERENCES data.iam_roles(identity_scope, id);
ALTER TABLE data.iam_user_role_bindings ADD FOREIGN KEY (identity_scope, group_id)
    REFERENCES data.iam_user_groups(identity_scope, id);
ALTER TABLE data.iam_invitation_codes ADD FOREIGN KEY (identity_scope, target_group_id)
    REFERENCES data.iam_user_groups(identity_scope, id);
ALTER TABLE data.iam_invitation_codes ADD FOREIGN KEY (identity_scope, created_by_group_id)
    REFERENCES data.iam_user_groups(identity_scope, id);
ALTER TABLE data.iam_invitation_codes ADD FOREIGN KEY (identity_scope, created_by_user_id)
    REFERENCES data.iam_users(identity_scope, id);
ALTER TABLE data.iam_invitation_code_roles ADD FOREIGN KEY (identity_scope, invitation_code_id)
    REFERENCES data.iam_invitation_codes(identity_scope, id);
ALTER TABLE data.iam_invitation_code_roles ADD FOREIGN KEY (identity_scope, role_id)
    REFERENCES data.iam_roles(identity_scope, id);

-- 延迟外键允许目录 seed 在同一事务中刷新，已被套餐引用的功能不得悄悄消失。
CREATE TABLE data.tenant_package_features (
    package_id uuid NOT NULL REFERENCES data.tenant_packages(id) ON DELETE CASCADE,
    feature_key varchar(128) NOT NULL REFERENCES data.iam_feature_catalog(feature_key)
        DEFERRABLE INITIALLY DEFERRED,
    PRIMARY KEY (package_id, feature_key)
);

-- 独立于租户名称、部门路径及套餐；仅系统租户中的有效内置超管绑定可进入平台域。
CREATE VIEW data.platform_administrators WITH (security_invoker=true,security_barrier=true) AS
SELECT u.id FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.is_system AND t.enabled
JOIN data.iam_user_role_bindings b ON b.user_id=u.id AND b.tenant_id=u.tenant_id
JOIN data.iam_roles r ON r.id=b.role_id AND r.tenant_id=u.tenant_id AND r.system_builtin AND r.status
JOIN data.iam_user_groups g ON g.id=b.group_id AND g.tenant_id=u.tenant_id AND g.status
JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(u.tenant_id,u.id,g.id)
WHERE u.status AND u.bootstrap_admin AND r.id='role-super-admin' AND g.id='grp-root-admins';

-- 所有影响最后一名超管的事务在同一行写入；固定快照隔离下的并发写由 PostgreSQL 拒绝重试。
CREATE TABLE data.platform_admin_guard (singleton boolean PRIMARY KEY CHECK (singleton));
INSERT INTO data.platform_admin_guard(singleton) VALUES (true);
-- 按事务最终状态核对，允许一次事务内维护绑定，但不得提交一个无人能管理的平台。
CREATE FUNCTION data.keep_platform_administrator() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $$
BEGIN
    UPDATE data.platform_admin_guard SET singleton=true WHERE singleton;
    IF NOT FOUND THEN RAISE EXCEPTION '缺少平台管理员保护记录' USING ERRCODE='23514'; END IF;
    IF NOT EXISTS (SELECT FROM data.platform_administrators) THEN
        RAISE EXCEPTION '须保留一名有效的平台超级管理员' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END; $$;
REVOKE ALL ON FUNCTION data.keep_platform_administrator() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER keep_platform_account AFTER UPDATE OR DELETE ON data.iam_users
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.bootstrap_admin) EXECUTE FUNCTION data.keep_platform_administrator();
CREATE CONSTRAINT TRIGGER keep_platform_role AFTER UPDATE OR DELETE ON data.iam_roles
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.id='role-super-admin') EXECUTE FUNCTION data.keep_platform_administrator();
CREATE CONSTRAINT TRIGGER keep_platform_group AFTER UPDATE OR DELETE ON data.iam_user_groups
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.id='grp-root-admins') EXECUTE FUNCTION data.keep_platform_administrator();
CREATE CONSTRAINT TRIGGER keep_platform_binding AFTER UPDATE OR DELETE ON data.iam_user_role_bindings
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.role_id='role-super-admin') EXECUTE FUNCTION data.keep_platform_administrator();
CREATE CONSTRAINT TRIGGER keep_platform_membership AFTER UPDATE OR DELETE ON data.iam_user_group_members
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.group_id='grp-root-admins') EXECUTE FUNCTION data.keep_platform_administrator();

-- 同一角色持有且被该租户套餐纳入的功能，才同时参与菜单展示和接口判定。
CREATE VIEW data.principal_role_features WITH (security_invoker = true) AS
SELECT b.user_id, b.role_id, u.tenant_id, g.feature_key
FROM data.iam_user_role_bindings b
JOIN data.iam_users u ON u.id = b.user_id AND u.identity_scope = b.identity_scope AND u.status
JOIN data.iam_roles r ON r.id = b.role_id AND r.identity_scope = b.identity_scope AND r.status
JOIN data.iam_user_groups d ON d.id = b.group_id AND d.identity_scope = b.identity_scope AND d.status
JOIN data.iam_role_feature_grants g ON g.role_id = r.id
LEFT JOIN data.tenants t ON t.id = u.tenant_id AND t.enabled
LEFT JOIN data.tenant_package_features pf ON pf.package_id = t.package_id AND pf.feature_key = g.feature_key
WHERE ((b.role_id='role-super-admin' AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id)) OR pf.feature_key IS NOT NULL)
  AND (g.feature_key NOT IN ('feature.system.customer-operations.view','feature.system.customer-operations.followup','feature.system.customer-operations.transfer','feature.system.customer-operations.propose-code','feature.system.customer-operations.package') OR t.is_system)
  AND (r.data_scope<>4 OR g.feature_key !~ '^feature[.]usage-management[.](department|user|role)-management([.]|$)');

CREATE VIEW data.principal_effective_apis WITH (security_invoker = true) AS
SELECT DISTINCT f.user_id, e.api_code
FROM data.principal_role_features f
JOIN data.iam_role_effective_api_grants e ON e.role_id = f.role_id
WHERE (f.role_id='role-super-admin' AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=f.user_id)) OR EXISTS (
    SELECT 1 FROM data.iam_feature_api_links l WHERE l.feature_key = f.feature_key AND l.api_code = e.api_code
);

-- 自定义范围只记录明确选中的部门；不继承下级，也不参与客户运营资产授权。
CREATE TABLE data.role_selected_departments (
    tenant_id uuid NOT NULL,
    role_id varchar(64) NOT NULL,
    group_id varchar(64) NOT NULL,
    PRIMARY KEY (tenant_id,role_id,group_id),
    FOREIGN KEY (tenant_id,role_id) REFERENCES data.iam_roles(identity_scope,id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,group_id) REFERENCES data.iam_user_groups(identity_scope,id) ON DELETE CASCADE
);
CREATE INDEX role_selected_department_group ON data.role_selected_departments(tenant_id,group_id);
ALTER TABLE data.role_selected_departments ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.role_selected_departments FORCE ROW LEVEL SECURITY;
CREATE POLICY selected_scope_realm ON data.role_selected_departments USING (tenant_id=data.session_tenant())
    WITH CHECK (tenant_id=data.session_tenant());

-- 用同一个角色的部门授权、功能和接口权限确定根。递归时不跨越租户或隐藏部门。
-- 输出从可见根重新计算路径和深度，不能借父名称或原始绝对路径枚举不可见的祖先。
CREATE VIEW data.role_department_scopes WITH (security_invoker = true, security_barrier = true) AS
WITH RECURSIVE scopes(tenant_id,id,api_code,source_id,data_scope) AS (
    SELECT b.tenant_id,g.id,e.api_code,b.role_id,r.data_scope FROM data.iam_user_role_bindings b
    JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id) AND r.data_scope IN (1,2,3,5)
    JOIN data.principal_role_features f ON (f.tenant_id,f.user_id,f.role_id)=(b.tenant_id,b.user_id,b.role_id)
    JOIN data.iam_role_effective_api_grants e ON e.role_id=b.role_id
    JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,e.api_code)
    JOIN data.iam_user_groups home ON (home.tenant_id,home.id)=(b.tenant_id,b.group_id) AND home.status AND NOT home.hidden
    -- 全部范围仅从本租户可见根开始；停用分支与隐藏部门沿用子树的读写边界。
    JOIN data.iam_user_groups g ON g.tenant_id=b.tenant_id AND NOT g.hidden AND
      ((r.data_scope=1 AND g.parent_id IS NULL AND g.status) OR (r.data_scope IN (2,3) AND g.id=home.id)
       OR (r.data_scope=5 AND g.status AND EXISTS (SELECT FROM data.role_selected_departments c
           WHERE (c.tenant_id,c.role_id,c.group_id)=(g.tenant_id,r.id,g.id))))
    WHERE (r.data_scope IN (1,2) OR e.api_code NOT IN ('POST:/api/v1/usage/user-groups/{id}/children','POST:/api/v1/usage/user-groups/{id}/move'))
      AND e.api_code IN ('PATCH:/api/v1/usage/roles/{id}/features','DELETE:/api/v1/usage/roles/{id}','POST:/api/v1/usage/role-creation','POST:/api/v1/usage/user-creation','PATCH:/api/v1/usage/users/{id}/properties','PATCH:/api/v1/usage/users/{id}/status','PATCH:/api/v1/usage/roles/{id}/properties','DELETE:/api/v1/usage/user-groups/{id}','PATCH:/api/v1/usage/user-groups/{id}/properties','POST:/api/v1/usage/user-groups/{id}/children','POST:/api/v1/usage/user-groups/{id}/move','GET:/api/v1/usage/user-groups/tree','GET:/api/v1/usage/user-groups/{id}',
                         'GET:/api/v1/usage/users','GET:/api/v1/usage/users/{id}',
                         'GET:/api/v1/usage/user-groups/{id}/members','GET:/api/v1/usage/roles','GET:/api/v1/usage/roles/{id}')
      AND b.user_id=nullif(current_setting('adms.actor_id',true),'')
      AND b.tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid
    UNION
    SELECT g.tenant_id,g.id,p.api_code,p.source_id,p.data_scope FROM data.iam_user_groups g JOIN scopes p
      ON (g.tenant_id,g.parent_id)=(p.tenant_id,p.id) WHERE p.data_scope IN (1,2) AND NOT g.hidden
      AND (p.api_code NOT IN ('PATCH:/api/v1/usage/roles/{id}/features','DELETE:/api/v1/usage/roles/{id}','POST:/api/v1/usage/role-creation','POST:/api/v1/usage/user-creation','PATCH:/api/v1/usage/users/{id}/properties','PATCH:/api/v1/usage/users/{id}/status','PATCH:/api/v1/usage/roles/{id}/properties','PATCH:/api/v1/usage/user-groups/{id}/properties','POST:/api/v1/usage/user-groups/{id}/children','POST:/api/v1/usage/user-groups/{id}/move') OR g.status)
) SELECT * FROM scopes;

CREATE VIEW data.department_read_scopes WITH (security_invoker=true,security_barrier=true) AS
SELECT DISTINCT tenant_id,id,api_code FROM data.role_department_scopes;

-- 读取可选部门与保存使用同一范围；允许创建角色不代表可以向角色委派任何权限。
CREATE VIEW data.role_creation_targets WITH (security_invoker=true,security_barrier=true) AS
SELECT g.tenant_id,g.id,g.name,bool_or(s.data_scope IN (1,2)) AS can_grant_subtree,bool_or(s.data_scope=1) AS can_grant_all FROM data.iam_user_groups g JOIN data.role_department_scopes s
  ON (s.tenant_id,s.id)=(g.tenant_id,g.id)
WHERE s.api_code='POST:/api/v1/usage/role-creation' AND g.status AND NOT g.hidden AND g.allow_member_bind GROUP BY g.tenant_id,g.id,g.name;

-- 自助资料同时匹配已认证用户及其登录域；同名账号不能共用查询结果。
CREATE VIEW data.self_account_profile WITH (security_invoker = true, security_barrier = true) AS
SELECT u.id,u.username,u.nickname,u.email,u.phone,u.avatar,u.created_at,u.status,u.authz_version,
       (SELECT t.code FROM data.tenants t WHERE t.id=u.default_login_tenant) AS default_tenant_code,
       ARRAY(SELECT DISTINCT r.code::text FROM data.iam_user_role_bindings b
             JOIN data.iam_roles r ON r.id=b.role_id AND r.tenant_id IS NOT DISTINCT FROM b.tenant_id
             WHERE b.user_id=u.id AND b.tenant_id IS NOT DISTINCT FROM u.tenant_id AND r.status
             ORDER BY r.code::text) AS roles,
       (SELECT p.name FROM data.tenants t JOIN data.tenant_packages p ON p.id=t.package_id
        WHERE t.id=u.tenant_id AND t.id=data.session_tenant() AND t.enabled AND NOT t.is_system) AS current_package_name
FROM data.iam_users u
WHERE u.id=nullif(current_setting('adms.actor_id',true),'') AND u.status
  AND ((data.session_tenant() IS NULL AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id)) OR
       (u.tenant_id=data.session_tenant() AND EXISTS (SELECT FROM data.tenants t WHERE t.id=u.tenant_id AND t.enabled)));

CREATE VIEW data.visible_departments WITH (security_invoker = true, security_barrier = true) AS
WITH RECURSIVE visible AS (
    SELECT tenant_id,id,bool_or(api_code='GET:/api/v1/usage/user-groups/{id}') AS can_read_detail,
        bool_or(api_code='GET:/api/v1/usage/user-groups/{id}/members') AS can_read_members,
        bool_or(api_code='POST:/api/v1/usage/user-groups/{id}/children') AS can_create_child,
        bool_or(api_code='PATCH:/api/v1/usage/user-groups/{id}/properties') AS can_edit_properties,
        bool_or(api_code='DELETE:/api/v1/usage/user-groups/{id}') AS can_delete
    FROM data.department_read_scopes GROUP BY tenant_id,id HAVING bool_or(api_code='GET:/api/v1/usage/user-groups/tree')
), nodes AS (
    SELECT g.*,v.can_read_detail,v.can_read_members,v.can_create_child,v.can_edit_properties,v.can_delete FROM visible v JOIN data.iam_user_groups g USING (tenant_id,id)
), tree(id,parent_id,parent_name,path,depth) AS (
    SELECT n.id::text,NULL::text,NULL::text,'/'||n.code,0 FROM nodes n
    WHERE NOT EXISTS (SELECT FROM nodes p WHERE p.id=n.parent_id)
    UNION ALL
    SELECT n.id::text,p.id,pn.name::text,p.path||'/'||n.code,p.depth+1 FROM nodes n
    JOIN tree p ON p.id=n.parent_id JOIN nodes pn ON pn.id=p.id
)
SELECT g.id,g.name,g.code,t.parent_id,t.parent_name,t.path,t.depth,g.sort_order,g.status,g.remark,
    g.system_builtin,(g.editable AND NOT g.system_builtin AND g.can_read_detail AND g.can_edit_properties) AS editable,
    (g.deletable AND g.parent_id IS NOT NULL AND NOT g.system_builtin AND g.can_read_detail AND g.can_delete) AS deletable,
    (SELECT count(*) FROM data.iam_user_group_members m WHERE (m.tenant_id,m.group_id)=(g.tenant_id,g.id)) AS member_count,
    (SELECT count(*) FROM data.iam_roles r WHERE (r.tenant_id,r.group_id)=(g.tenant_id,g.id)) AS role_count,
    g.can_read_detail,g.can_read_members,g.can_create_child
FROM tree t JOIN nodes g ON g.id=t.id;

CREATE VIEW data.visible_department_members WITH (security_invoker = true, security_barrier = true) AS
SELECT d.id AS group_id,u.id,u.username,u.status,m.primary_group FROM data.visible_departments d
JOIN data.iam_user_group_members m ON m.group_id=d.id AND m.tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid
JOIN data.iam_users u ON (u.tenant_id,u.id)=(m.tenant_id,m.user_id)
WHERE d.can_read_detail AND d.can_read_members;

-- 只投影同一授权部门的成员。跨部门兼职的用户不得借属性接口暴露不可见的另一段任职关系。
CREATE VIEW data.visible_user_memberships WITH (security_invoker = true, security_barrier = true) AS
WITH scopes AS (
    SELECT tenant_id,id,bool_or(api_code='GET:/api/v1/usage/users/{id}') AS can_read_detail
    FROM data.department_read_scopes
    WHERE api_code IN ('GET:/api/v1/usage/users','GET:/api/v1/usage/users/{id}')
    GROUP BY tenant_id,id HAVING bool_or(api_code='GET:/api/v1/usage/users')
)
SELECT u.tenant_id,u.id,u.username,u.status,g.id AS group_id,g.name AS group_name,m.primary_group,s.can_read_detail
FROM scopes s JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(s.tenant_id,s.id)
JOIN data.iam_user_group_members m ON (m.tenant_id,m.group_id)=(s.tenant_id,s.id)
JOIN data.iam_users u ON (u.tenant_id,u.id)=(m.tenant_id,m.user_id) AND NOT u.bootstrap_admin;

-- 列表与详情分别授权；角色的绑定人数不统计授权子树外的成员。
CREATE VIEW data.visible_role_directory WITH (security_invoker = true, security_barrier = true) AS
WITH roots AS MATERIALIZED (
    SELECT tenant_id,id,bool_or(api_code='GET:/api/v1/usage/roles/{id}') AS can_read_detail,
        bool_or(api_code='PATCH:/api/v1/usage/roles/{id}/properties') AS can_edit,
        bool_or(api_code='DELETE:/api/v1/usage/roles/{id}') AS can_delete
    FROM data.department_read_scopes WHERE api_code IN ('DELETE:/api/v1/usage/roles/{id}','GET:/api/v1/usage/roles','GET:/api/v1/usage/roles/{id}','PATCH:/api/v1/usage/roles/{id}/properties')
    GROUP BY tenant_id,id HAVING bool_or(api_code='GET:/api/v1/usage/roles')
)
SELECT r.id,r.name,r.code,coalesce(r.description,'') AS description,r.group_id,g.name AS group_name,
       r.status,(r.editable AND NOT r.system_builtin AND s.can_read_detail AND s.can_edit) AS editable,
       (r.deletable AND NOT r.system_builtin AND s.can_read_detail AND s.can_delete) AS deletable,r.assignable,r.system_builtin,s.can_read_detail,
       (SELECT count(*) FROM data.iam_role_feature_grants f WHERE f.role_id=r.id) AS feature_count,
       (SELECT count(*) FROM data.iam_role_effective_api_grants e WHERE e.role_id=r.id AND EXISTS (
           SELECT FROM data.iam_role_feature_grants f JOIN data.tenant_package_features pf USING(feature_key)
           JOIN data.iam_feature_api_links l USING(feature_key)
           WHERE f.role_id=r.id AND pf.package_id=t.package_id AND l.api_code=e.api_code)) AS api_count,
       (SELECT count(DISTINCT b.user_id) FROM data.iam_user_role_bindings b
        JOIN roots v ON (v.tenant_id,v.id)=(b.tenant_id,b.group_id)
        WHERE (b.tenant_id,b.role_id)=(r.tenant_id,r.id)) AS user_count,
       t.package_id,r.data_scope
FROM roots s JOIN data.iam_roles r ON (r.tenant_id,r.group_id)=(s.tenant_id,s.id)
JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(s.tenant_id,s.id)
JOIN data.tenants t ON t.id=s.tenant_id AND t.enabled;

-- 公告收件箱按当前账号实时判断部门成员关系，撤权后不保留投递副本。
CREATE TABLE data.tenant_notices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES data.tenants(id),
    author_id varchar(64) NOT NULL,
    audience text NOT NULL CHECK (audience IN ('all','user','department')),
    user_target varchar(64), department_target varchar(64),
    title text NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 160),
    body text NOT NULL CHECK (length(btrim(body)) BETWEEN 1 AND 16000),
    published_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id,id),
    CHECK ((audience = 'user') = (user_target IS NOT NULL)),
    CHECK ((audience = 'department') = (department_target IS NOT NULL)),
    FOREIGN KEY (tenant_id,author_id) REFERENCES data.iam_users(tenant_id,id),
    FOREIGN KEY (tenant_id,user_target) REFERENCES data.iam_users(tenant_id,id),
    FOREIGN KEY (tenant_id,department_target) REFERENCES data.iam_user_groups(identity_scope,id)
);
CREATE INDEX tenant_notices_recent ON data.tenant_notices(tenant_id,published_at DESC,id DESC);
ALTER TABLE data.tenant_notices ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.tenant_notices FORCE ROW LEVEL SECURITY;
CREATE POLICY notice_reader ON data.tenant_notices FOR SELECT USING (
    tenant_id = nullif(current_setting('adms.tenant_id',true),'')::uuid
    AND EXISTS (SELECT FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
        JOIN data.principal_effective_apis p ON p.user_id=u.id AND p.api_code='GET:/api/v1/notices'
        WHERE u.tenant_id=tenant_notices.tenant_id AND u.status AND u.id=current_setting('adms.actor_id',true))
    AND (audience='all' OR user_target=current_setting('adms.actor_id',true) OR EXISTS (
        SELECT FROM data.iam_user_group_members m JOIN data.iam_user_groups g ON g.id=m.group_id AND g.status
        WHERE m.tenant_id=tenant_notices.tenant_id AND m.user_id=current_setting('adms.actor_id',true)
        AND m.group_id=department_target))
);
CREATE POLICY notice_publisher ON data.tenant_notices FOR INSERT WITH CHECK (
    tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND author_id=current_setting('adms.actor_id',true)
    AND EXISTS (SELECT FROM data.principal_effective_apis a WHERE a.user_id=author_id AND a.api_code='POST:/api/v1/notices')
);

-- 已读状态属于收件人，撤销公告受众后，连回执也不再可见。
CREATE TABLE data.tenant_notice_receipts (
    tenant_id uuid NOT NULL, notice_id uuid NOT NULL, user_id varchar(64) NOT NULL,
    read_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id,user_id,notice_id),
    FOREIGN KEY (tenant_id,notice_id) REFERENCES data.tenant_notices(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,user_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE
);
CREATE INDEX tenant_notice_receipts_notice ON data.tenant_notice_receipts(tenant_id,notice_id);
ALTER TABLE data.tenant_notice_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.tenant_notice_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY receipt_owner ON data.tenant_notice_receipts USING (
    tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND user_id=current_setting('adms.actor_id',true)
    AND EXISTS (SELECT FROM data.tenant_notices n WHERE n.tenant_id=tenant_notice_receipts.tenant_id AND n.id=notice_id)
);

-- 平台只聚合租户目录；租户分支按当前主体的有效授权和公告行策略聚合。
CREATE VIEW data.current_dashboard_overview WITH (security_invoker = true) AS
SELECT jsonb_build_object('scope','platform','enabledTenants',(SELECT count(*) FROM data.tenants WHERE enabled AND NOT is_system),
    'disabledTenants',(SELECT count(*) FROM data.tenants WHERE NOT enabled AND NOT is_system),
    'packages',(SELECT count(*) FROM data.tenant_packages)) AS overview
FROM data.iam_users u
WHERE u.id=current_setting('adms.actor_id',true) AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id) AND u.status
    AND current_setting('adms.tenant_id',true)=''
UNION ALL
SELECT jsonb_build_object('scope','tenant','features',count(DISTINCT f.feature_key),'roles',count(DISTINCT f.role_id),
    'notices',(SELECT count(*) FROM data.tenant_notices n WHERE n.tenant_id=f.tenant_id))
FROM data.principal_role_features f
WHERE f.user_id=current_setting('adms.actor_id',true) AND f.tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid
    AND EXISTS (SELECT FROM data.principal_effective_apis a WHERE a.user_id=f.user_id AND a.api_code='GET:/api/v1/dashboard/overview')
GROUP BY f.user_id,f.tenant_id;
