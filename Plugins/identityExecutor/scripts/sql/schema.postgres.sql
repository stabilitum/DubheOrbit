-- IdentityExecutor 同库独立身份域。该脚本只由部署初始化 Adapter 调用，运行时不会执行。
-- 明文密码、login proof、Session 和 Ticket 只在受限 IPC 请求/响应中短暂存在，数据库仅保存摘要。

CREATE SCHEMA IF NOT EXISTS identity;
CREATE SCHEMA IF NOT EXISTS auth;
CREATE SCHEMA IF NOT EXISTS auth_audit;
SET search_path = auth, auth_audit, identity, pg_catalog;

CREATE TABLE IF NOT EXISTS auth_audit.schema_migrations (
  filename VARCHAR(255) PRIMARY KEY,
  applied_at BIGINT NOT NULL
);
INSERT INTO auth_audit.schema_migrations (filename, applied_at)
VALUES ('schema.postgres.sql', (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT)
ON CONFLICT (filename) DO NOTHING;

CREATE TABLE IF NOT EXISTS auth_credentials (
  screen_lock_hash varchar(255),
  principal_id VARCHAR(64) CONSTRAINT pk_auth_credentials PRIMARY KEY,
  username VARCHAR(128) NOT NULL,
  normalized_username VARCHAR(128) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  enabled BOOLEAN NOT NULL,
  credential_version BIGINT NOT NULL CHECK (credential_version >= 0),
  updated_at BIGINT NOT NULL,
  revoked_at BIGINT NULL,
  tenant_id UUID NOT NULL CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000'::uuid),
  CONSTRAINT uk_auth_credentials_normalized_username UNIQUE (normalized_username)
);
CREATE INDEX IF NOT EXISTS idx_auth_credentials_enabled
  ON auth_credentials (enabled, normalized_username);

-- 新建账号的主体 ID 由业务过程生成。改密必须同时绑定既有主体和原始版本。
CREATE TABLE IF NOT EXISTS auth.prepared_passwords (
  operation_id uuid PRIMARY KEY, actor text, principal_id text, expected bigint,
  tenant_id uuid, invitation_id text,
  CHECK ((actor IS NULL) = (invitation_id IS NOT NULL)),
  CHECK (invitation_id IS NULL OR (tenant_id IS NOT NULL AND principal_id IS NULL)),
  username text NOT NULL, password_hash varchar(255) NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT (clock_timestamp()+interval '2 minutes'),
  CHECK ((principal_id IS NULL) = (expected IS NULL)), CHECK (expected>=0)
);
CREATE INDEX IF NOT EXISTS idx_prepared_expiry ON auth.prepared_passwords(expires_at);

CREATE TABLE IF NOT EXISTS auth_login_attempts (
  key_hash BYTEA PRIMARY KEY CHECK (octet_length(key_hash) = 32),
  dimension VARCHAR(32) NOT NULL CHECK (dimension IN ('username', 'client_ip')),
  failed_count INT NOT NULL CHECK (failed_count >= 0),
  first_failed_at BIGINT NOT NULL,
  last_failed_at BIGINT NOT NULL,
  locked_until BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_auth_login_attempts_expiry
  ON auth_login_attempts (last_failed_at, locked_until);

CREATE TABLE IF NOT EXISTS auth_login_proofs (
  login_ip inet,
  proof_hash BYTEA PRIMARY KEY CHECK (octet_length(proof_hash) = 32),
  principal_id VARCHAR(64) NOT NULL REFERENCES auth_credentials(principal_id) ON DELETE CASCADE,
  credential_version BIGINT NOT NULL CHECK (credential_version >= 0),
  expires_at BIGINT NOT NULL,
  consumed_at BIGINT NULL,
  revoked_at BIGINT NULL,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_login_proofs_expiry ON auth_login_proofs (expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_login_proofs_principal
  ON auth_login_proofs (principal_id, created_at DESC);

CREATE TABLE IF NOT EXISTS auth_sessions (
  screen_lock_id uuid,
  login_ip inet,
  session_epoch BIGINT NOT NULL CHECK (session_epoch >= 0),
  session_id VARCHAR(43) PRIMARY KEY,
  principal_id VARCHAR(64) NOT NULL,
  authz_version_snapshot BIGINT NOT NULL CHECK (authz_version_snapshot >= 0),
  created_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  absolute_expires_at BIGINT NOT NULL,
  revoked_at BIGINT NULL,
  CONSTRAINT chk_auth_session_expiry CHECK (
    created_at <= last_seen_at
    AND last_seen_at < expires_at
    AND expires_at <= absolute_expires_at
  )
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry ON auth_sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_principal
  ON auth_sessions (principal_id, created_at DESC);

CREATE TABLE IF NOT EXISTS auth_shadow_sessions (
  shadow_id uuid PRIMARY KEY,
  parent_id varchar(43) NOT NULL REFERENCES auth_sessions(session_id) ON DELETE CASCADE,
  tenant_id uuid NOT NULL,
  subject_id varchar(64) NOT NULL,
  subject_version bigint NOT NULL CHECK (subject_version>=0),
  expires_at bigint NOT NULL,
  ended_at bigint
);
CREATE INDEX IF NOT EXISTS idx_shadow_parent ON auth_shadow_sessions(parent_id);

CREATE TABLE IF NOT EXISTS auth_tickets (
  ticket_hash BYTEA PRIMARY KEY CHECK (octet_length(ticket_hash) = 32),
  receipt_hash BYTEA UNIQUE CHECK (octet_length(receipt_hash) = 32),
  session_id VARCHAR(43) NOT NULL REFERENCES auth_sessions(session_id) ON DELETE CASCADE,
  principal_id VARCHAR(64) NOT NULL,
  authz_version_snapshot BIGINT NOT NULL CHECK (authz_version_snapshot >= 0),
  device_id VARCHAR(64) NOT NULL,
  protocol VARCHAR(32) NOT NULL,
  source_session_id VARCHAR(128) NOT NULL,
  expires_at BIGINT NOT NULL,
  consumed_at BIGINT NULL,
  revoked_at BIGINT NULL,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_tickets_expiry ON auth_tickets (expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_tickets_session ON auth_tickets (session_id);
CREATE INDEX IF NOT EXISTS idx_active_ticket_principal ON auth_tickets(principal_id)
  WHERE consumed_at IS NULL AND revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS auth_request_idempotency (
  request_id VARCHAR(128) PRIMARY KEY,
  action VARCHAR(64) NOT NULL,
  request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
  status VARCHAR(16) NOT NULL CHECK (status IN ('PROCESSING', 'COMPLETED')),
  response_json JSONB NULL,
  expires_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  completed_at BIGINT NULL,
  CONSTRAINT chk_auth_idempotency_completion CHECK (
    (status = 'PROCESSING' AND completed_at IS NULL)
    OR (status = 'COMPLETED' AND completed_at IS NOT NULL)
  )
);
CREATE INDEX IF NOT EXISTS idx_auth_idempotency_expiry ON auth_request_idempotency (expires_at);

CREATE TABLE IF NOT EXISTS auth_request_nonce (
  nonce VARCHAR(128) PRIMARY KEY,
  expires_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_nonce_expiry ON auth_request_nonce (expires_at);
