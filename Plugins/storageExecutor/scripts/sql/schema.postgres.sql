-- StorageExecutor 自有数据库；RDaemon 和其他执行面不得跨库查询这些表。
-- 本文件只描述新部署的完整结构。开发阶段全量部署会重建 adms_storage，
-- 因此不承诺旧对象、旧策略或旧格式兼容。

CREATE SCHEMA IF NOT EXISTS api;
CREATE SCHEMA IF NOT EXISTS data;
CREATE SCHEMA IF NOT EXISTS audit;
SET search_path = data, audit, api, pg_catalog;

CREATE TABLE IF NOT EXISTS audit.schema_migrations (
  filename VARCHAR(255) PRIMARY KEY,
  applied_at BIGINT NOT NULL
);
INSERT INTO audit.schema_migrations (filename, applied_at)
VALUES ('schema.postgres.sql', (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT)
ON CONFLICT (filename) DO NOTHING;

CREATE TABLE storage_namespaces (
  name VARCHAR(64) PRIMARY KEY,
  created_at_ms BIGINT NOT NULL
);

CREATE TABLE storage_targets (
  scoped_directory BOOLEAN NOT NULL DEFAULT FALSE,
  name VARCHAR(64) PRIMARY KEY,
  kind VARCHAR(16) NOT NULL CHECK (kind IN ('LOCAL', 'S3', 'SFTP', 'WEBDAV', 'BACKUP_NODE')),
  endpoint VARCHAR(512),
  base_path VARCHAR(512) NOT NULL,
  credential_ref VARCHAR(128),
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at_ms BIGINT NOT NULL,
  CHECK ((kind = 'LOCAL' AND endpoint IS NULL AND credential_ref IS NULL)
    OR (kind = 'BACKUP_NODE' AND endpoint IS NOT NULL AND credential_ref IS NULL AND NOT enabled)
    OR (kind NOT IN ('LOCAL','BACKUP_NODE') AND endpoint IS NOT NULL AND credential_ref IS NOT NULL))
);

CREATE TABLE storage_policies (
  name VARCHAR(64) PRIMARY KEY,
  namespace VARCHAR(64) NOT NULL REFERENCES storage_namespaces(name),
  retention_days INTEGER CHECK (retention_days IS NULL OR retention_days > 0),
  max_retries INTEGER NOT NULL DEFAULT 8 CHECK (max_retries BETWEEN 0 AND 32),
  retry_base_seconds INTEGER NOT NULL DEFAULT 30 CHECK (retry_base_seconds BETWEEN 1 AND 3600),
  created_at_ms BIGINT NOT NULL
);

CREATE TABLE storage_policy_targets (
  policy_name VARCHAR(64) NOT NULL REFERENCES storage_policies(name) ON DELETE CASCADE,
  target_name VARCHAR(64) NOT NULL REFERENCES storage_targets(name),
  required BOOLEAN NOT NULL DEFAULT FALSE,
  priority SMALLINT NOT NULL CHECK (priority BETWEEN 0 AND 1000),
  PRIMARY KEY (policy_name, target_name)
);

CREATE TABLE storage_operations (
  operation_id UUID PRIMARY KEY,
  namespace VARCHAR(64) NOT NULL REFERENCES storage_namespaces(name),
  policy_name VARCHAR(64) NOT NULL REFERENCES storage_policies(name),
  capability_hash CHAR(64) NOT NULL UNIQUE,
  expires_at_ms BIGINT NOT NULL,
  max_bytes BIGINT NOT NULL CHECK (max_bytes > 0),
  accepted_bytes BIGINT NOT NULL DEFAULT 0 CHECK (accepted_bytes >= 0),
  expected_sequence BIGINT NOT NULL DEFAULT 0 CHECK (expected_sequence >= 0),
  state VARCHAR(16) NOT NULL CHECK (state IN ('OPEN', 'COMPLETED', 'FAILED', 'ABORTED', 'DELETED')),
  created_at_ms BIGINT NOT NULL,
  finished_at_ms BIGINT
);

-- 回放 capability 只保存摘要和短期租约；DEK 仅保留在 StorageExecutor 内存，重启后全部失效。
-- Gateway 只能使用它读取已完成对象，不能借此追加、完成或删除对象。
CREATE TABLE storage_read_capabilities (
  capability_hash CHAR(64) PRIMARY KEY,
  operation_id UUID NOT NULL REFERENCES storage_operations(operation_id) ON DELETE CASCADE,
  expires_at_ms BIGINT NOT NULL,
  created_at_ms BIGINT NOT NULL
);
CREATE INDEX storage_read_capabilities_expiry_idx ON storage_read_capabilities(expires_at_ms);
CREATE INDEX storage_read_capabilities_operation_idx ON storage_read_capabilities(operation_id);

CREATE TABLE storage_objects (
  operation_id UUID PRIMARY KEY REFERENCES storage_operations(operation_id) ON DELETE CASCADE,
  namespace VARCHAR(64) NOT NULL REFERENCES storage_namespaces(name),
  policy_name VARCHAR(64) NOT NULL REFERENCES storage_policies(name),
  state VARCHAR(32) NOT NULL CHECK (state IN ('WRITING', 'PENDING_REPLICATION', 'COMPLETED', 'FAILED', 'DELETED')),
  ciphertext_bytes BIGINT NOT NULL DEFAULT 0 CHECK (ciphertext_bytes >= 0),
  ciphertext_sha256 CHAR(64),
  created_at_ms BIGINT NOT NULL,
  completed_at_ms BIGINT,
  retention_expires_at_ms BIGINT,
  deleted_at_ms BIGINT
);

CREATE TABLE storage_chunks (
  operation_id UUID NOT NULL REFERENCES storage_operations(operation_id) ON DELETE CASCADE,
  sequence BIGINT NOT NULL CHECK (sequence >= 0),
  encrypted_size BIGINT NOT NULL CHECK (encrypted_size > 0),
  ciphertext_sha256 CHAR(64) NOT NULL,
  object_path VARCHAR(512) NOT NULL UNIQUE,
  created_at_ms BIGINT NOT NULL,
  PRIMARY KEY (operation_id, sequence)
);

CREATE TABLE storage_replicas (
  format_requested BOOLEAN NOT NULL DEFAULT FALSE,
  operation_id UUID NOT NULL REFERENCES storage_objects(operation_id) ON DELETE CASCADE,
  target_name VARCHAR(64) NOT NULL REFERENCES storage_targets(name),
  state VARCHAR(16) NOT NULL CHECK (state IN ('PENDING', 'ACTIVE', 'FAILED', 'DELETING', 'DELETED')),
  ciphertext_bytes BIGINT NOT NULL DEFAULT 0 CHECK (ciphertext_bytes >= 0),
  ciphertext_sha256 CHAR(64),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  last_error_code VARCHAR(64),
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (operation_id, target_name)
);

CREATE TABLE storage_replication_jobs (
  job_id UUID PRIMARY KEY,
  operation_id UUID NOT NULL REFERENCES storage_objects(operation_id) ON DELETE CASCADE,
  target_name VARCHAR(64) NOT NULL REFERENCES storage_targets(name),
  action VARCHAR(16) NOT NULL CHECK (action IN ('REPLICATE', 'DELETE', 'REPAIR')),
  state VARCHAR(16) NOT NULL CHECK (state IN ('PENDING', 'RUNNING', 'RETRY', 'COMPLETED', 'FAILED', 'CANCELLED')),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_retries INTEGER NOT NULL CHECK (max_retries BETWEEN 0 AND 32),
  available_at_ms BIGINT NOT NULL,
  lease_expires_at_ms BIGINT,
  last_error_code VARCHAR(64),
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL,
  UNIQUE (operation_id, target_name, action)
);

-- 墓碑必须先于物理删除提交，延迟的复制或修复任务只能观察到删除状态，不能复活对象。
CREATE TABLE storage_tombstones (
  operation_id UUID PRIMARY KEY REFERENCES storage_operations(operation_id) ON DELETE CASCADE,
  deleted_at_ms BIGINT NOT NULL,
  reason VARCHAR(32) NOT NULL CHECK (reason IN ('REQUESTED', 'RETENTION', 'REPAIR'))
);

CREATE INDEX storage_operations_state_expiry_idx ON storage_operations(state, expires_at_ms);
CREATE INDEX storage_objects_policy_state_idx ON storage_objects(policy_name, state);
CREATE INDEX storage_replicas_target_state_idx ON storage_replicas(target_name, state);
CREATE INDEX storage_replication_jobs_ready_idx ON storage_replication_jobs(state, available_at_ms);

-- 新部署至少有本地密文目标；远端目标和策略只能由 StorageExecutor 的受控管理路径创建。
INSERT INTO storage_namespaces (name, created_at_ms) VALUES
  ('export', 0),
  ('site_logo', 0),
  ('avatar', 0);

INSERT INTO storage_targets (name, kind, endpoint, base_path, credential_ref, enabled, created_at_ms)
VALUES ('local-encrypted', 'LOCAL', NULL, 'objects', NULL, TRUE, 0);

INSERT INTO storage_policies (name, namespace, retention_days, max_retries, retry_base_seconds, created_at_ms)
VALUES
  ('export-default', 'export', NULL, 8, 30, 0),
  ('site-logo-default', 'site_logo', NULL, 8, 30, 0),
  ('avatar-default', 'avatar', NULL, 8, 30, 0);

INSERT INTO storage_policy_targets (policy_name, target_name, required, priority) VALUES
  ('export-default', 'local-encrypted', TRUE, 0),
  ('site-logo-default', 'local-encrypted', TRUE, 0),
  ('avatar-default', 'local-encrypted', TRUE, 0);
