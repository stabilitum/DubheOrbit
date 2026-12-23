-- SNMP-Watcher 专属 PostgreSQL 数据库结构。
-- 本文件只能由部署期初始化脚本执行；SNMP-Watcher 运行时不执行 DDL。
-- 不使用跨库外键、FDW、dblink 或对 RDaemon 数据库的查询。

SET client_encoding = 'UTF8';
CREATE SCHEMA IF NOT EXISTS api;
CREATE SCHEMA IF NOT EXISTS data;
CREATE SCHEMA IF NOT EXISTS audit;
SET search_path = data, audit, api, pg_catalog;
REVOKE ALL ON SCHEMA api, data, audit FROM PUBLIC;

CREATE TABLE IF NOT EXISTS audit.schema_migrations (
  filename VARCHAR(255) NOT NULL PRIMARY KEY,
  applied_at BIGINT NOT NULL
);
INSERT INTO audit.schema_migrations (filename, applied_at)
VALUES ('schema.postgres.sql', (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT)
ON CONFLICT (filename) DO NOTHING;

CREATE TABLE snmp_retired_device (
  device_id VARCHAR(64) PRIMARY KEY,
  retired_at BIGINT NOT NULL
);

CREATE TABLE snmp_config_snapshot (
  revision VARCHAR(64) NOT NULL,
  snapshot_json JSONB NOT NULL,
  worker_snapshot_json JSONB,
  created_at BIGINT NOT NULL,
  created_by VARCHAR(128) NULL,
  is_active BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (revision)
);
CREATE INDEX idx_snmp_config_snapshot_created_at ON snmp_config_snapshot (created_at DESC);
CREATE UNIQUE INDEX uk_snmp_config_snapshot_active ON snmp_config_snapshot (is_active)
  WHERE is_active = TRUE;

CREATE TABLE snmp_runner_config (
  config_id VARCHAR(32) NOT NULL DEFAULT 'default',
  polling_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  interval_seconds INT NOT NULL DEFAULT 60,
  timeout_ms INT NOT NULL DEFAULT 3000,
  retries INT NOT NULL DEFAULT 1,
  trap_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  trap_listen_host VARCHAR(255) NOT NULL DEFAULT '0.0.0.0',
  trap_listen_port INT NOT NULL DEFAULT 9162,
  max_samples INT NOT NULL DEFAULT 5000,
  version VARCHAR(16) NOT NULL DEFAULT 'v2c',
  target_host VARCHAR(255) NOT NULL DEFAULT '',
  target_port INT NOT NULL DEFAULT 161,
  oids_json TEXT NOT NULL,
  updated_by_user_id VARCHAR(64) NOT NULL,
  updated_by_username VARCHAR(128) NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (config_id)
);

CREATE TABLE snmp_oid_library (
  id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  description VARCHAR(1000) NULL,
  source VARCHAR(64) NOT NULL,
  oid_count INT NOT NULL,
  oids_json TEXT NOT NULL,
  metadata_json JSONB NOT NULL DEFAULT '[]'::JSONB,
  metadata_version VARCHAR(16) NOT NULL DEFAULT '1',
  source_format VARCHAR(16) NOT NULL DEFAULT 'text',
  source_fingerprint VARCHAR(128) NOT NULL DEFAULT '',
  warnings_json JSONB NOT NULL DEFAULT '[]'::JSONB,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (id)
);
CREATE INDEX idx_snmp_oid_library_name ON snmp_oid_library (name);

CREATE TABLE snmp_device_config (
  device_id VARCHAR(64) NOT NULL,
  device_name VARCHAR(255) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  host VARCHAR(253) NOT NULL,
  port INT NOT NULL DEFAULT 161,
  version VARCHAR(16) NOT NULL,
  encrypted_community TEXT NULL,
  security_level VARCHAR(32) NOT NULL DEFAULT 'noAuthNoPriv',
  security_name VARCHAR(255) NULL,
  auth_protocol VARCHAR(32) NULL,
  encrypted_auth_passphrase TEXT NULL,
  priv_protocol VARCHAR(32) NULL,
  encrypted_priv_passphrase TEXT NULL,
  context_name VARCHAR(255) NULL,
  oid_library_id VARCHAR(64) NULL,
  bulk_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  max_repetitions INT NOT NULL DEFAULT 10,
  poll_interval_seconds INT NOT NULL DEFAULT 60,
  timeout_ms INT NOT NULL DEFAULT 3000,
  retry_count INT NOT NULL DEFAULT 1,
  trap_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  alert_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  status VARCHAR(32) NOT NULL DEFAULT 'unknown',
  last_message VARCHAR(1000) NULL,
  last_polled_at BIGINT NULL,
  last_success_at BIGINT NULL,
  last_error_at BIGINT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (device_id)
);
CREATE INDEX idx_snmp_device_config_enabled ON snmp_device_config (enabled);

CREATE TABLE snmp_monitor_item (
  id VARCHAR(64) NOT NULL,
  device_id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  item_key VARCHAR(255) NOT NULL,
  snmp_oid VARCHAR(512) NOT NULL,
  value_type VARCHAR(32) NOT NULL DEFAULT 'text',
  delay_seconds INT NOT NULL DEFAULT 60,
  timeout_ms INT NOT NULL DEFAULT 3000,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  preprocessing VARCHAR(128) NULL,
  value_map_json TEXT NULL,
  last_raw_value TEXT NULL,
  last_mapped_value TEXT NULL,
  last_state VARCHAR(32) NOT NULL DEFAULT 'unknown',
  last_error VARCHAR(1000) NULL,
  last_checked_at BIGINT NULL,
  next_check_at BIGINT NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_snmp_monitor_item_device_key UNIQUE (device_id, item_key)
);
CREATE INDEX idx_snmp_monitor_item_enabled ON snmp_monitor_item (device_id, enabled);
CREATE INDEX idx_snmp_monitor_item_next_check ON snmp_monitor_item (enabled, next_check_at);

CREATE TABLE snmp_sample (
  id VARCHAR(64) NOT NULL,
  item_id VARCHAR(64) NOT NULL,
  device_id VARCHAR(64) NOT NULL,
  item_key VARCHAR(255) NOT NULL,
  raw_value TEXT NULL,
  mapped_value TEXT NULL,
  state VARCHAR(32) NOT NULL,
  error VARCHAR(1000) NULL,
  checked_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_snmp_sample_item_checked UNIQUE (item_id, checked_at)
);
CREATE INDEX idx_snmp_sample_device_time ON snmp_sample (device_id, checked_at);

CREATE TABLE snmp_trap_event (
  id VARCHAR(64) NOT NULL,
  source_host VARCHAR(253) NOT NULL,
  payload_json JSONB NOT NULL,
  received_at BIGINT NOT NULL,
  processed_at BIGINT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'pending',
  PRIMARY KEY (id)
);
CREATE INDEX idx_snmp_trap_event_status_time ON snmp_trap_event (status, received_at);

CREATE TABLE snmp_trigger_rule (
  id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  device_id VARCHAR(64) NULL,
  item_id VARCHAR(64) NULL,
  operator VARCHAR(16) NOT NULL,
  threshold VARCHAR(255) NULL,
  nodata_seconds INT NOT NULL DEFAULT 300,
  level VARCHAR(16) NOT NULL DEFAULT 'warning',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  description VARCHAR(1000) NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (id)
);
CREATE INDEX idx_snmp_trigger_rule_enabled ON snmp_trigger_rule (enabled);

CREATE TABLE snmp_trigger_state (
  rule_id VARCHAR(64) NOT NULL,
  item_id VARCHAR(64) NOT NULL,
  state VARCHAR(16) NOT NULL DEFAULT 'ok',
  last_value TEXT NULL,
  last_checked_at BIGINT NULL,
  changed_at BIGINT NOT NULL,
  alert_id VARCHAR(64) NULL,
  PRIMARY KEY (rule_id, item_id)
);

CREATE TABLE snmp_action_rule (
  id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  rule_text TEXT NOT NULL,
  priority INT NOT NULL DEFAULT 100,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  description VARCHAR(1000) NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (id)
);

CREATE TABLE snmp_action_dispatch (
  id VARCHAR(64) NOT NULL,
  alert_id VARCHAR(64) NOT NULL,
  rule_id VARCHAR(64) NOT NULL,
  rule_name VARCHAR(255) NOT NULL,
  action_kind VARCHAR(16) NOT NULL,
  profile VARCHAR(64) NOT NULL DEFAULT 'default',
  target VARCHAR(512) NULL,
  subject VARCHAR(256) NULL,
  body TEXT NULL,
  status VARCHAR(16) NOT NULL,
  detail VARCHAR(1000) NULL,
  scheduled_at BIGINT NULL,
  expires_at BIGINT NULL,
  attempt_count INT NOT NULL DEFAULT 0,
  max_attempts INT NOT NULL DEFAULT 8,
  next_attempt_at BIGINT NULL,
  lease_until BIGINT NULL,
  delivery_id VARCHAR(192) NULL,
  sent_at BIGINT NULL,
  dead_lettered_at BIGINT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (id)
);
CREATE INDEX idx_snmp_action_dispatch_alert ON snmp_action_dispatch (alert_id);
CREATE INDEX idx_snmp_action_dispatch_status ON snmp_action_dispatch (status);
CREATE INDEX idx_snmp_action_dispatch_scheduled ON snmp_action_dispatch (scheduled_at);
CREATE INDEX idx_snmp_action_dispatch_due
  ON snmp_action_dispatch (status, next_attempt_at, created_at);
CREATE UNIQUE INDEX uk_snmp_action_dispatch_dedup
  ON snmp_action_dispatch (alert_id, rule_id, action_kind, COALESCE(target, ''));

-- SNMP 告警权威记录。RDaemon 主库中的 alerts 仅是面向 UI 的脱敏投影，不参与触发、
-- 重复计数、恢复或动作决策。
CREATE TABLE snmp_alert (
  id VARCHAR(64) NOT NULL,
  event_time BIGINT NOT NULL,
  level VARCHAR(16) NOT NULL,
  source_type VARCHAR(32) NOT NULL DEFAULT 'snmp',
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
  formatted_value TEXT NULL,
  repeat_count INT NOT NULL DEFAULT 1,
  first_seen_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'active',
  detail_text TEXT NULL,
  raw_payload_json TEXT NULL,
  raw_oid_json TEXT NULL,
  PRIMARY KEY (id)
);
CREATE INDEX idx_snmp_alert_event_time ON snmp_alert (event_time DESC);
CREATE INDEX idx_snmp_alert_status ON snmp_alert (status, last_seen_at DESC);

CREATE TABLE snmp_credential_lease (
  lease_id VARCHAR(64) NOT NULL,
  device_id VARCHAR(64) NOT NULL,
  credential_ref VARCHAR(128) NOT NULL,
  revision VARCHAR(64) NOT NULL,
  issued_at BIGINT NOT NULL,
  renewed_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  revoked_at BIGINT NULL,
  renewal_count INT NOT NULL DEFAULT 0,
  PRIMARY KEY (lease_id)
);
CREATE INDEX idx_snmp_credential_lease_device ON snmp_credential_lease (device_id, expires_at);
CREATE INDEX idx_snmp_credential_lease_revision ON snmp_credential_lease (revision, expires_at)
  WHERE revoked_at IS NULL;
