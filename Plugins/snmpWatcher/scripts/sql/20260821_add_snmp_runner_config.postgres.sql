-- D2-3：把 RDaemon 主库 runner 配置迁入 adms_snmp；已存在实例必须与全量重建结构一致。
CREATE TABLE IF NOT EXISTS snmp_runner_config (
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
