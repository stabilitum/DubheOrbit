-- IDCL-Executor 独立数据库。只保存脚本、共享沙箱、审计与执行统计。
-- 该数据库不通过 FDW、dblink、跨库外键或跨库 SQL 访问任何其他 ADMS 数据库。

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

-- 维护任务只枚举已登记的命名空间，再逐租户开启短事务；不跨库查询主库。
CREATE TABLE IF NOT EXISTS data.idcl_realms (tenant_id uuid PRIMARY KEY);
CREATE OR REPLACE FUNCTION data.idcl_realm() RETURNS uuid
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
  SELECT nullif(current_setting('adms.tenant_id', true), '')::uuid
$$;

CREATE TABLE IF NOT EXISTS idcl_scripts (
  tenant_id uuid NOT NULL DEFAULT data.idcl_realm() REFERENCES data.idcl_realms(tenant_id),
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  UNIQUE (tenant_id, name),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, sandbox_table_name),
  source_text TEXT NOT NULL,
  compiled_ast BYTEA,
  sandbox_table_name VARCHAR(128) NOT NULL UNIQUE,
  capabilities VARCHAR(1000)[] NOT NULL DEFAULT '{}',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  instruction_budget_per_run INT NOT NULL DEFAULT 100000,
  timeout_seconds INT NOT NULL DEFAULT 30,
  max_memory_mb INT NOT NULL DEFAULT 64,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  created_by VARCHAR(64) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idcl_scripts_enabled ON idcl_scripts (tenant_id, enabled);

-- 所有脚本共享一个 owner 预建的 KV 表；sandbox_id 默认从事务上下文读取，RLS 保证脚本间不可见。
CREATE TABLE IF NOT EXISTS data.idcl_script_kv (
  tenant_id uuid NOT NULL DEFAULT data.idcl_realm() REFERENCES data.idcl_realms(tenant_id),
  sandbox_id VARCHAR(128) NOT NULL DEFAULT current_setting('adms.idcl_sandbox_id', true),
  k VARCHAR(255) NOT NULL,
  v TEXT NULL,
  updated_at BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (sandbox_id, k),
  CONSTRAINT fk_idcl_script_kv_script FOREIGN KEY (tenant_id, sandbox_id)
    REFERENCES data.idcl_scripts(tenant_id, sandbox_table_name) ON DELETE CASCADE
);
ALTER TABLE data.idcl_script_kv ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.idcl_script_kv FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS idcl_script_kv_isolation ON data.idcl_script_kv;
CREATE POLICY idcl_script_kv_isolation ON data.idcl_script_kv
  USING (tenant_id = data.idcl_realm() AND sandbox_id = current_setting('adms.idcl_sandbox_id', true))
  WITH CHECK (tenant_id = data.idcl_realm() AND sandbox_id = current_setting('adms.idcl_sandbox_id', true));

CREATE TABLE IF NOT EXISTS idcl_event_bindings (
  tenant_id uuid NOT NULL DEFAULT data.idcl_realm() REFERENCES data.idcl_realms(tenant_id),
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  script_id VARCHAR(64) NOT NULL,
  FOREIGN KEY (tenant_id, script_id) REFERENCES data.idcl_scripts(tenant_id, id) ON DELETE CASCADE,
  event_type VARCHAR(128) NOT NULL,
  handler_function VARCHAR(255) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  UNIQUE (script_id, event_type, handler_function)
);
CREATE INDEX IF NOT EXISTS idx_idcl_bindings_event_type ON idcl_event_bindings (tenant_id, event_type, enabled);

CREATE TABLE IF NOT EXISTS idcl_audit_log (
  tenant_id uuid NOT NULL DEFAULT data.idcl_realm() REFERENCES data.idcl_realms(tenant_id),
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  script_id VARCHAR(64) NOT NULL,
  run_id VARCHAR(64) NOT NULL,
  event_type VARCHAR(128) NOT NULL,
  action VARCHAR(64) NOT NULL,
  target VARCHAR(512),
  detail VARCHAR(2000),
  status VARCHAR(32) NOT NULL,
  executed_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idcl_audit_script ON idcl_audit_log (tenant_id, script_id, executed_at);
CREATE INDEX IF NOT EXISTS idx_idcl_audit_run ON idcl_audit_log (run_id);

CREATE TABLE IF NOT EXISTS idcl_run_stats (
  tenant_id uuid NOT NULL DEFAULT data.idcl_realm() REFERENCES data.idcl_realms(tenant_id),
  run_id VARCHAR(64) PRIMARY KEY,
  script_id VARCHAR(64) NOT NULL,
  event_type VARCHAR(128) NOT NULL,
  started_at BIGINT NOT NULL,
  finished_at BIGINT,
  instructions_executed INT NOT NULL DEFAULT 0,
  peak_memory_kb INT NOT NULL DEFAULT 0,
  status VARCHAR(32) NOT NULL,
  error_message VARCHAR(2000)
);
CREATE INDEX IF NOT EXISTS idx_idcl_runs_page ON idcl_run_stats (tenant_id, started_at DESC, run_id DESC);
CREATE INDEX IF NOT EXISTS idx_idcl_runs_script ON idcl_run_stats (tenant_id, script_id, started_at DESC);

-- 由平台维护的投递许可；脚本执行身份没有写权限。只允许精确匹配目标，不支持通配符。
CREATE TABLE IF NOT EXISTS data.idcl_notification_grants (
  tenant_id uuid NOT NULL,
  channel varchar(32) NOT NULL CHECK (channel IN ('email','webhook','sms')),
  target varchar(512) NOT NULL CHECK (length(target)>0),
  profile varchar(128) NOT NULL CHECK (length(profile)>0),
  PRIMARY KEY(tenant_id, channel, target)
);
CREATE TABLE IF NOT EXISTS idcl_notification_outbox (
  tenant_id uuid NOT NULL DEFAULT data.idcl_realm() REFERENCES data.idcl_realms(tenant_id),
  id VARCHAR(64) PRIMARY KEY,
  script_id VARCHAR(64) NOT NULL,
  run_id VARCHAR(64) NOT NULL,
  event_type VARCHAR(128) NOT NULL,
  channel VARCHAR(32) NOT NULL CHECK (channel IN ('email', 'webhook', 'sms')),
  profile VARCHAR(128) NOT NULL DEFAULT 'default',
  target VARCHAR(512) NOT NULL,
  subject VARCHAR(256),
  body TEXT NOT NULL,
  status VARCHAR(32) NOT NULL CHECK (status IN ('pending', 'delivering', 'sent', 'dead_letter')),
  attempt_count INT NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  next_attempt_at BIGINT NOT NULL,
  lease_until BIGINT,
  delivery_id VARCHAR(128),
  last_error VARCHAR(512),
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  delivered_at BIGINT,
  dead_lettered_at BIGINT
);
CREATE INDEX IF NOT EXISTS idx_idcl_notify_due
  ON idcl_notification_outbox (tenant_id, status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_idcl_notify_run
  ON idcl_notification_outbox (run_id, created_at);

-- 强制 owner 也受策略约束，使 SECURITY DEFINER 写接口不能越租户。
DO $$ DECLARE tbl text; BEGIN
  FOREACH tbl IN ARRAY ARRAY['idcl_scripts','idcl_event_bindings','idcl_audit_log','idcl_run_stats','idcl_notification_grants','idcl_notification_outbox'] LOOP
    EXECUTE format('ALTER TABLE data.%I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE data.%I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON data.%I', tbl);
    EXECUTE format('CREATE POLICY tenant_isolation ON data.%I USING (tenant_id=data.idcl_realm()) WITH CHECK (tenant_id=data.idcl_realm())', tbl);
  END LOOP;
END $$;

-- 仅初始化身份执行本文件；运行角色权限由 init.postgres.sh 在 owner 退出后显式授予。
REVOKE ALL ON SCHEMA api, data, audit FROM PUBLIC;
