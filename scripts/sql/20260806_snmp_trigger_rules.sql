-- SNMP trigger rules + edge-triggered alerter state (P4). PostgreSQL dialect; idempotent so it can
-- be re-run against an already-migrated database. Adds the alert *producer* backing tables: rules
-- (operator/threshold, authored by operators — no thresholds seeded) and per-(rule,item) state used
-- to fire alerts only on OK->PROBLEM transitions. Mirrors the definitions in schema.postgres.sql.

BEGIN;

CREATE TABLE IF NOT EXISTS snmp_trigger_rules (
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
CREATE INDEX IF NOT EXISTS idx_snmp_trigger_rules_enabled ON snmp_trigger_rules (enabled);
CREATE INDEX IF NOT EXISTS idx_snmp_trigger_rules_scope ON snmp_trigger_rules (device_id, item_id);

CREATE TABLE IF NOT EXISTS snmp_trigger_state (
  rule_id VARCHAR(64) NOT NULL,
  item_id VARCHAR(64) NOT NULL,
  state VARCHAR(16) NOT NULL DEFAULT 'ok',
  last_value TEXT NULL,
  last_checked_at BIGINT NULL,
  changed_at BIGINT NOT NULL,
  alert_id VARCHAR(64) NULL,
  PRIMARY KEY (rule_id, item_id)
);
CREATE INDEX IF NOT EXISTS idx_snmp_trigger_state_alert ON snmp_trigger_state (alert_id);

COMMIT;
