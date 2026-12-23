-- SNMP alert action rules (P5). PostgreSQL dialect; idempotent so it can be re-run against an
-- already-migrated database. Stores operator-authored DSL rules that map matched alerts to actions
-- (email/webhook/sms/escalate/silence). `rule_text` is the plain-text DSL source, validated by the
-- RDaemon DSL engine on save; the daemon parses it at load time. Mirrors schema.postgres.sql.

BEGIN;

CREATE TABLE IF NOT EXISTS snmp_action_rules (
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
CREATE INDEX IF NOT EXISTS idx_snmp_action_rules_enabled ON snmp_action_rules (enabled);
CREATE INDEX IF NOT EXISTS idx_snmp_action_rules_priority ON snmp_action_rules (priority);

COMMIT;
