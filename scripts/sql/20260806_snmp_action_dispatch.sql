-- SNMP alert action dispatch log / notification outbox (P5). PostgreSQL dialect; idempotent so it
-- can be re-run against an already-migrated database. Records every action fired for an alert by the
-- DSL action engine: email/webhook/sms are persisted as `pending` outbox entries (delivery adapters
-- land in a later MR), silence as `silenced`, escalate as `scheduled` until its escalator promotes
-- it. No foreign keys, consistent with the rest of the schema. Mirrors schema.postgres.sql.

BEGIN;

CREATE TABLE IF NOT EXISTS snmp_action_dispatch (
  id VARCHAR(64) NOT NULL,
  alert_id VARCHAR(64) NOT NULL,
  rule_id VARCHAR(64) NOT NULL,
  rule_name VARCHAR(255) NOT NULL,
  action_kind VARCHAR(16) NOT NULL,
  target VARCHAR(512) NULL,
  status VARCHAR(16) NOT NULL,
  detail VARCHAR(1000) NULL,
  scheduled_at BIGINT NULL,
  expires_at BIGINT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS idx_snmp_action_dispatch_alert ON snmp_action_dispatch (alert_id);
CREATE INDEX IF NOT EXISTS idx_snmp_action_dispatch_status ON snmp_action_dispatch (status);
CREATE INDEX IF NOT EXISTS idx_snmp_action_dispatch_scheduled ON snmp_action_dispatch (scheduled_at);

COMMIT;
