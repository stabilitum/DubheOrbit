-- Durable delivery state for the SNMP action outbox. PostgreSQL dialect; idempotent for explicit
-- upgrades. Development deployments always create a new database from schema.postgres.sql.

BEGIN;

ALTER TABLE snmp_action_dispatch ADD COLUMN IF NOT EXISTS profile VARCHAR(64) NOT NULL DEFAULT 'default';
ALTER TABLE snmp_action_dispatch ADD COLUMN IF NOT EXISTS subject VARCHAR(256) NULL;
ALTER TABLE snmp_action_dispatch ADD COLUMN IF NOT EXISTS body TEXT NULL;
ALTER TABLE snmp_action_dispatch ADD COLUMN IF NOT EXISTS attempt_count INT NOT NULL DEFAULT 0;
ALTER TABLE snmp_action_dispatch ADD COLUMN IF NOT EXISTS max_attempts INT NOT NULL DEFAULT 8;
ALTER TABLE snmp_action_dispatch ADD COLUMN IF NOT EXISTS next_attempt_at BIGINT NULL;
ALTER TABLE snmp_action_dispatch ADD COLUMN IF NOT EXISTS lease_until BIGINT NULL;
ALTER TABLE snmp_action_dispatch ADD COLUMN IF NOT EXISTS delivery_id VARCHAR(192) NULL;
ALTER TABLE snmp_action_dispatch ADD COLUMN IF NOT EXISTS sent_at BIGINT NULL;
ALTER TABLE snmp_action_dispatch ADD COLUMN IF NOT EXISTS dead_lettered_at BIGINT NULL;

UPDATE snmp_action_dispatch SET next_attempt_at = created_at
WHERE status = 'pending' AND next_attempt_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_snmp_action_dispatch_due
  ON snmp_action_dispatch (status, next_attempt_at, created_at);

COMMIT;
