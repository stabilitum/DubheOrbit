-- device_credentials migration: align database schema with code
-- Goal:
-- 1. Stop Hibernate from attempting unsafe varchar(12000) DDL
-- 2. Store large encrypted payloads in LOB columns instead of large VARCHAR
-- 3. Keep application on ddl-auto=validate

START TRANSACTION;

ALTER TABLE device_credentials
  MODIFY COLUMN encrypted_password TEXT NULL,
  MODIFY COLUMN encrypted_private_key MEDIUMTEXT NULL;

COMMIT;

-- If the ALTER above fails because the table already drifted further, inspect current DDL:
-- SHOW CREATE TABLE device_credentials;
--
-- Then convert any suspicious oversized VARCHAR columns to TEXT/BLOB manually.
-- Recommended inspection query for current table columns:
-- SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE
-- FROM information_schema.COLUMNS
-- WHERE TABLE_SCHEMA = DATABASE()
--   AND TABLE_NAME = 'device_credentials'
-- ORDER BY ORDINAL_POSITION;
