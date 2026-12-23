-- multi-protocol device connection migration
-- Align existing remote-debug databases with SSH/RDP/VNC/Telnet device connection logic.

START TRANSACTION;

ALTER TABLE device_credentials
  MODIFY COLUMN protocol VARCHAR(64) NOT NULL,
  MODIFY COLUMN auth_type VARCHAR(64) NOT NULL,
  MODIFY COLUMN type VARCHAR(64) NOT NULL,
  MODIFY COLUMN encrypted_password TEXT NULL,
  MODIFY COLUMN encrypted_private_key MEDIUMTEXT NULL;

SET @rdp_validate_certificate_missing = (
  SELECT IF(COUNT(*) = 0, 'ALTER TABLE devices ADD COLUMN rdp_validate_certificate TINYINT(1) NULL DEFAULT 0', 'SELECT 1')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'devices'
    AND COLUMN_NAME = 'rdp_validate_certificate'
);
PREPARE stmt FROM @rdp_validate_certificate_missing;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

ALTER TABLE devices
  MODIFY COLUMN ssh_port INT NULL,
  MODIFY COLUMN ssh_username VARCHAR(255) NULL,
  MODIFY COLUMN credential_id VARCHAR(64) NULL,
  MODIFY COLUMN auth_type VARCHAR(64) NULL,
  MODIFY COLUMN protocol VARCHAR(64) NULL,
  MODIFY COLUMN capabilities_json VARCHAR(2000) NULL,
  MODIFY COLUMN address VARCHAR(255) NULL,
  MODIFY COLUMN address_type VARCHAR(32) NULL;

UPDATE devices
SET
  protocol = CASE
    WHEN protocol IS NULL OR protocol = '' THEN 'ssh'
    ELSE LOWER(protocol)
  END,
  ssh_port = CASE
    WHEN ssh_port IS NULL OR ssh_port <= 0 THEN
      CASE LOWER(COALESCE(NULLIF(protocol, ''), 'ssh'))
        WHEN 'rdp' THEN 3389
        WHEN 'vnc' THEN 5900
        WHEN 'telnet' THEN 23
        ELSE 22
      END
    ELSE ssh_port
  END,
  auth_type = CASE
    WHEN auth_type IS NULL OR auth_type = '' THEN 'password'
    ELSE auth_type
  END,
  address = CASE
    WHEN address IS NULL OR address = '' THEN ip
    ELSE address
  END,
  address_type = CASE
    WHEN address_type IS NULL OR address_type = '' THEN 'direct'
    ELSE address_type
  END,
  rdp_validate_certificate = CASE
    WHEN LOWER(COALESCE(NULLIF(protocol, ''), 'ssh')) = 'rdp' AND rdp_validate_certificate IS NULL THEN 0
    ELSE rdp_validate_certificate
  END,
  capabilities_json = CASE
    WHEN capabilities_json IS NULL OR capabilities_json = '' THEN
      CASE LOWER(COALESCE(NULLIF(protocol, ''), 'ssh'))
        WHEN 'rdp' THEN 'desktop'
        WHEN 'vnc' THEN 'desktop'
        WHEN 'telnet' THEN 'terminal'
        ELSE 'terminal,file-sftp'
      END
    ELSE capabilities_json
  END;

UPDATE device_credentials
SET
  protocol = CASE
    WHEN protocol IS NULL OR protocol = '' THEN 'ssh'
    ELSE LOWER(protocol)
  END,
  auth_type = CASE
    WHEN auth_type IS NULL OR auth_type = '' THEN
      CASE LOWER(COALESCE(NULLIF(protocol, ''), 'ssh'))
        WHEN 'telnet' THEN 'telnet_password'
        ELSE 'password'
      END
    ELSE auth_type
  END,
  type = CASE
    WHEN type IS NULL OR type = '' THEN
      CASE LOWER(COALESCE(NULLIF(protocol, ''), 'ssh'))
        WHEN 'telnet' THEN 'telnet_password'
        ELSE 'password'
      END
    ELSE type
  END;

SET @idx_devices_protocol_missing = (
  SELECT IF(COUNT(*) = 0, 'CREATE INDEX idx_devices_protocol ON devices (protocol)', 'SELECT 1')
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'devices'
    AND INDEX_NAME = 'idx_devices_protocol'
);
PREPARE stmt FROM @idx_devices_protocol_missing;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @idx_devices_auth_type_missing = (
  SELECT IF(COUNT(*) = 0, 'CREATE INDEX idx_devices_auth_type ON devices (auth_type)', 'SELECT 1')
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'devices'
    AND INDEX_NAME = 'idx_devices_auth_type'
);
PREPARE stmt FROM @idx_devices_auth_type_missing;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

COMMIT;