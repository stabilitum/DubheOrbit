-- OID 库元数据扩展。保留 oids_json 作为旧版本兼容字段。
ALTER TABLE data.snmp_oid_library
  ADD COLUMN IF NOT EXISTS metadata_json JSONB NOT NULL DEFAULT '[]'::JSONB,
  ADD COLUMN IF NOT EXISTS metadata_version VARCHAR(16) NOT NULL DEFAULT '1',
  ADD COLUMN IF NOT EXISTS source_format VARCHAR(16) NOT NULL DEFAULT 'text',
  ADD COLUMN IF NOT EXISTS source_fingerprint VARCHAR(128) NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS warnings_json JSONB NOT NULL DEFAULT '[]'::JSONB;

UPDATE data.snmp_oid_library
SET metadata_json = COALESCE(metadata_json, '[]'::JSONB),
    metadata_version = COALESCE(NULLIF(metadata_version, ''), '1'),
    source_format = COALESCE(NULLIF(source_format, ''), 'text'),
    source_fingerprint = COALESCE(source_fingerprint, ''),
    warnings_json = COALESCE(warnings_json, '[]'::JSONB)
WHERE metadata_json IS NULL OR metadata_version IS NULL OR source_format IS NULL OR source_fingerprint IS NULL OR warnings_json IS NULL;
