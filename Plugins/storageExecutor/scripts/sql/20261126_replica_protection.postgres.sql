-- 已登记的远端保留原地址；新建目标单独划分目录，避免两套目标配置共享删除范围。
ALTER TABLE data.storage_targets ADD COLUMN IF NOT EXISTS scoped_directory BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE data.storage_replicas ADD COLUMN IF NOT EXISTS format_requested BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE data.storage_targets DROP CONSTRAINT IF EXISTS storage_targets_kind_check,
  DROP CONSTRAINT IF EXISTS storage_targets_check;
ALTER TABLE data.storage_targets ADD CONSTRAINT storage_targets_kind_check CHECK (kind IN ('LOCAL','S3','SFTP','WEBDAV','BACKUP_NODE')),
  ADD CONSTRAINT storage_targets_check CHECK ((kind='LOCAL' AND endpoint IS NULL AND credential_ref IS NULL)
    OR (kind='BACKUP_NODE' AND endpoint IS NOT NULL AND credential_ref IS NULL AND NOT enabled)
    OR (kind NOT IN ('LOCAL','BACKUP_NODE') AND endpoint IS NOT NULL AND credential_ref IS NOT NULL));
UPDATE data.storage_targets SET enabled=TRUE WHERE kind='LOCAL' AND NOT enabled;
UPDATE data.storage_policy_targets s SET required=TRUE FROM data.storage_targets t WHERE s.target_name=t.name AND t.kind='LOCAL' AND NOT s.required;
INSERT INTO data.storage_policy_targets(policy_name,target_name,required,priority)
  SELECT name,'local-encrypted',TRUE,0 FROM data.storage_policies ON CONFLICT DO NOTHING;
CREATE UNIQUE INDEX IF NOT EXISTS storage_backup_library_unique ON data.storage_targets(endpoint,base_path) WHERE kind='BACKUP_NODE';
INSERT INTO audit.schema_migrations(filename,applied_at) VALUES ('20261126_replica_protection.postgres.sql',(extract(epoch FROM clock_timestamp())*1000)::bigint) ON CONFLICT DO NOTHING;
