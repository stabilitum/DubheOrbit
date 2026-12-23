-- 头像共享 namespace 与 retention 完成时快照（幂等），历史对象不补设删除期限。
ALTER TABLE data.storage_objects
  ADD COLUMN IF NOT EXISTS retention_expires_at_ms BIGINT;

INSERT INTO data.storage_namespaces (name, created_at_ms)
VALUES ('avatar', 0)
ON CONFLICT (name) DO NOTHING;

INSERT INTO data.storage_policies (name, namespace, retention_days, max_retries, retry_base_seconds, created_at_ms)
VALUES ('avatar-default', 'avatar', NULL, 8, 30, 0)
ON CONFLICT (name) DO UPDATE SET namespace = EXCLUDED.namespace;

INSERT INTO data.storage_policy_targets (policy_name, target_name, required, priority)
SELECT 'avatar-default', name, TRUE, 0
FROM data.storage_targets
WHERE name = 'local-encrypted'
ON CONFLICT (policy_name, target_name) DO NOTHING;

INSERT INTO audit.schema_migrations (filename, applied_at)
VALUES ('20261103_storage_avatar_retention.postgres.sql',
  (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT)
ON CONFLICT (filename) DO NOTHING;
