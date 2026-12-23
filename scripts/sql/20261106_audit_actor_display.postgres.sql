-- 展示名与稳定 actor_id 分开保存，避免把用户名当用户 ID 或丢弃传入用户名。
ALTER TABLE audit.audit_event ADD COLUMN IF NOT EXISTS actor_name VARCHAR(128) NULL;

CREATE OR REPLACE VIEW data.audit_logs AS
SELECT
  event.event_id::text AS id,
  COALESCE(event.level, 'INFO') AS level,
  COALESCE(NULLIF(event.source, ''), 'backend')::VARCHAR AS source,
  COALESCE(NULLIF(NULLIF(event.source_name, ''), '-'),
    NULLIF(event.source, ''), '后端服务')::VARCHAR AS source_name,
  event.action AS event_type,
  COALESCE(event.summary, event.action) AS summary,
  COALESCE(NULLIF(event.actor_name, ''), actor.username, NULLIF(event.actor_id,''), CASE WHEN event.detail->>'actorType'='system' THEN 'System' END)::VARCHAR AS username,
  event.ip,
  event.detail::text AS detail,
  event.created_at_ms AS timestamp,
  event.fingerprint,
  event.related_resource
FROM audit.audit_event AS event
LEFT JOIN data.iam_users AS actor ON actor.id = event.actor_id
UNION ALL
SELECT
  id, level, source, source_name, event_type, summary,
  username, ip, detail, timestamp, fingerprint, related_resource
FROM data.audit_logs_legacy;
