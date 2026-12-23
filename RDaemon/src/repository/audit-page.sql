WITH filtered AS NOT MATERIALIZED (
  SELECT id, level, source, source_name, event_type, summary, username, ip, detail,
         timestamp, fingerprint, related_resource
  FROM data.audit_logs
  WHERE ($1::text IS NULL OR level = $1)
    AND ($2::text IS NULL OR source = $2)
    AND ($3::text IS NULL OR event_type = $3)
    AND ($4::text IS NULL OR strpos(summary, $4) > 0 OR strpos(username, $4) > 0 OR strpos(detail, $4) > 0)
    AND ($5::bigint IS NULL OR timestamp >= $5)
    AND ($6::bigint IS NULL OR timestamp <= $6)
), page AS (
  SELECT * FROM filtered ORDER BY timestamp DESC, id DESC LIMIT $7 OFFSET $8
)
SELECT (SELECT count(*) FROM filtered) AS total,
       COALESCE(json_agg(page ORDER BY timestamp DESC, id DESC), '[]'::json)::text AS items
FROM page
