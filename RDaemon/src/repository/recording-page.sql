WITH filtered AS NOT MATERIALIZED (
  SELECT r.recording_id, r.session_id, r.device_id, r.protocol, r.state, r.created_at,
         r.started_at, r.finished_at, r.failure_reason, COALESCE(u.username, r.user_id) AS username,
         COALESCE(d.name, r.device_id) AS device_name, COALESCE(d.address, d.ip, '') AS device_address
  FROM data.actor_recordings r
  LEFT JOIN data.iam_users u ON (u.tenant_id,u.id)=(r.tenant_id,r.user_id)
  LEFT JOIN data.devices d ON (d.tenant_id,d.id)=(r.tenant_id,r.device_id)
  WHERE r.user_id=$1
    AND EXISTS (SELECT FROM data.principal_effective_apis a WHERE a.user_id=r.user_id AND a.api_code='GET:/api/v1/remote/recordings')
    AND r.started_at IS NOT NULL AND r.failure_reason IS DISTINCT FROM 'no_renderable_content'
    AND (r.finished_at IS NULL OR r.finished_at-r.started_at >= 1000)
    AND ($3='' OR strpos(lower(concat_ws(' ',u.username,d.name,d.address,d.ip,r.device_id,r.protocol)),lower($3))>0)
    AND ($4::bigint IS NULL OR r.started_at >= $4) AND ($5::bigint IS NULL OR r.started_at <= $5)
), page AS (
  SELECT * FROM filtered ORDER BY created_at DESC,recording_id LIMIT $2 OFFSET $6
)
SELECT (SELECT count(*) FROM filtered) AS total,
       COALESCE(jsonb_agg(to_jsonb(page) ORDER BY created_at DESC,recording_id),'[]'::jsonb)::text AS items FROM page
