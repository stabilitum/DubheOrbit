WITH filtered AS NOT MATERIALIZED (
  SELECT id, category, protocol, auth_type, name, description, username, created_at, updated_at
  FROM data.credential_metadata
  WHERE tenant_id = data.session_tenant()
    AND (category = 'account-template') = $1
    AND ($2::text IS NULL OR strpos(lower(name), lower($2)) > 0
         OR strpos(lower(username), lower($2)) > 0 OR strpos(lower(description), lower($2)) > 0)
    AND ($3::text IS NULL OR category = $3)
    AND ($4::text IS NULL OR protocol = $4)
), page AS (
  SELECT * FROM filtered ORDER BY updated_at DESC, name, id LIMIT $6 OFFSET $5
)
SELECT (SELECT count(*) FROM filtered) AS total,
       COALESCE(json_agg(page ORDER BY updated_at DESC, name, id), '[]'::json)::text AS items
FROM page
