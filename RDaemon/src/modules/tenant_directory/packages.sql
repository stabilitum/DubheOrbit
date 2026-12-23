WITH matching AS (
    SELECT t.id, t.code, t.name
    FROM data.tenant_packages t
    WHERE strpos(lower(t.name), lower($1::text)) > 0 OR strpos(t.code, lower($1)) > 0
), page AS (
    SELECT * FROM matching ORDER BY code LIMIT $2 OFFSET $3
)
SELECT jsonb_build_object('total', (SELECT count(*) FROM matching),
    'list', COALESCE((SELECT jsonb_agg(to_jsonb(page) ORDER BY code) FROM page), '[]'::jsonb))
