WITH matching AS (
    SELECT t.code, t.name, t.enabled, t.is_system AS "isSystem", t.session_epoch::text AS "sessionEpoch", p.name AS "packageName", p.id AS "packageId"
    FROM data.tenants t JOIN data.tenant_packages p ON p.id = t.package_id
    WHERE ($4::boolean IS NULL OR t.enabled = $4)
      AND (strpos(lower(t.name), lower($1::text)) > 0 OR strpos(lower(t.code COLLATE "C"), lower($1 COLLATE "C")) > 0)
), page AS (
    SELECT * FROM matching ORDER BY code LIMIT $2 OFFSET $3
)
SELECT jsonb_build_object('total', (SELECT count(*) FROM matching),
    'list', COALESCE((SELECT jsonb_agg(to_jsonb(page) ORDER BY code) FROM page), '[]'::jsonb))
