WITH filtered AS NOT MATERIALIZED (
    SELECT b.id::text AS "bindingId", s.id AS "scriptId", s.name, b.event_type AS event,
           CASE WHEN s.enabled AND b.enabled THEN b.next_run_at END AS "nextRunAt", b.handler_function AS handler, b.enabled AS "bindingEnabled", s.enabled AS "scriptEnabled"
    FROM data.idcl_event_bindings b
    JOIN data.idcl_scripts s ON (s.tenant_id,s.id)=(b.tenant_id,b.script_id)
    WHERE ($1::text IS NULL OR strpos(lower(s.name),lower($1))>0)
      AND ($2::text IS NULL OR b.event_type=$2)
      AND ($3::boolean IS NULL OR (s.enabled AND b.enabled)=$3)
), page AS (
    SELECT * FROM filtered ORDER BY name,"scriptId",event,handler LIMIT $4 OFFSET $5
)
SELECT json_build_object('total',(SELECT count(*) FROM filtered),'list',
    coalesce((SELECT json_agg(p ORDER BY name,"scriptId",event,handler) FROM page p),'[]'::json))::text
