WITH filtered AS NOT MATERIALIZED (
    SELECT r.run_id AS "runId", r.script_id AS "scriptId", coalesce(s.name,r.script_id) AS name,
           r.event_type AS event,r.started_at AS "startedAt",r.finished_at AS "finishedAt",r.status
    FROM data.idcl_run_stats r
    LEFT JOIN data.idcl_scripts s ON (s.tenant_id,s.id)=(r.tenant_id,r.script_id)
    WHERE ($1::text IS NULL OR r.script_id=$1)
      AND ($2::text IS NULL OR strpos(lower(coalesce(s.name,r.script_id)),lower($2))>0)
      AND ($3::text IS NULL OR r.status=$3)
      AND ($4::bigint IS NULL OR r.started_at >= $4) AND ($5::bigint IS NULL OR r.started_at <= $5)
), page AS (
    SELECT * FROM filtered ORDER BY "startedAt" DESC,"runId" DESC LIMIT $6 OFFSET $7
)
SELECT json_build_object('total',(SELECT count(*) FROM filtered),'list',
    coalesce((SELECT json_agg(p ORDER BY "startedAt" DESC,"runId" DESC) FROM page p),'[]'::json))::text
