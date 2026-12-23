WITH filtered AS NOT MATERIALIZED (
  SELECT id,event_time,level,source_type,source_name,event_type,content,username,ip,related_resource,
         device_id,device_name,profile_id,oid_name,oid,formatted_value,repeat_count,first_seen_at,last_seen_at,
         status,detail_text,raw_payload_json,raw_oid_json FROM data.visible_device_alerts
  WHERE ($1::text IS NULL OR level=$1) AND ($2::text IS NULL OR event_type=$2)
    AND ($3::text IS NULL OR strpos(content,$3)>0 OR strpos(source_name,$3)>0 OR strpos(device_name,$3)>0)
    AND ($4::bigint IS NULL OR event_time >= $4) AND ($5::bigint IS NULL OR event_time <= $5)
), page AS (SELECT * FROM filtered ORDER BY event_time DESC,id DESC LIMIT $6 OFFSET $7)
SELECT (SELECT count(*) FROM filtered) AS total,
       coalesce(json_agg(page ORDER BY event_time DESC,id DESC),'[]'::json)::text AS items FROM page
