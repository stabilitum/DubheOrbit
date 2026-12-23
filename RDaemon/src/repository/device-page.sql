WITH filtered AS MATERIALIZED (
  SELECT d.id, d.name, projected.status, projected.reason
  FROM devices d
  JOIN data.readable_device_ids allowed ON (allowed.tenant_id,allowed.device_id)=(d.tenant_id,d.id)
  CROSS JOIN LATERAL (
    SELECT d.status_source IN ('tcp', 'http', 'arp', 'udp', 'syn') AND NOT (
      COALESCE(($5::text::jsonb ->> d.status_source)::boolean, FALSE)
      AND COALESCE((d.probe_config::jsonb ->> d.status_source)::boolean, FALSE)
    ) AS disabled, d.status_checked_at IS NULL OR d.status_checked_at < $6 AS stale
  ) observation
  CROSS JOIN LATERAL (
    SELECT CASE WHEN disabled OR stale THEN 'unknown' ELSE d.status END AS status,
           CASE WHEN disabled THEN 'policy_disabled' WHEN stale THEN 'observation_stale' ELSE d.status_reason END AS reason
  ) projected
  WHERE d.ownership_state <> 'ARCHIVED'
    AND ($1 = '' OR strpos(lower(concat_ws(' ', d.name, d.ip, d.description, d.type,
             COALESCE(NULLIF(d.node_location, ''), d.node_name))), lower($1)) > 0)
    AND ($2 = '' OR strpos(lower(COALESCE(NULLIF(d.node_location, ''), d.node_name)), lower($2)) > 0)
    AND ($3 = '' OR d.type = $3)
    AND ($4 = '' OR projected.status = $4)
), page AS (
  SELECT * FROM filtered ORDER BY name, id LIMIT $8 OFFSET $7
), items AS (
  SELECT d.tenant_id, d.object_uuid, coalesce(v.revision,0) AS layout_revision,
         d.id, d.name, d.type, p.status, d.probe_config, d.status_source, p.reason AS status_reason,
         d.status_checked_at, d.ip, d.ssh_port, d.ssh_username, d.credential_id, d.auth_type,
         d.protocol, d.rdp_validate_certificate, d.ssh_host_key_fingerprint, d.ssh_host_key_line,
         d.capabilities_json, d.last_seen_at, d.description, d.address, d.group_id, d.group_name, d.department_id, d.ownership_version, d.owner_id, d.node_id, d.node_name, d.node_location
  FROM page p JOIN devices d USING (id)
  LEFT JOIN data.device_layout_versions v ON (v.tenant_id,v.device_id)=(d.tenant_id,d.id)
)
SELECT (SELECT count(*) FROM filtered) AS total, COALESCE(json_agg(items ORDER BY name, id), '[]'::json)::text AS items
FROM items
