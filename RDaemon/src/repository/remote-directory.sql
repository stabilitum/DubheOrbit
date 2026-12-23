WITH page AS (
  SELECT tenant_id,id,name,group_name,array_agg(protocol ORDER BY position,protocol) AS protocols
  FROM (SELECT * FROM data.remote_directory_methods UNION ALL SELECT * FROM data.database_workspace_methods) methods
  WHERE ($1::text='' OR strpos(lower(name),lower($1))>0 OR strpos(lower(group_name),lower($1))>0)
    AND id>$2 AND ($3::text='' OR id=$3)
  GROUP BY tenant_id,id,name,group_name ORDER BY id LIMIT 51
), visible AS (
  SELECT p.id,p.name,p.group_name AS "groupName",d.group_id AS "groupId",p.protocols,
         CASE WHEN d.protocol=ANY(p.protocols) THEN d.protocol ELSE p.protocols[1] END AS "preferredProtocol"
    FROM page p JOIN data.devices d ON (d.tenant_id,d.id)=(p.tenant_id,p.id) ORDER BY p.id LIMIT 50
)
SELECT jsonb_build_object('items',coalesce((SELECT jsonb_agg(to_jsonb(v) ORDER BY id) FROM visible v),'[]'),
 'nextCursor',CASE WHEN (SELECT count(*) FROM page)>50 THEN (SELECT max(id) FROM visible) END)
