WITH choices AS (
 SELECT DISTINCT g.id,g.name,'group' AS kind,d.parent_id AS "parentId",NULL::text AS scope,NULL::text AS "groupName",false AS builtin
 FROM data.user_creation_groups g JOIN data.iam_user_groups d USING(tenant_id,id)
 WHERE $1='group' AND ($2::text IS NULL OR g.id=$2)
 UNION ALL SELECT r.id,r.name,'role',NULL,
 CASE WHEN a.tenant_role_key IN ('tenant.owner','tenant.admin','tenant.auditor') THEN 'TENANT'
 WHEN a.tenant_role_key='dept.manager' THEN 'DEPT_SUBTREE'
 WHEN a.tenant_role_key='tenant.member' THEN 'SELF'
 WHEN a.data_scope=1 THEN 'TENANT' WHEN a.data_scope=2 THEN 'DEPT_SUBTREE' ELSE 'DEPT' END,
 d.name,a.system_builtin
 FROM data.user_creation_roles r JOIN data.iam_roles a USING(tenant_id,id)
 JOIN data.iam_user_groups d ON d.tenant_id=r.tenant_id AND d.id=CASE WHEN a.tenant_role_key IS NULL THEN a.group_id ELSE r.group_id END
 WHERE $1='role' AND r.group_id=$2
), items AS (SELECT * FROM choices WHERE strpos(lower(name),lower($3))>0 ORDER BY name,id LIMIT 41 OFFSET $4)
SELECT jsonb_build_object('list',coalesce((SELECT jsonb_agg(to_jsonb(i) ORDER BY name,id) FROM
 (SELECT * FROM items ORDER BY name,id LIMIT 40) i),'[]'::jsonb),'more',(SELECT count(*)>40 FROM items))
