WITH memberships AS MATERIALIZED (
    SELECT tenant_id,id,username,status,group_id,primary_group,can_read_detail
    FROM data.visible_user_memberships
    WHERE ($1::text='' OR strpos(lower(username),lower($1))>0)
      AND ($2::boolean IS NULL OR status=$2)
), visible AS MATERIALIZED (
    SELECT DISTINCT tenant_id,id,username,status
    FROM memberships
    WHERE $3::text IS NULL OR group_id=$3
), ids AS MATERIALIZED (
    SELECT tenant_id,id,username,status FROM visible ORDER BY username,id LIMIT $4 OFFSET $5
), selected AS MATERIALIZED (
    SELECT i.id,i.username,i.status,
           array_agg(g.name ORDER BY m.primary_group DESC,g.name,m.group_id) AS groups,
           bool_or(m.can_read_detail) AS "canReadDetail"
    FROM ids i JOIN memberships m USING(tenant_id,id)
    JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(m.tenant_id,m.group_id)
    WHERE $3::text IS NULL OR m.group_id=$3
    GROUP BY i.id,i.username,i.status
), actions AS MATERIALIZED (
    SELECT e.tenant_id,e.id,
        bool_or(e.api_code='PATCH:/api/v1/usage/users/{id}/properties') AS editable,
        bool_or(e.api_code='DELETE:/api/v1/usage/users/{id}') AS can_delete,
        bool_or(e.api_code='POST:/api/v1/usage/users/{id}/reset-password') AS can_reset
    FROM data.editable_department_users e JOIN selected s ON s.id=e.id
    GROUP BY e.tenant_id,e.id
), page_bindings AS MATERIALIZED (
    SELECT b.tenant_id,b.user_id,b.group_id,b.role_id
    FROM data.iam_user_role_bindings b JOIN selected s ON s.id=b.user_id AND s."canReadDetail"
    WHERE b.tenant_id=data.session_tenant()
), allowed AS MATERIALIZED (
    SELECT a.tenant_id,a.id,a.group_id FROM data.user_creation_roles a
    JOIN (SELECT DISTINCT tenant_id,role_id,group_id FROM page_bindings) b
      ON (a.tenant_id,a.id,a.group_id)=(b.tenant_id,b.role_id,b.group_id)
),
role_names AS MATERIALIZED (
    SELECT b.user_id,array_agg(DISTINCT r.name ORDER BY r.name) FILTER(WHERE r.can_read_detail) AS names,
        bool_and(a.id IS NOT NULL) AS assignable
    FROM page_bindings b
    LEFT JOIN data.visible_role_directory r ON r.id=b.role_id
    LEFT JOIN allowed a ON (a.tenant_id,a.id,a.group_id)=(b.tenant_id,b.role_id,b.group_id)
    GROUP BY b.user_id
), page AS (
    SELECT v.*,CASE WHEN v."canReadDetail" THEN u.default_scope END AS "defaultScope",
        CASE WHEN v."canReadDetail" THEN u.nickname END AS nickname,
        NULL::text AS email,NULL::text AS phone,
        CASE WHEN v."canReadDetail" THEN u.created_at END AS "createdAt",
        CASE WHEN v."canReadDetail" THEN u.updated_at END AS "updatedAt",
        coalesce(n.names,ARRAY[]::varchar[]) AS "roleNames",
        coalesce(a.editable,false) AS editable,
        coalesce(a.can_delete,false) AS "canDelete",
        coalesce(a.can_reset,false) AS "canResetPassword",
        m.group_id AS "groupId",(g.id IS NOT NULL AND coalesce(n.assignable,true)) AS "canAssignRoles"
    FROM selected v JOIN data.iam_users u ON u.id=v.id
    LEFT JOIN role_names n ON n.user_id=u.id
    LEFT JOIN memberships m ON (m.tenant_id,m.id)=(u.tenant_id,v.id) AND m.primary_group AND m.can_read_detail
    LEFT JOIN data.user_creation_groups g ON (g.tenant_id,g.id)=(m.tenant_id,m.group_id)
    LEFT JOIN actions a ON (a.tenant_id,a.id)=(u.tenant_id,u.id)
)
SELECT jsonb_build_object('total',(SELECT count(*) FROM visible),
    'list',coalesce((SELECT jsonb_agg(to_jsonb(page) ORDER BY username,id) FROM page),'[]'::jsonb))
