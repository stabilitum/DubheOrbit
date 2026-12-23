WITH grants AS MATERIALIZED (
    SELECT DISTINCT r.code::text, r.name::text
    FROM data.iam_user_role_bindings b
    JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
    WHERE b.user_id=$1 AND r.status
)
SELECT t.code AS tenant_code,u.nickname,
    ARRAY(SELECT code FROM grants ORDER BY code,name) AS roles,
    ARRAY(SELECT name FROM grants ORDER BY code,name) AS role_names,
    ARRAY(SELECT DISTINCT feature_key::text FROM data.principal_role_features
          WHERE user_id=$1 ORDER BY 1) AS permissions,
    coalesce(g.id,'') AS primary_group_id,coalesce(g.name,'') AS primary_group_name
FROM data.iam_users u
JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
LEFT JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id)=(u.tenant_id,u.id) AND m.primary_group
LEFT JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(m.tenant_id,m.group_id) AND g.status
WHERE u.id=$1 AND u.status AND u.authz_version=$2
