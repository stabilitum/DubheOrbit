-- 复用可见角色视图的权限判断，统计范围与其详情列保持一致。
WITH roles AS MATERIALIZED (
    SELECT id,name,code,description,group_id,group_name,status,editable,deletable,
           assignable,system_builtin,can_read_detail,package_id,data_scope
    FROM data.visible_role_directory
), features AS MATERIALIZED (
    SELECT f.role_id,f.feature_key,r.package_id FROM roles r
    JOIN data.iam_role_feature_grants f ON f.role_id=r.id
), counts AS (
    SELECT role_id,count(*) AS total FROM features GROUP BY role_id
), apis AS (
    SELECT e.role_id,count(DISTINCT e.api_code) AS total
    FROM features f JOIN data.tenant_package_features p USING(package_id,feature_key)
    JOIN data.iam_feature_api_links l USING(feature_key)
    JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(f.role_id,l.api_code)
    GROUP BY e.role_id
), members AS (
    SELECT b.role_id,count(DISTINCT b.user_id) AS total FROM roles r
    JOIN data.iam_user_role_bindings b ON b.role_id=r.id
    JOIN data.department_read_scopes d ON (d.tenant_id,d.id)=(b.tenant_id,b.group_id)
    WHERE d.api_code='GET:/api/v1/usage/roles' GROUP BY b.role_id
)
SELECT r.id,r.name,r.code,r.description,r.group_id,r.group_name,r.status,r.editable,r.deletable,
       r.assignable,r.system_builtin,r.can_read_detail,r.data_scope,coalesce(c.total,0) AS feature_count,
       coalesce(a.total,0) AS api_count,coalesce(m.total,0) AS user_count
FROM roles r LEFT JOIN counts c ON c.role_id=r.id LEFT JOIN apis a ON a.role_id=r.id
LEFT JOIN members m ON m.role_id=r.id ORDER BY r.system_builtin DESC,r.name,r.id
