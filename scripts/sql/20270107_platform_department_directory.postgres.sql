-- 此目录只提供组织结构；无需切换到客户身份，也不授予成员列表或任何写权限。
CREATE VIEW data.platform_department_directory WITH (security_invoker=true,security_barrier=true) AS
SELECT g.tenant_id,g.id,g.name,g.code,g.parent_id,parent.name AS parent_name,g.path,g.depth,
    g.sort_order,g.status,g.remark,g.system_builtin,false AS editable,false AS deletable,
    (SELECT count(*) FROM data.iam_user_group_members m WHERE (m.tenant_id,m.group_id)=(g.tenant_id,g.id)) AS member_count,
    (SELECT count(*) FROM data.iam_roles r WHERE (r.tenant_id,r.group_id)=(g.tenant_id,g.id)) AS role_count,
    (g.status AND NOT g.hidden AND EXISTS (SELECT FROM data.tenants t WHERE t.id=g.tenant_id AND t.enabled)) AS can_create_child
FROM data.iam_user_groups g LEFT JOIN data.iam_user_groups parent ON (parent.tenant_id,parent.id)=(g.tenant_id,g.parent_id)
WHERE data.session_tenant() IS NULL AND EXISTS (SELECT FROM data.platform_administrators pa
    WHERE pa.id=nullif(current_setting('adms.actor_id',true),''));
