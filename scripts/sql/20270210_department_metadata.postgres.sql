-- 旧部门若无创建人记录则保留空值；新部门在插入时记录经验证的操作者名称。
ALTER TABLE data.iam_user_groups ADD COLUMN created_by_username text;
CREATE FUNCTION data.capture_department_creator() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    SELECT u.username INTO NEW.created_by_username FROM data.iam_users u
      WHERE u.id=nullif(current_setting('adms.actor_id',true),'') AND u.status
      AND (u.tenant_id=NEW.tenant_id OR EXISTS (SELECT FROM data.platform_administrators a WHERE a.id=u.id));
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION data.capture_department_creator() FROM PUBLIC;
CREATE TRIGGER department_creator BEFORE INSERT ON data.iam_user_groups FOR EACH ROW
    EXECUTE FUNCTION data.capture_department_creator();

-- 停用节点仍可由获授权的直属上级恢复；不会透过停用节点向下传播写权限。
CREATE OR REPLACE VIEW data.visible_departments WITH (security_invoker = true, security_barrier = true) AS
WITH RECURSIVE visible AS (
    SELECT tenant_id,id,bool_or(api_code='GET:/api/v1/usage/user-groups/{id}') AS can_read_detail,
        bool_or(api_code='GET:/api/v1/usage/user-groups/{id}/members') AS can_read_members,
        bool_or(api_code='POST:/api/v1/usage/user-groups/{id}/children') AS can_create_child,
        bool_or(api_code='PATCH:/api/v1/usage/user-groups/{id}/properties') AS can_edit_properties,
        bool_or(api_code='DELETE:/api/v1/usage/user-groups/{id}') AS can_delete
    FROM data.department_read_scopes GROUP BY tenant_id,id HAVING bool_or(api_code='GET:/api/v1/usage/user-groups/tree')
), nodes AS (
    SELECT g.*,v.can_read_detail,v.can_read_members,v.can_create_child,
        (v.can_edit_properties OR (NOT g.status AND EXISTS (
            SELECT FROM data.role_department_scopes s WHERE s.data_scope IN (1,2) AND (s.tenant_id,s.id)=(g.tenant_id,g.parent_id)
            AND s.api_code='PATCH:/api/v1/usage/user-groups/{id}/properties'))) AS can_edit_properties,v.can_delete
    FROM visible v JOIN data.iam_user_groups g USING (tenant_id,id)
), tree(id,parent_id,parent_name,path,depth) AS (
    SELECT n.id::text,NULL::text,NULL::text,'/'||n.code,0 FROM nodes n
    WHERE NOT EXISTS (SELECT FROM nodes p WHERE p.id=n.parent_id)
    UNION ALL
    SELECT n.id::text,p.id,pn.name::text,p.path||'/'||n.code,p.depth+1 FROM nodes n
    JOIN tree p ON p.id=n.parent_id JOIN nodes pn ON pn.id=p.id
)
SELECT g.id,g.name,g.code,t.parent_id,t.parent_name,t.path,t.depth,g.sort_order,g.status,g.remark,
    g.system_builtin,(g.editable AND NOT g.system_builtin AND g.can_read_detail AND g.can_edit_properties) AS editable,
    (g.deletable AND g.parent_id IS NOT NULL AND NOT g.system_builtin AND g.can_read_detail AND g.can_delete) AS deletable,
    (SELECT count(*) FROM data.iam_user_group_members m WHERE (m.tenant_id,m.group_id)=(g.tenant_id,g.id)) AS member_count,
    (SELECT count(*) FROM data.iam_roles r WHERE (r.tenant_id,r.group_id)=(g.tenant_id,g.id)) AS role_count,
    g.can_read_detail,g.can_read_members,g.can_create_child,
    CASE WHEN g.can_read_detail THEN g.created_at END AS created_at,
    CASE WHEN g.can_read_detail THEN g.created_by_username END AS created_by_username,
    CASE WHEN g.can_read_detail THEN (SELECT string_agg(DISTINCT u.username::text, '、' ORDER BY u.username::text)
     FROM data.iam_users u
     WHERE u.tenant_id=g.tenant_id AND u.status AND (
       EXISTS (SELECT FROM data.platform_administrators a WHERE a.id=u.id) OR
       EXISTS (SELECT FROM data.iam_user_role_bindings b
         JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
         WHERE (b.tenant_id,b.user_id)=(u.tenant_id,u.id) AND r.system_builtin AND r.status AND r.code='admin')
     )) END AS super_admin
FROM tree t JOIN nodes g ON g.id=t.id;

CREATE OR REPLACE VIEW data.platform_department_directory WITH (security_invoker=true,security_barrier=true) AS
SELECT g.tenant_id,g.id,g.name,g.code,g.parent_id,parent.name AS parent_name,g.path,g.depth,
    g.sort_order,g.status,g.remark,g.system_builtin,(g.editable AND NOT g.hidden AND NOT g.system_builtin AND EXISTS (SELECT FROM data.tenants t WHERE t.id=g.tenant_id AND t.enabled)) AS editable,false AS deletable,
    (SELECT count(*) FROM data.iam_user_group_members m WHERE (m.tenant_id,m.group_id)=(g.tenant_id,g.id)) AS member_count,
    (SELECT count(*) FROM data.iam_roles r WHERE (r.tenant_id,r.group_id)=(g.tenant_id,g.id)) AS role_count,
    (g.status AND NOT g.hidden AND EXISTS (SELECT FROM data.tenants t WHERE t.id=g.tenant_id AND t.enabled)) AS can_create_child,
    g.created_at,g.created_by_username,
    (SELECT string_agg(DISTINCT u.username::text, '、' ORDER BY u.username::text)
     FROM data.iam_users u
     WHERE u.tenant_id=g.tenant_id AND u.status AND (
       EXISTS (SELECT FROM data.platform_administrators a WHERE a.id=u.id) OR
       EXISTS (SELECT FROM data.iam_user_role_bindings b
         JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
         WHERE (b.tenant_id,b.user_id)=(u.tenant_id,u.id) AND r.system_builtin AND r.status AND r.code='admin')
     )) AS super_admin
FROM data.iam_user_groups g LEFT JOIN data.iam_user_groups parent ON (parent.tenant_id,parent.id)=(g.tenant_id,g.parent_id)
WHERE data.session_tenant() IS NULL AND EXISTS (SELECT FROM data.platform_administrators pa
    WHERE pa.id=nullif(current_setting('adms.actor_id',true),''));
