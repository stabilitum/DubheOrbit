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
    g.can_read_detail,g.can_read_members,g.can_create_child
FROM tree t JOIN nodes g ON g.id=t.id;

DROP FUNCTION api.edit_department_properties(text,text,integer,text,text,integer,text);
CREATE OR REPLACE FUNCTION api.edit_department_properties(p_id text, p_name text, p_sort integer, p_remark text,
    p_old_name text, p_old_sort integer, p_old_remark text, p_status boolean, p_old_status boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid := data.session_tenant(); current_row data.iam_user_groups%ROWTYPE;
BEGIN
    IF realm IS NULL OR nullif(current_setting('adms.actor_id',true),'') IS NULL THEN
        RAISE EXCEPTION '需要租户身份' USING ERRCODE='42501';
    END IF;
    IF p_status IS NULL OR p_old_status IS NULL OR p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 128 OR p_name ~ '[[:cntrl:]]'
       OR p_sort IS NULL OR p_sort<0 OR p_remark IS NULL OR length(p_remark)>1000 THEN
        RAISE EXCEPTION '部门属性无效' USING ERRCODE='22023';
    END IF;
    SELECT g.* INTO current_row FROM data.iam_user_groups g
    WHERE g.tenant_id=realm AND g.id=p_id AND NOT g.hidden AND NOT g.system_builtin AND g.editable
      AND EXISTS (SELECT FROM data.visible_departments d WHERE d.id=g.id AND d.editable) FOR UPDATE OF g;
    IF NOT FOUND THEN RAISE EXCEPTION '部门不可编辑' USING ERRCODE='P0002'; END IF;
    IF (current_row.name,current_row.sort_order,coalesce(current_row.remark,''),current_row.status)
        IS DISTINCT FROM (p_old_name,p_old_sort,p_old_remark,p_old_status) THEN
        RAISE EXCEPTION '部门属性已更新' USING ERRCODE='AD409';
    END IF;
    UPDATE data.iam_user_groups SET status=p_status,name=btrim(p_name),sort_order=p_sort,remark=nullif(btrim(p_remark),''),
        updated_at=(extract(epoch FROM clock_timestamp())*1000)::bigint WHERE tenant_id=realm AND id=p_id;
END $$;
REVOKE ALL ON FUNCTION api.edit_department_properties(text,text,integer,text,text,integer,text,boolean,boolean) FROM PUBLIC;
