-- 改密和删除沿用部门可见范围、本人及内置角色保护，每种操作独立计算授权。
CREATE OR REPLACE VIEW data.role_department_scopes WITH (security_invoker = true, security_barrier = true) AS
WITH RECURSIVE scopes(tenant_id,id,api_code,source_id,data_scope) AS (
    SELECT b.tenant_id,g.id,e.api_code,b.role_id,r.data_scope FROM data.iam_user_role_bindings b
    JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id) AND r.data_scope IN (1,2,3,5)
    JOIN data.principal_role_features f ON (f.tenant_id,f.user_id,f.role_id)=(b.tenant_id,b.user_id,b.role_id)
    JOIN data.iam_role_effective_api_grants e ON e.role_id=b.role_id
    JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,e.api_code)
    JOIN data.iam_user_groups home ON (home.tenant_id,home.id)=(b.tenant_id,b.group_id) AND home.status AND NOT home.hidden
    -- 全部范围仅从本租户可见根开始；停用分支与隐藏部门沿用子树的读写边界。
    JOIN data.iam_user_groups g ON g.tenant_id=b.tenant_id AND NOT g.hidden AND
      ((r.data_scope=1 AND g.parent_id IS NULL AND g.status) OR (r.data_scope IN (2,3) AND g.id=home.id)
       OR (r.data_scope=5 AND g.status AND EXISTS (SELECT FROM data.role_selected_departments c
           WHERE (c.tenant_id,c.role_id,c.group_id)=(g.tenant_id,r.id,g.id))))
    WHERE (r.data_scope IN (1,2) OR e.api_code NOT IN ('POST:/api/v1/usage/user-groups/{id}/children','POST:/api/v1/usage/user-groups/{id}/move'))
      AND e.api_code IN ('PATCH:/api/v1/usage/roles/{id}/features','DELETE:/api/v1/usage/roles/{id}','POST:/api/v1/usage/role-creation','POST:/api/v1/usage/user-creation','PATCH:/api/v1/usage/users/{id}/properties','PATCH:/api/v1/usage/users/{id}/status','POST:/api/v1/usage/users/{id}/reset-password','DELETE:/api/v1/usage/users/{id}','PATCH:/api/v1/usage/roles/{id}/properties','DELETE:/api/v1/usage/user-groups/{id}','PATCH:/api/v1/usage/user-groups/{id}/properties','POST:/api/v1/usage/user-groups/{id}/children','POST:/api/v1/usage/user-groups/{id}/move','GET:/api/v1/usage/user-groups/tree','GET:/api/v1/usage/user-groups/{id}',
                         'GET:/api/v1/usage/users','GET:/api/v1/usage/users/{id}',
                         'GET:/api/v1/usage/user-groups/{id}/members','GET:/api/v1/usage/roles','GET:/api/v1/usage/roles/{id}')
      AND b.user_id=nullif(current_setting('adms.actor_id',true),'')
      AND b.tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid
    UNION
    SELECT g.tenant_id,g.id,p.api_code,p.source_id,p.data_scope FROM data.iam_user_groups g JOIN scopes p
      ON (g.tenant_id,g.parent_id)=(p.tenant_id,p.id) WHERE p.data_scope IN (1,2) AND NOT g.hidden
      AND (p.api_code NOT IN ('PATCH:/api/v1/usage/roles/{id}/features','DELETE:/api/v1/usage/roles/{id}','POST:/api/v1/usage/role-creation','POST:/api/v1/usage/user-creation','PATCH:/api/v1/usage/users/{id}/properties','PATCH:/api/v1/usage/users/{id}/status','POST:/api/v1/usage/users/{id}/reset-password','DELETE:/api/v1/usage/users/{id}','PATCH:/api/v1/usage/roles/{id}/properties','PATCH:/api/v1/usage/user-groups/{id}/properties','POST:/api/v1/usage/user-groups/{id}/children','POST:/api/v1/usage/user-groups/{id}/move') OR g.status)
) SELECT * FROM scopes;

CREATE OR REPLACE VIEW data.editable_department_users WITH (security_invoker=true,security_barrier=true) AS
WITH writable AS MATERIALIZED (
    SELECT tenant_id,id,api_code FROM data.department_read_scopes
    WHERE api_code IN ('PATCH:/api/v1/usage/users/{id}/properties','PATCH:/api/v1/usage/users/{id}/status','POST:/api/v1/usage/users/{id}/reset-password','DELETE:/api/v1/usage/users/{id}')
)
SELECT DISTINCT v.tenant_id,v.id,w.api_code FROM data.visible_user_memberships v
JOIN writable w ON (w.tenant_id,w.id)=(v.tenant_id,v.group_id)
WHERE v.can_read_detail AND v.id<>current_setting('adms.actor_id',true)
  AND (w.api_code NOT IN ('POST:/api/v1/usage/users/{id}/reset-password','DELETE:/api/v1/usage/users/{id}')
    OR EXISTS (SELECT FROM data.role_department_scopes s JOIN data.iam_roles admin_role ON
      (admin_role.tenant_id,admin_role.id)=(s.tenant_id,s.source_id) WHERE admin_role.tenant_role_key IN ('tenant.owner','tenant.admin','dept.manager')
      AND (s.tenant_id,s.id,s.api_code)=(v.tenant_id,v.group_id,w.api_code)))
  AND NOT EXISTS(SELECT FROM data.iam_user_group_members m WHERE (m.tenant_id,m.user_id)=(v.tenant_id,v.id)
    AND NOT EXISTS(SELECT FROM writable s WHERE s.api_code=w.api_code AND (s.tenant_id,s.id)=(m.tenant_id,m.group_id)))
  AND NOT EXISTS(SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
    WHERE (b.tenant_id,b.user_id)=(v.tenant_id,v.id) AND ((r.system_builtin AND NOT r.department_template AND (NOT r.assignable OR r.tenant_role_key IS NULL OR r.tenant_role_key NOT IN ('dept.manager','tenant.member'))) OR NOT EXISTS (
      SELECT FROM writable s WHERE s.api_code=w.api_code AND (s.tenant_id,s.id)=(b.tenant_id,b.group_id)) OR (r.tenant_role_key IS NULL AND NOT EXISTS (
      SELECT FROM writable s WHERE s.api_code=w.api_code AND (s.tenant_id,s.id)=(r.tenant_id,r.group_id)))));


-- 同一部门、同一授权来源的可委派角色；旧绑定也须可见，避免以替换名义撤销越界授权。
CREATE FUNCTION api.set_department_user_roles(p_user text,p_group text,p_before text[],p_after text[])
RETURNS TABLE(username text,enabled boolean,old_version bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); account data.iam_users%ROWTYPE; previous text[];
 ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
 IF realm IS NULL OR nullif(current_setting('adms.actor_id',true),'') IS NULL THEN RAISE insufficient_privilege; END IF;
 IF p_before IS NULL OR p_after IS NULL OR greatest(cardinality(p_before),cardinality(p_after))>64 OR
  cardinality(p_after)<>(SELECT count(DISTINCT k) FROM unnest(p_after) k) THEN RAISE invalid_parameter_value; END IF;
 PERFORM FROM data.tenants WHERE id=realm AND data.tenants.enabled FOR UPDATE;
 IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
 SELECT * INTO STRICT account FROM data.iam_users WHERE tenant_id=realm AND id=p_user AND NOT bootstrap_admin FOR UPDATE;
 IF NOT EXISTS(SELECT FROM data.editable_user_contacts WHERE tenant_id=realm AND id=p_user)
  OR NOT EXISTS (SELECT FROM data.iam_user_group_members WHERE tenant_id=realm AND user_id=p_user AND group_id=p_group AND primary_group)
  OR NOT EXISTS (SELECT FROM data.user_creation_groups WHERE tenant_id=realm AND id=p_group) THEN RAISE no_data_found; END IF;
 previous:=ARRAY(SELECT role_id::text FROM data.iam_user_role_bindings WHERE tenant_id=realm AND user_id=p_user AND group_id=p_group ORDER BY role_id FOR UPDATE);
 IF previous<>ARRAY(SELECT id FROM unnest(p_before) id ORDER BY id) THEN RAISE EXCEPTION '角色已更新' USING ERRCODE='AD409'; END IF;
 IF EXISTS(SELECT FROM unnest(previous||p_after) k WHERE NOT EXISTS(SELECT FROM data.user_creation_roles a
     WHERE a.tenant_id=realm AND a.group_id=p_group AND a.id=k)) THEN RAISE insufficient_privilege; END IF;
 IF previous=ARRAY(SELECT id FROM unnest(p_after) id ORDER BY id) THEN RETURN; END IF;
 DELETE FROM data.iam_user_role_bindings WHERE tenant_id=realm AND user_id=p_user AND group_id=p_group;
 INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at) SELECT realm,p_user,k,p_group,ts FROM unnest(p_after) k;
 PERFORM api.touch_iam_user_authz(p_user,ts);
 PERFORM audit.append_command_audit('iam.user.roles','iam_user',p_user,jsonb_build_object('before',previous,'after',p_after),ts);
 RETURN QUERY SELECT account.username::text,account.status,account.authz_version;
END $$;
REVOKE ALL ON FUNCTION api.set_department_user_roles(text,text,text[],text[]) FROM PUBLIC;
