-- 移动只改变同一公司内部的父子关系。新父部门、整棵子树和授权代次在同一事务中更新。
-- 对当前用户求在同一角色下可挂接的父节点；只返回具有移动权限的部门。
CREATE FUNCTION api.department_move_targets(p_group text) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
    WITH RECURSIVE subtree(id) AS (
        SELECT id FROM data.iam_user_groups WHERE tenant_id=data.session_tenant() AND id=p_group
        UNION SELECT c.id FROM data.iam_user_groups c JOIN subtree s ON c.parent_id=s.id AND c.tenant_id=data.session_tenant()
    ), scopes AS MATERIALIZED (SELECT id,source_id FROM data.role_department_scopes
        WHERE tenant_id=data.session_tenant() AND data_scope IN (1,2) AND api_code='POST:/api/v1/usage/user-groups/{id}/move')
    SELECT DISTINCT dest.id::text FROM data.iam_user_groups g JOIN scopes src ON src.id=g.id
        JOIN scopes old ON (old.source_id,old.id)=(src.source_id,g.parent_id) JOIN scopes dest ON dest.source_id=src.source_id
    WHERE g.tenant_id=data.session_tenant() AND g.id=p_group AND g.editable AND NOT g.system_builtin AND NOT g.hidden
        AND dest.id<>g.parent_id AND NOT EXISTS(SELECT FROM subtree WHERE id=dest.id);
$$;
REVOKE ALL ON FUNCTION api.department_move_targets(text) FROM PUBLIC;
CREATE FUNCTION data.move_department_subtree(p_tenant uuid,p_epoch bigint,p_group text,p_before text,p_parent text,p_reason text,p_actor_version bigint)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE; g data.iam_user_groups%ROWTYPE; dest data.iam_user_groups%ROWTYPE;
    frontier text[]; children text[]; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF p_actor_version IS NULL THEN
        IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=nullif(current_setting('adms.actor_id',true),'')) THEN RAISE insufficient_privilege; END IF;
    ELSIF p_tenant IS DISTINCT FROM data.session_tenant() OR p_tenant IS NULL THEN RAISE insufficient_privilege; END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    SELECT * INTO STRICT t FROM data.tenants WHERE id=p_tenant AND enabled FOR NO KEY UPDATE;
    IF t.session_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION '租户授权已变更'; END IF;
    IF p_actor_version IS NOT NULL THEN
        IF NOT EXISTS (SELECT FROM data.iam_users WHERE tenant_id=p_tenant AND id=current_setting('adms.actor_id',true)
            AND status AND authz_version=p_actor_version FOR SHARE) THEN RAISE insufficient_privilege; END IF;
        -- 三个位置必须由同一角色的全租户或部门子树授权覆盖；不能把两份局部授权拼起来。
        IF NOT EXISTS (SELECT FROM api.department_move_targets(p_group) dest_id WHERE dest_id=p_parent) THEN RAISE insufficient_privilege; END IF;
    END IF;
    SELECT * INTO STRICT g FROM data.iam_user_groups WHERE (tenant_id,id)=(p_tenant,p_group) AND parent_id IS NOT NULL AND editable AND NOT system_builtin AND NOT hidden FOR UPDATE;
    IF g.parent_id IS DISTINCT FROM p_before THEN RAISE EXCEPTION '上级部门已变更'; END IF;
    SELECT * INTO STRICT dest FROM data.iam_user_groups WHERE (tenant_id,id)=(p_tenant,p_parent) AND status AND NOT hidden FOR UPDATE;
    IF dest.id IN (g.id,g.parent_id) THEN RAISE invalid_parameter_value; END IF;
    -- 创建子部门时会锁住父行。逐层先锁父、再读子，避免遗漏刚提交的并发新增。
    frontier:=ARRAY[g.id];
    LOOP
        SELECT array_agg(s.id) INTO children FROM (SELECT id FROM data.iam_user_groups
            WHERE tenant_id=p_tenant AND parent_id=ANY(frontier) ORDER BY id FOR UPDATE) s;
        EXIT WHEN children IS NULL;
        IF dest.id=ANY(children) OR EXISTS (SELECT FROM data.iam_user_groups WHERE tenant_id=p_tenant AND id=ANY(children) AND (hidden OR system_builtin OR NOT editable OR (p_actor_version IS NOT NULL AND NOT status))) THEN RAISE invalid_parameter_value; END IF;
        frontier:=children;
    END LOOP;
    WITH RECURSIVE tree(id,path,depth) AS (
        SELECT g.id,(dest.path||'/'||g.code),dest.depth+1 UNION ALL
        SELECT c.id,tree.path||'/'||c.code,tree.depth+1 FROM tree JOIN data.iam_user_groups c ON c.tenant_id=p_tenant AND c.parent_id=tree.id
    ) UPDATE data.iam_user_groups u SET parent_id=CASE WHEN u.id=g.id THEN dest.id ELSE u.parent_id END,
        path=tree.path,depth=tree.depth,updated_at=ts FROM tree WHERE u.tenant_id=p_tenant AND u.id=tree.id;
    UPDATE data.tenants SET session_epoch=session_epoch+1 WHERE id=p_tenant;
    PERFORM audit.append_command_audit('iam.department.move','department',g.id,jsonb_build_object('targetTenantId',t.id,
        'targetTenantCode',t.code,'fromParent',g.parent_id,'toParent',dest.id,'reason',btrim(p_reason)),ts);
END $$;
REVOKE ALL ON FUNCTION data.move_department_subtree(uuid,bigint,text,text,text,text,bigint) FROM PUBLIC;

CREATE FUNCTION api.move_platform_department(p_tenant uuid,p_epoch bigint,p_group text,p_before text,p_parent text,p_reason text)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT data.move_department_subtree(p_tenant,p_epoch,p_group,p_before,p_parent,p_reason,NULL);
$$;
CREATE FUNCTION api.move_tenant_department(p_epoch bigint,p_version bigint,p_group text,p_before text,p_parent text,p_reason text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF data.session_tenant() IS NULL OR p_version IS NULL THEN RAISE insufficient_privilege; END IF;
    PERFORM data.move_department_subtree(data.session_tenant(),p_epoch,p_group,p_before,p_parent,p_reason,p_version);
END $$;
REVOKE ALL ON FUNCTION api.move_tenant_department(bigint,bigint,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION api.move_platform_department(uuid,bigint,text,text,text,text) FROM PUBLIC;
