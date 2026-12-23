-- 角色初建不包含成员、资源和接口授权；所有归属从当前事务和许可部门确定。
CREATE FUNCTION api.create_tenant_role(p_group text,p_name text,p_code text,p_description text,p_enabled boolean,p_scope text DEFAULT 'DEPT')
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid := data.session_tenant(); new_id text := 'role-'||gen_random_uuid();
        ts bigint := (extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF realm IS NULL OR nullif(current_setting('adms.actor_id',true),'') IS NULL THEN
        RAISE EXCEPTION '需要租户身份' USING ERRCODE='42501'; END IF;
    IF p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 128 OR p_name ~ '[[:cntrl:]]'
        OR p_code IS NULL OR (p_code <> '' AND p_code !~ '^[A-Za-z0-9_.:-]{1,128}$')
        OR p_description IS NULL OR length(p_description)>1000 OR p_enabled IS NULL THEN
        RAISE EXCEPTION '角色属性无效' USING ERRCODE='22023'; END IF;
    -- 与套餐、角色授权更新串行，在锁内重新计算目标部门可授范围。
    PERFORM FROM data.tenants WHERE id=realm AND enabled FOR SHARE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    PERFORM FROM data.iam_user_groups g WHERE g.tenant_id=realm AND g.id=p_group
        AND g.status AND g.allow_member_bind AND NOT g.hidden AND EXISTS (
        SELECT FROM data.role_creation_targets t WHERE (t.tenant_id,t.id)=(g.tenant_id,g.id) AND (p_scope='DEPT' OR p_scope='DEPT_SUBTREE' AND t.can_grant_subtree OR p_scope='TENANT' AND t.can_grant_all)) FOR SHARE OF g;
    IF NOT FOUND THEN RAISE EXCEPTION '部门不存在或不可用' USING ERRCODE='P0002'; END IF;
    IF p_code IN ('admin','tenant.owner','tenant.admin','tenant.auditor','dept.manager','tenant.member') THEN
        RAISE EXCEPTION '系统角色编码保留' USING ERRCODE='22023';
    END IF;
    INSERT INTO data.iam_roles(tenant_id,id,name,code,description,group_id,status,created_at,updated_at,data_scope)
        VALUES(realm,new_id,btrim(p_name),coalesce(nullif(p_code,''),new_id),nullif(btrim(p_description),''),p_group,p_enabled,ts,ts,CASE p_scope WHEN 'TENANT' THEN 1 WHEN 'DEPT_SUBTREE' THEN 2 ELSE 3 END);
    RETURN new_id;
END $$;
REVOKE ALL ON FUNCTION api.create_tenant_role(text,text,text,text,boolean,text) FROM PUBLIC;
