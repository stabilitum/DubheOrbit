CREATE OR REPLACE VIEW data.platform_department_directory WITH (security_invoker=true,security_barrier=true) AS
SELECT g.tenant_id,g.id,g.name,g.code,g.parent_id,parent.name AS parent_name,g.path,g.depth,
    g.sort_order,g.status,g.remark,g.system_builtin,(g.editable AND NOT g.hidden AND NOT g.system_builtin AND EXISTS (SELECT FROM data.tenants t WHERE t.id=g.tenant_id AND t.enabled)) AS editable,false AS deletable,
    (SELECT count(*) FROM data.iam_user_group_members m WHERE (m.tenant_id,m.group_id)=(g.tenant_id,g.id)) AS member_count,
    (SELECT count(*) FROM data.iam_roles r WHERE (r.tenant_id,r.group_id)=(g.tenant_id,g.id)) AS role_count,
    (g.status AND NOT g.hidden AND EXISTS (SELECT FROM data.tenants t WHERE t.id=g.tenant_id AND t.enabled)) AS can_create_child
FROM data.iam_user_groups g LEFT JOIN data.iam_user_groups parent ON (parent.tenant_id,parent.id)=(g.tenant_id,g.parent_id)
WHERE data.session_tenant() IS NULL AND EXISTS (SELECT FROM data.platform_administrators pa
    WHERE pa.id=nullif(current_setting('adms.actor_id',true),''));
-- 与公司改名共用平台操作者和原因验证，锁内核对租户代次和用户打开时看到的属性。
CREATE FUNCTION api.edit_platform_department(p_tenant uuid,p_epoch bigint,p_group text,
    p_old_name text,p_old_sort integer,p_old_remark text,p_name text,p_sort integer,p_remark text,p_reason text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=nullif(current_setting('adms.actor_id',true),''); t data.tenants%ROWTYPE; g data.iam_user_groups%ROWTYPE;
    ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor) THEN RAISE insufficient_privilege; END IF;
    IF p_name IS NULL OR octet_length(btrim(p_name)) NOT BETWEEN 1 AND 128 OR p_name ~ '[[:cntrl:]]'
        OR p_sort IS NULL OR p_sort<0 OR p_remark IS NULL OR octet_length(p_remark)>1000 OR p_remark ~ '[[:cntrl:]]'
        OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    SELECT * INTO STRICT t FROM data.tenants WHERE id=p_tenant AND enabled FOR SHARE;
    IF t.session_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION '租户状态已变更'; END IF;
    SELECT * INTO STRICT g FROM data.iam_user_groups WHERE (tenant_id,id)=(p_tenant,p_group) AND editable AND NOT hidden AND NOT system_builtin FOR UPDATE;
    IF (g.name,g.sort_order,coalesce(g.remark,'')) IS DISTINCT FROM (p_old_name,p_old_sort,p_old_remark) THEN RAISE EXCEPTION '部门属性已变更'; END IF;
    UPDATE data.iam_user_groups SET name=btrim(p_name),sort_order=p_sort,remark=nullif(btrim(p_remark),''),updated_at=ts WHERE (tenant_id,id)=(p_tenant,p_group);
    PERFORM audit.append_command_audit('iam.department.properties.update','department',p_group,
        jsonb_build_object('targetTenantId',t.id,'targetTenantCode',t.code,'reason',btrim(p_reason),
        'before',jsonb_build_object('name',g.name,'sortOrder',g.sort_order,'remark',g.remark),
        'after',jsonb_build_object('name',btrim(p_name),'sortOrder',p_sort,'remark',nullif(btrim(p_remark),''))),ts);
END $$;
REVOKE ALL ON FUNCTION api.edit_platform_department(uuid,bigint,text,text,integer,text,text,integer,text,text) FROM PUBLIC;
