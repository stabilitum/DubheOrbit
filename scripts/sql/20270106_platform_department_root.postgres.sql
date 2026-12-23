-- 顶级部门属于明确的目标租户。创建部门不为操作者建立成员关系或业务授权。
CREATE FUNCTION api.create_platform_department(p_tenant uuid,p_epoch bigint,p_name text,p_code text,p_remark text,p_sort integer,p_status boolean,p_reason text,p_parent text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE parent data.iam_user_groups%ROWTYPE; target data.tenants%ROWTYPE; actor text:=nullif(current_setting('adms.actor_id',true),'');
        new_id text:='grp-'||gen_random_uuid(); ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor) THEN
        RAISE insufficient_privilege;
    END IF;
    IF p_epoch IS NULL OR p_epoch<1 OR p_name IS NULL OR octet_length(btrim(p_name)) NOT BETWEEN 1 AND 128 OR p_name ~ '[[:cntrl:]]'
        OR p_code IS NULL OR p_code COLLATE "C" !~ '^[A-Za-z0-9_-]{1,128}$' OR p_sort IS NULL OR p_sort<0 OR p_status IS NULL
        OR octet_length(p_remark)>1000 OR p_remark ~ '[[:cntrl:]]' OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256
        OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    SELECT * INTO STRICT target FROM data.tenants WHERE id=p_tenant FOR UPDATE;
    IF NOT target.enabled OR target.session_epoch<>p_epoch THEN RAISE EXCEPTION '目标租户状态已变更'; END IF;
    IF p_parent IS NOT NULL THEN
        SELECT * INTO STRICT parent FROM data.iam_user_groups WHERE (tenant_id,id)=(p_tenant,p_parent) AND status AND NOT hidden FOR UPDATE;
        IF octet_length(parent.path||'/'||p_code)>1024 THEN RAISE invalid_parameter_value; END IF;
    END IF;
    INSERT INTO data.iam_user_groups(tenant_id,id,parent_id,name,code,path,depth,remark,sort_order,status,deletable,created_at,updated_at)
    VALUES(p_tenant,new_id,p_parent,btrim(p_name),p_code,coalesce(parent.path,'')||'/'||p_code,coalesce(parent.depth+1,0),nullif(btrim(p_remark),''),p_sort,p_status,p_parent IS NOT NULL,ts,ts);
    -- 种子租户初始没有部门，首个顶级部门承载与正常开通一致的系统角色。
    IF p_parent IS NULL AND NOT target.is_system AND NOT EXISTS (
        SELECT FROM data.iam_roles WHERE tenant_id=p_tenant AND tenant_role_key='tenant.member'
    ) THEN
        PERFORM data.provision_tenant_roles(p_tenant,new_id,target.package_id,ts);
    END IF;
    PERFORM audit.append_command_audit(CASE WHEN p_parent IS NULL THEN 'iam.department.root.create' ELSE 'iam.department.child.create' END,'department',new_id,
        jsonb_build_object('targetTenantId',target.id,'targetTenantCode',target.code,'parentId',p_parent,'code',p_code,'reason',btrim(p_reason)),ts);
    RETURN new_id;
END $$;
REVOKE ALL ON FUNCTION api.create_platform_department(uuid,bigint,text,text,text,integer,boolean,text,text) FROM PUBLIC;

-- 禁止借移动降级后再删根；公司虚拟根从不写入部门表。
CREATE FUNCTION data.keep_department_root() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        IF OLD.parent_id IS NULL THEN RAISE insufficient_privilege; END IF;
        RETURN OLD;
    END IF;
    IF (OLD.parent_id IS NULL) <> (NEW.parent_id IS NULL) THEN RAISE insufficient_privilege; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER keep_department_root BEFORE DELETE OR UPDATE OF parent_id ON data.iam_user_groups
FOR EACH ROW EXECUTE FUNCTION data.keep_department_root();
REVOKE ALL ON FUNCTION data.keep_department_root() FROM PUBLIC;
