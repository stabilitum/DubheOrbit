-- 新建子部门必须同时具备套餐功能、角色接口授权及父部门资源范围。
CREATE OR REPLACE FUNCTION api.create_department_child(p_parent text,p_name text,p_code text,p_remark text,p_sort integer,p_status boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid := data.session_tenant(); parent data.iam_user_groups%ROWTYPE;
        new_id text := 'grp-'||gen_random_uuid(); ts bigint := (extract(epoch from clock_timestamp())*1000)::bigint;
BEGIN
    IF realm IS NULL OR nullif(current_setting('adms.actor_id',true),'') IS NULL THEN
        RAISE EXCEPTION '需要租户身份' USING ERRCODE='42501';
    END IF;
    IF p_name IS NULL OR octet_length(btrim(p_name)) NOT BETWEEN 1 AND 128 OR p_name ~ '[[:cntrl:]]'
        OR p_code IS NULL OR p_code !~ '^[A-Za-z0-9_-]{1,128}$' OR p_sort IS NULL OR p_sort<0 OR p_status IS NULL
        OR octet_length(p_remark)>1000 THEN RAISE EXCEPTION '部门参数无效' USING ERRCODE='22023'; END IF;
    SELECT g.* INTO parent FROM data.iam_user_groups g WHERE g.tenant_id=realm AND g.id=p_parent AND g.status AND NOT g.hidden
      AND EXISTS (SELECT FROM data.visible_departments d WHERE d.id=g.id AND d.can_create_child) FOR UPDATE OF g;
    IF NOT FOUND THEN RAISE EXCEPTION '上级部门不存在或不可用' USING ERRCODE='P0002'; END IF;
    IF octet_length(parent.path||'/'||p_code)>1024 THEN RAISE EXCEPTION '部门路径过长' USING ERRCODE='22023'; END IF;
    INSERT INTO data.iam_user_groups(tenant_id,id,parent_id,name,code,path,depth,remark,sort_order,status,created_at,updated_at)
    VALUES (realm,new_id,parent.id,btrim(p_name),p_code,parent.path||'/'||p_code,parent.depth+1,nullif(btrim(p_remark),''),p_sort,p_status,ts,ts);
    RETURN new_id;
END $$;
REVOKE ALL ON FUNCTION api.create_department_child(text,text,text,text,integer,boolean) FROM PUBLIC;
