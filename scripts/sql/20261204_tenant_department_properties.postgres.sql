-- 只编辑展示属性，部门层级、内置保护和成员授权均不属于此操作。
CREATE OR REPLACE FUNCTION api.edit_department_properties(p_id text, p_name text, p_sort integer, p_remark text,
    p_old_name text, p_old_sort integer, p_old_remark text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid := data.session_tenant(); current_row data.iam_user_groups%ROWTYPE;
BEGIN
    IF realm IS NULL OR nullif(current_setting('adms.actor_id',true),'') IS NULL THEN
        RAISE EXCEPTION '需要租户身份' USING ERRCODE='42501';
    END IF;
    IF p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 128 OR p_name ~ '[[:cntrl:]]'
       OR p_sort IS NULL OR p_sort<0 OR p_remark IS NULL OR length(p_remark)>1000 THEN
        RAISE EXCEPTION '部门属性无效' USING ERRCODE='22023';
    END IF;
    SELECT g.* INTO current_row FROM data.iam_user_groups g
    WHERE g.tenant_id=realm AND g.id=p_id AND NOT g.hidden AND NOT g.system_builtin AND g.editable
      AND EXISTS (SELECT FROM data.visible_departments d WHERE d.id=g.id AND d.editable) FOR UPDATE OF g;
    IF NOT FOUND THEN RAISE EXCEPTION '部门不可编辑' USING ERRCODE='P0002'; END IF;
    IF (current_row.name,current_row.sort_order,coalesce(current_row.remark,''))
        IS DISTINCT FROM (p_old_name,p_old_sort,p_old_remark) THEN
        RAISE EXCEPTION '部门属性已更新' USING ERRCODE='AD409';
    END IF;
    UPDATE data.iam_user_groups SET name=btrim(p_name),sort_order=p_sort,remark=nullif(btrim(p_remark),''),
        updated_at=(extract(epoch FROM clock_timestamp())*1000)::bigint WHERE tenant_id=realm AND id=p_id;
END $$;
REVOKE ALL ON FUNCTION api.edit_department_properties(text,text,integer,text,text,integer,text) FROM PUBLIC;
