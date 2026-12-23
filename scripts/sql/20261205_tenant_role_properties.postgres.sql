CREATE FUNCTION api.edit_role_properties(p_id text, p_name text, p_description text, p_old_name text, p_old_description text,
    p_group text DEFAULT NULL,p_scope text DEFAULT NULL,p_old_group text DEFAULT NULL,p_old_scope text DEFAULT NULL)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid := data.session_tenant(); old_row data.iam_roles%ROWTYPE; tier integer; member_id text; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF realm IS NULL OR nullif(current_setting('adms.actor_id',true),'') IS NULL THEN
        RAISE EXCEPTION '需要租户身份' USING ERRCODE='42501';
    END IF;
    IF p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 128 OR p_name ~ '[[:cntrl:]]'
       OR p_description IS NULL OR length(p_description)>1000 THEN
        RAISE EXCEPTION '角色属性无效' USING ERRCODE='22023';
    END IF;
    SELECT r.* INTO old_row FROM data.iam_roles r WHERE r.tenant_id=realm AND r.id=p_id
        AND r.editable AND NOT r.system_builtin AND EXISTS (
            SELECT FROM data.visible_role_directory v WHERE v.id=r.id AND v.editable) FOR UPDATE OF r;
    IF NOT FOUND THEN RAISE EXCEPTION '角色不存在或不可编辑' USING ERRCODE='P0002'; END IF;
    IF (old_row.name,coalesce(old_row.description,'')) IS DISTINCT FROM (p_old_name,p_old_description) THEN
        RAISE EXCEPTION '角色属性已更改' USING ERRCODE='AD409';
    END IF;
    IF p_group IS NOT NULL OR p_scope IS NOT NULL THEN
        tier:=CASE p_scope WHEN 'TENANT' THEN 1 WHEN 'DEPT_SUBTREE' THEN 2 WHEN 'DEPT' THEN 3 END;
        IF tier IS NULL OR p_group IS NULL THEN RAISE invalid_parameter_value; END IF;
        IF (old_row.group_id,old_row.data_scope) IS DISTINCT FROM (p_old_group,CASE p_old_scope
            WHEN 'TENANT' THEN 1 WHEN 'DEPT_SUBTREE' THEN 2 WHEN 'DEPT' THEN 3 END) THEN
            RAISE EXCEPTION '角色范围已更改' USING ERRCODE='AD409';
        END IF;
        IF (old_row.group_id,old_row.data_scope) IS DISTINCT FROM (p_group,tier) THEN
            IF NOT EXISTS(SELECT FROM data.role_creation_targets d WHERE d.id=p_group
                AND (tier=3 OR tier=2 AND d.can_grant_subtree OR tier=1 AND d.can_grant_all))
              OR EXISTS(SELECT FROM data.iam_user_role_bindings b WHERE b.role_id=p_id AND
                (b.user_id=current_setting('adms.actor_id',true) OR NOT data.role_in_department(realm,p_group,b.group_id)
                 OR NOT EXISTS(SELECT FROM data.editable_user_contacts u WHERE u.id=b.user_id)))
              OR EXISTS(SELECT FROM data.iam_invitation_code_roles b JOIN data.iam_invitation_codes i
                ON (i.tenant_id,i.id)=(b.tenant_id,b.invitation_code_id) WHERE b.role_id=p_id AND i.status='active' AND i.expires_at>ts)
              THEN RAISE insufficient_privilege; END IF;
            UPDATE data.iam_roles SET group_id=p_group,data_scope=tier WHERE tenant_id=realm AND id=p_id;
            IF NOT EXISTS(SELECT FROM data.visible_role_directory WHERE id=p_id AND editable) THEN RAISE insufficient_privilege; END IF;
            FOR member_id IN SELECT DISTINCT user_id FROM data.iam_user_role_bindings WHERE role_id=p_id ORDER BY user_id LOOP
                PERFORM data.check_tenant_duties(realm,member_id);
                PERFORM api.touch_iam_user_authz(member_id,ts);
            END LOOP;
        END IF;
    END IF;
    UPDATE data.iam_roles SET name=btrim(p_name),description=nullif(btrim(p_description),''),
        updated_at=(extract(epoch FROM clock_timestamp())*1000)::bigint WHERE tenant_id=realm AND id=p_id;
END $$;
REVOKE ALL ON FUNCTION api.edit_role_properties(text,text,text,text,text,text,text,text,text) FROM PUBLIC;
