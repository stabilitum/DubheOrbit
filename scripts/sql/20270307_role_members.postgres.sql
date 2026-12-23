-- 多部门绑定按主体去重，锁顺序与凭据同步保持一致。
CREATE FUNCTION api.advance_role_members(p_role text,p_now bigint)
RETURNS TABLE(principal_id text,previous_version bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); affected bigint;
BEGIN
  IF p_role IS NULL OR NOT audit.is_safe_token(p_role,64) OR p_now IS NULL OR p_now<0 THEN
    RAISE invalid_parameter_value;
  END IF;
  PERFORM FROM data.iam_roles r WHERE r.tenant_id=realm AND r.id=p_role AND r.editable
    AND NOT r.system_builtin FOR UPDATE;
  IF NOT FOUND THEN RAISE no_data_found; END IF;
  RETURN QUERY
    WITH members AS MATERIALIZED (
      SELECT u.id FROM data.iam_users u WHERE u.tenant_id=realm AND EXISTS (
        SELECT FROM data.iam_user_role_bindings b WHERE b.tenant_id=realm AND b.user_id=u.id AND b.role_id=p_role
      ) ORDER BY u.id FOR UPDATE OF u
    )
    UPDATE data.iam_users u SET authz_version=u.authz_version+1,updated_at=greatest(u.updated_at,p_now)
      FROM members m WHERE u.tenant_id=realm AND u.id=m.id
      RETURNING u.id::text,u.authz_version-1::bigint;
  GET DIAGNOSTICS affected=ROW_COUNT;
  IF affected>0 THEN
    PERFORM audit.append_command_audit('iam.role.bound_users_touched','iam_role',p_role,
      jsonb_build_object('user_count',affected),p_now);
  END IF;
END $$;
REVOKE ALL ON FUNCTION api.advance_role_members(text,bigint) FROM PUBLIC;

-- 保留原属性编辑的委派限制和职责检查，只有范围变化才返回需撤销的成员。
CREATE FUNCTION api.edit_role_members(p_id text, p_name text, p_description text, p_old_name text, p_old_description text,
    p_group text DEFAULT NULL,p_scope text DEFAULT NULL,p_old_group text DEFAULT NULL,p_old_scope text DEFAULT NULL)
RETURNS TABLE(principal_id text,previous_version bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid := data.session_tenant(); old_row data.iam_roles%ROWTYPE; tier integer; member_id text; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF realm IS NULL OR nullif(current_setting('adms.actor_id',true),'') IS NULL THEN
        RAISE EXCEPTION '需要租户身份' USING ERRCODE='42501';
    END IF;
    IF p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 128 OR p_name ~ '[[:cntrl:]]'
       OR p_description IS NULL OR length(p_description)>1000 THEN
        RAISE EXCEPTION '角色属性无效' USING ERRCODE='22023';
    END IF;
    PERFORM FROM data.tenants WHERE id=realm AND enabled FOR UPDATE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('iam:role:'||p_id,0));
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
            PERFORM FROM data.iam_user_role_bindings b JOIN data.iam_users u
                ON (u.tenant_id,u.id)=(b.tenant_id,b.user_id)
                WHERE b.role_id=p_id AND b.tenant_id=realm ORDER BY u.id,b.id FOR UPDATE OF u,b;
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
            END LOOP;
            RETURN QUERY SELECT m.principal_id,m.previous_version FROM api.advance_role_members(p_id,ts) m;
        END IF;
    END IF;
    UPDATE data.iam_roles SET name=btrim(p_name),description=nullif(btrim(p_description),''),
        updated_at=(extract(epoch FROM clock_timestamp())*1000)::bigint WHERE tenant_id=realm AND id=p_id;
END $$;
REVOKE ALL ON FUNCTION api.edit_role_members(text,text,text,text,text,text,text,text,text) FROM PUBLIC;

-- 授权变更本身可能推进操作者的版本，凭据域核对操作前的版本，这里锁定租户代次。
CREATE FUNCTION api.lock_identity_realm(realm uuid,epoch bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  PERFORM FROM data.tenants t WHERE t.id=realm AND t.enabled AND t.session_epoch=epoch FOR SHARE;
  RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION api.lock_identity_realm(uuid,bigint) FROM PUBLIC;

-- 在线请求只用一条语句，局部配置在该语句的隐式事务结束时释放。始终沿用运行角色的 RLS。
CREATE FUNCTION api.directory_stamp(realm uuid, actor text, version bigint, epoch bigint,
    department text, notices boolean, inbox boolean)
RETURNS TABLE(tenant uuid,subject uuid,stamp text,department_uuid uuid)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
    IF realm IS NULL OR actor IS NULL OR version IS NULL OR epoch IS NULL THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.tenant_id',realm::text,true),set_config('adms.actor_id',actor,true),
            set_config('adms.platform_scope','',true);
    RETURN QUERY SELECT u.tenant_id,u.object_uuid,concat_ws('.',u.authz_version,t.session_epoch,
        coalesce(d.revision,0),(SELECT revision FROM data.read_model_versions WHERE model='features'),
        (SELECT revision FROM data.read_model_versions WHERE model='policy'),t.package_id,
        CASE WHEN notices THEN coalesce(d.notice_revision,0) END,
        CASE WHEN inbox THEN coalesce((SELECT i.revision FROM data.inbox_versions i
            WHERE (i.tenant_id,i.user_id)=(u.tenant_id,u.id)),0) END),
        (SELECT g.object_uuid FROM data.iam_user_groups g WHERE g.tenant_id=realm AND g.id=department)
    FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
    LEFT JOIN data.directory_versions d ON d.tenant_id=t.id
    WHERE u.tenant_id=realm AND u.status AND u.id=actor AND NOT u.bootstrap_admin
      AND (u.authz_version,t.session_epoch)=(version,epoch);
END $$;
CREATE FUNCTION api.permits_request(realm uuid, actor text, version bigint, epoch bigint, requested text)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
    IF realm IS NULL OR actor IS NULL OR version IS NULL OR epoch IS NULL THEN RETURN false; END IF;
    PERFORM set_config('adms.tenant_id',realm::text,true),set_config('adms.actor_id',actor,true),
            set_config('adms.platform_scope','',true);
    RETURN EXISTS(SELECT FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
        JOIN data.principal_effective_apis e ON e.user_id=u.id AND e.api_code=requested
        WHERE u.id=actor AND u.tenant_id=realm AND u.status AND NOT u.bootstrap_admin
          AND (u.authz_version,t.session_epoch)=(version,epoch));
END $$;
REVOKE ALL ON FUNCTION api.directory_stamp(uuid,text,bigint,bigint,text,boolean,boolean),
    api.permits_request(uuid,text,bigint,bigint,text) FROM PUBLIC;
