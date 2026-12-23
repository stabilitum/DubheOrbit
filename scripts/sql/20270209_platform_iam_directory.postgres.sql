-- 目录和更新都按同一个客户标识、类型和真实平台操作者定位。
CREATE FUNCTION api.platform_iam_directory(p_tenant uuid,p_kind text,p_search text,p_enabled boolean,p_limit bigint,p_offset bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE result jsonb;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS
      (SELECT FROM data.platform_administrators WHERE id=nullif(current_setting('adms.actor_id',true),''))
      THEN RAISE insufficient_privilege; END IF;
    IF NOT EXISTS (SELECT FROM data.tenants WHERE id=p_tenant AND NOT is_system AND enabled)
      THEN RAISE no_data_found; END IF;
    IF p_kind NOT IN ('users','roles') OR p_limit NOT BETWEEN 1 AND 100 OR p_offset<0 OR length(p_search)>128
      THEN RAISE invalid_parameter_value; END IF;
    WITH entries AS (
      SELECT u.id,u.username AS code,coalesce(u.nickname,'') AS name,u.status,true AS editable
        FROM data.iam_users u WHERE p_kind='users' AND u.tenant_id=p_tenant AND NOT u.bootstrap_admin
      UNION ALL
      SELECT r.id,r.code,r.name,r.status,(r.editable AND NOT r.system_builtin)
        FROM data.iam_roles r WHERE p_kind='roles' AND r.tenant_id=p_tenant
    ), filtered AS (
      SELECT * FROM entries WHERE (p_enabled IS NULL OR status=p_enabled)
        AND (strpos(lower(name),lower(p_search))>0 OR strpos(lower(code),lower(p_search))>0)
    ), page AS (SELECT * FROM filtered ORDER BY code,id LIMIT p_limit OFFSET p_offset)
    SELECT jsonb_build_object('list',coalesce(jsonb_agg(to_jsonb(page) ORDER BY code,id),'[]'::jsonb),
      'total',(SELECT count(*) FROM filtered)) INTO result FROM page;
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.platform_iam_directory(uuid,text,text,boolean,bigint,bigint) FROM PUBLIC;

CREATE FUNCTION api.edit_platform_iam_name(p_tenant uuid,p_epoch bigint,p_kind text,p_id text,p_before text,p_name text,p_reason text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE; ts bigint := (extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS
      (SELECT FROM data.platform_administrators WHERE id=nullif(current_setting('adms.actor_id',true),''))
      THEN RAISE insufficient_privilege; END IF;
    SELECT * INTO STRICT t FROM data.tenants WHERE id=p_tenant AND enabled AND NOT is_system FOR SHARE;
    IF t.session_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION '客户状态已更新'; END IF;
    IF p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 64 OR p_name ~ '[[:cntrl:]]'
      OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]'
      THEN RAISE invalid_parameter_value; END IF;
    IF p_kind='users' THEN
      UPDATE data.iam_users SET nickname=p_name,updated_at=ts WHERE tenant_id=p_tenant AND id=p_id
        AND NOT bootstrap_admin AND coalesce(nickname,'')=p_before;
    ELSIF p_kind='roles' THEN
      UPDATE data.iam_roles SET name=p_name,updated_at=ts WHERE tenant_id=p_tenant AND id=p_id
        AND NOT system_builtin AND editable AND name=p_before;
    ELSE RAISE invalid_parameter_value; END IF;
    IF NOT FOUND THEN RAISE EXCEPTION '对象已变更或不可编辑'; END IF;
    PERFORM audit.append_command_audit('platform.iam.name',p_kind,p_id,jsonb_build_object(
      'targetTenantId',p_tenant,'targetTenantCode',t.code,'reason',p_reason),ts);
END $$;
REVOKE ALL ON FUNCTION api.edit_platform_iam_name(uuid,bigint,text,text,text,text,text) FROM PUBLIC;
