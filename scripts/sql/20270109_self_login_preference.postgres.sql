-- 个人中心只传租户代码，重新核对当前认证用户的归属；持久化的偏好跟随租户改码。
CREATE FUNCTION api.set_self_login_tenant(p_code text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),'');
BEGIN
 IF realm IS NULL OR actor IS NULL OR p_code IS NULL THEN RETURN false; END IF;
 PERFORM FROM data.tenants t WHERE t.id=realm AND t.enabled
   AND (p_code='' OR lower(t.code COLLATE "C")=lower(p_code COLLATE "C")) FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 UPDATE data.iam_users SET default_login_tenant=CASE WHEN p_code<>'' THEN realm END
 WHERE (tenant_id,id)=(realm,actor) AND status AND NOT bootstrap_admin;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM audit.append_command_audit('iam.user.login_preference','iam_user',actor,jsonb_build_object('pinned',p_code<>''),
     (extract(epoch FROM clock_timestamp())*1000)::bigint);
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION api.set_self_login_tenant(text) FROM PUBLIC;
