-- 登录只使用明确的租户代码。系统租户普通员工和平台管理员共享登录入口。
CREATE FUNCTION api.auth_login_principal(p_username text, p_tenant_code text)
RETURNS TABLE(id text, session_epoch bigint)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT u.id::text, t.session_epoch
    FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id
    WHERE lower(t.code COLLATE "C")=lower(p_tenant_code COLLATE "C") AND t.enabled
      AND translate(u.username,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')=p_username
      AND u.status AND (NOT u.bootstrap_admin OR (t.is_system AND EXISTS
          (SELECT FROM data.platform_administrators a WHERE a.id=u.id)))
$$;
REVOKE ALL ON FUNCTION api.auth_login_principal(text,text) FROM PUBLIC;

-- 并发验证同一个挑战时，只有首先删除该行的请求能取得摘要。
CREATE FUNCTION api.consume_captcha(p_id text)
RETURNS TABLE(code_hash text, expires_at bigint)
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog AS $$
    DELETE FROM data.captchas c WHERE c.captcha_id=p_id RETURNING c.code_hash::text,c.expires_at
$$;
REVOKE ALL ON FUNCTION api.consume_captcha(text) FROM PUBLIC;
