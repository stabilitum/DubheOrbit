-- 联系方式属于整个人；兼职、跨部门角色和内置管理账号不能借单个部门的授权编辑。
CREATE VIEW data.editable_department_users WITH (security_invoker=true,security_barrier=true) AS
WITH writable AS MATERIALIZED (
    SELECT tenant_id,id,api_code FROM data.department_read_scopes
    WHERE api_code IN ('PATCH:/api/v1/usage/users/{id}/properties','PATCH:/api/v1/usage/users/{id}/status')
)
SELECT DISTINCT v.tenant_id,v.id,w.api_code FROM data.visible_user_memberships v
JOIN writable w ON (w.tenant_id,w.id)=(v.tenant_id,v.group_id)
WHERE v.can_read_detail AND v.id<>current_setting('adms.actor_id',true)
  AND NOT EXISTS(SELECT FROM data.iam_user_group_members m WHERE (m.tenant_id,m.user_id)=(v.tenant_id,v.id)
    AND NOT EXISTS(SELECT FROM writable s WHERE s.api_code=w.api_code AND (s.tenant_id,s.id)=(m.tenant_id,m.group_id)))
  AND NOT EXISTS(SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
    WHERE (b.tenant_id,b.user_id)=(v.tenant_id,v.id) AND (r.system_builtin OR NOT EXISTS (
      SELECT FROM writable s WHERE s.api_code=w.api_code AND (s.tenant_id,s.id)=(b.tenant_id,b.group_id)) OR NOT EXISTS (
      SELECT FROM writable s WHERE s.api_code=w.api_code AND (s.tenant_id,s.id)=(r.tenant_id,r.group_id))));

CREATE VIEW data.editable_user_contacts WITH (security_invoker=true,security_barrier=true) AS
SELECT tenant_id,id FROM data.editable_department_users WHERE api_code='PATCH:/api/v1/usage/users/{id}/properties';

CREATE FUNCTION api.edit_user_contacts(p_id text,p_email text,p_phone text,p_old_email text,p_old_phone text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE account data.iam_users%ROWTYPE;
BEGIN
    IF p_email IS NOT NULL AND (octet_length(p_email)>255 OR p_email !~ '^[^@[:space:][:cntrl:]<>]+@[^@[:space:][:cntrl:]<>]+\.[^@[:space:][:cntrl:]<>]+$')
       OR p_phone IS NOT NULL AND p_phone !~ '^1[3-9][0-9]{9}$' THEN
        RAISE EXCEPTION '联系方式无效' USING ERRCODE='22023'; END IF;
    SELECT u.* INTO account FROM data.iam_users u WHERE u.tenant_id=data.session_tenant() AND u.id=p_id
      AND EXISTS(SELECT FROM data.editable_user_contacts c WHERE (c.tenant_id,c.id)=(u.tenant_id,u.id)) FOR UPDATE OF u;
    IF NOT FOUND THEN RAISE EXCEPTION '用户不存在或不可编辑' USING ERRCODE='P0002'; END IF;
    IF (coalesce(account.email,''),coalesce(account.phone,'')) IS DISTINCT FROM (p_old_email,p_old_phone) THEN
        RAISE EXCEPTION '联系方式已更新' USING ERRCODE='AD409'; END IF;
    UPDATE data.iam_users SET email=p_email,phone=p_phone,updated_at=(extract(epoch FROM clock_timestamp())*1000)::bigint
    WHERE tenant_id=account.tenant_id AND id=account.id;
END $$;
REVOKE ALL ON FUNCTION api.edit_user_contacts(text,text,text,text,text) FROM PUBLIC;
