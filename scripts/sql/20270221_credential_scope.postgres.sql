-- 只核对请求租户内的部门；运行账号无权直接调用接受任意租户的维护函数。
CREATE FUNCTION api.credential_department_active(department text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT data.asset_department_active(data.session_tenant(),department)
$$;
REVOKE ALL ON FUNCTION api.credential_department_active(text) FROM PUBLIC;

-- 先用有效内置职责确定上限，再按功能点与部门裁剪。绑定设备不会扩大凭据自身的可见范围。
CREATE VIEW data.credential_actor WITH (security_barrier=true) AS
SELECT s.*,roles.writer,roles.auditor,
    EXISTS (SELECT FROM data.principal_role_features f WHERE (f.tenant_id,f.user_id)=(s.tenant_id,s.user_id)
        AND f.feature_key='asset.credential.use') AS can_use,
    EXISTS (SELECT FROM data.principal_effective_apis p WHERE p.user_id=s.user_id
        AND p.api_code='GET:/api/v1/my-assets/credentials') AS can_read
FROM data.member_effective_scopes s
CROSS JOIN LATERAL (
    SELECT bool_or(r.tenant_role_key IN ('tenant.owner','tenant.admin','dept.manager')) AS writer,
        bool_or(r.tenant_role_key='tenant.auditor') AS auditor
    FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
    WHERE (b.tenant_id,b.user_id)=(s.tenant_id,s.user_id) AND r.status
      AND api.credential_department_active(b.group_id)
) roles
WHERE api.credential_department_active(s.group_id);

CREATE VIEW data.credential_metadata WITH (security_barrier=true) AS
SELECT c.tenant_id,c.id,c.category,c.protocol,c.auth_type,c.name,c.description,c.username,c.created_at,c.updated_at,
    c.owner_id,c.department_id,c.ownership_state,
    a.writer AND NOT coalesce(a.auditor,false) AS can_manage,
    a.can_use AND a.writer AND NOT coalesce(a.auditor,false) AND c.ownership_state='OWNED'
      AND api.credential_department_active(c.department_id) AS can_bind
FROM data.credential_actor a JOIN data.device_credentials c USING (tenant_id)
WHERE a.can_read AND (a.writer OR a.auditor) AND
    (a.effective_scope='ALL' OR c.owner_id=a.user_id OR
     (a.effective_scope='DEPT' AND c.department_id=a.group_id) OR
     (a.effective_scope='DEPT_SUBTREE' AND EXISTS (
        SELECT FROM data.asset_creation_departments d WHERE (d.tenant_id,d.id)=(c.tenant_id,c.department_id))));

-- 不提供按凭据 ID 任意解密的服务端入口；每次取用重新核对设备、协议、选定账号及操作权限。
CREATE FUNCTION api.connection_credential(p_device text,p_protocol text,p_credential text,p_operation text)
RETURNS TABLE(username varchar,auth_type varchar,encrypted_password text,encrypted_private_key text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT c.username,c.auth_type,c.encrypted_password,c.encrypted_private_key FROM data.device_credentials c
    WHERE (c.tenant_id,c.protocol,c.id)=(data.session_tenant(),p_protocol,p_credential)
      AND c.ownership_state='OWNED' AND data.asset_department_active(c.tenant_id,c.department_id)
      AND EXISTS (SELECT FROM data.principal_role_features f WHERE f.tenant_id=c.tenant_id
        AND f.user_id=nullif(current_setting('adms.actor_id',true),'') AND f.feature_key='asset.credential.use')
      AND CASE WHEN p_device IS NULL THEN p_operation='test-connection'
        AND EXISTS (SELECT FROM data.credential_metadata m WHERE m.id=c.id AND m.can_bind)
        AND EXISTS (SELECT FROM data.principal_effective_apis p WHERE p.user_id=current_setting('adms.actor_id',true)
          AND p.api_code='POST:/api/v1/my-assets/devices/test-connection')
      ELSE EXISTS (SELECT FROM data.device_method_accounts b
        WHERE (b.tenant_id,b.device_id,b.protocol,b.credential_id)=(c.tenant_id,p_device,p_protocol,c.id))
        AND CASE WHEN p_operation='connect' THEN EXISTS (
            SELECT FROM data.remote_connect_methods m WHERE (m.tenant_id,m.id,m.protocol)=(c.tenant_id,p_device,p_protocol))
          WHEN p_operation='database' THEN EXISTS (
            SELECT FROM data.database_workspace_methods m WHERE (m.tenant_id,m.id,m.protocol)=(c.tenant_id,p_device,p_protocol))
          WHEN p_operation='test-database' THEN
            EXISTS (SELECT FROM data.current_device_scope s WHERE (s.tenant_id,s.device_id,s.action)=(c.tenant_id,p_device,'connect')) AND EXISTS (
            SELECT FROM data.principal_effective_apis p WHERE p.user_id=current_setting('adms.actor_id',true)
              AND p.api_code='POST:/api/v1/my-assets/devices/test-database')
          ELSE p_protocol='ftp' AND EXISTS (SELECT FROM data.remote_ftp_methods m
            WHERE (m.tenant_id,m.id,m.protocol)=(c.tenant_id,p_device,p_operation)) END END
$$;
REVOKE ALL ON FUNCTION api.connection_credential(text,text,text,text) FROM PUBLIC;

-- 调用方仅得知当前可连接设备的选定账号，密文取用复核实际操作。
ALTER VIEW data.device_method_accounts RENAME TO device_method_bindings;
ALTER VIEW data.device_method_bindings SET (security_invoker=false,security_barrier=true);
CREATE VIEW data.device_method_accounts WITH (security_barrier=true) AS
SELECT b.* FROM data.device_method_bindings b
JOIN data.current_device_scope s ON (s.tenant_id,s.device_id)=(b.tenant_id,b.device_id) AND s.action='connect'
WHERE EXISTS (SELECT FROM data.principal_role_features f WHERE f.tenant_id=b.tenant_id
    AND f.user_id=current_setting('adms.actor_id',true) AND f.feature_key='asset.credential.use');

CREATE FUNCTION data.require_bindable_credential() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.credential_id IS NOT NULL AND (TG_OP='INSERT' OR NEW.credential_id IS DISTINCT FROM OLD.credential_id)
       AND NOT EXISTS (SELECT FROM data.credential_metadata m WHERE (m.tenant_id,m.id)=(NEW.tenant_id,NEW.credential_id)
         AND m.can_bind) THEN
        RAISE EXCEPTION '不可绑定该凭据' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER bind_primary_credential BEFORE INSERT OR UPDATE OF credential_id ON data.devices
    FOR EACH ROW EXECUTE FUNCTION data.require_bindable_credential();
CREATE TRIGGER bind_method_credential BEFORE INSERT OR UPDATE OF credential_id ON data.device_accounts
    FOR EACH ROW EXECUTE FUNCTION data.require_bindable_credential();
CREATE TRIGGER bind_platform_credential BEFORE INSERT OR UPDATE OF credential_id ON data.platform_accounts
    FOR EACH ROW EXECUTE FUNCTION data.require_bindable_credential();
REVOKE ALL ON FUNCTION data.require_bindable_credential() FROM PUBLIC;
