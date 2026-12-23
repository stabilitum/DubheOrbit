-- 按操作延迟规划授权视图。STABLE 保证绑定、权限和凭据读取使用同一语句快照。
CREATE OR REPLACE FUNCTION api.connection_credential(p_device text,p_protocol text,p_credential text,p_operation text)
RETURNS TABLE(username varchar,auth_type varchar,encrypted_password text,encrypted_private_key text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),'');
BEGIN
    IF realm IS NULL OR actor IS NULL OR p_protocol IS NULL OR p_credential IS NULL OR p_operation IS NULL THEN
        RETURN;
    END IF;
    IF NOT EXISTS (SELECT FROM data.principal_role_features f WHERE f.tenant_id=realm
        AND f.user_id=actor AND f.feature_key='asset.credential.use') THEN RETURN; END IF;
    IF p_device IS NULL THEN
        IF p_operation<>'test-connection' OR NOT EXISTS (
            SELECT FROM data.credential_metadata m WHERE m.id=p_credential AND m.can_bind
        ) OR NOT EXISTS (SELECT FROM data.principal_effective_apis p WHERE p.user_id=actor
            AND p.api_code='POST:/api/v1/my-assets/devices/test-connection') THEN RETURN; END IF;
    ELSE
        IF NOT EXISTS (SELECT FROM data.device_method_accounts b
            WHERE (b.tenant_id,b.device_id,b.protocol,b.credential_id)=(realm,p_device,p_protocol,p_credential))
            THEN RETURN; END IF;
        IF p_operation='connect' THEN
            IF NOT EXISTS (SELECT FROM data.remote_connect_methods m
                WHERE (m.tenant_id,m.id,m.protocol)=(realm,p_device,p_protocol)) THEN RETURN; END IF;
        ELSIF p_operation='database' THEN
            IF NOT EXISTS (SELECT FROM data.database_workspace_methods m
                WHERE (m.tenant_id,m.id,m.protocol)=(realm,p_device,p_protocol)) THEN RETURN; END IF;
        ELSIF p_operation='test-database' THEN
            IF NOT EXISTS (SELECT FROM data.current_device_scope s
                WHERE (s.tenant_id,s.device_id,s.action)=(realm,p_device,'connect')) OR NOT EXISTS (
                SELECT FROM data.principal_effective_apis p WHERE p.user_id=actor
                AND p.api_code='POST:/api/v1/my-assets/devices/test-database') THEN RETURN; END IF;
        ELSIF p_protocol<>'ftp' OR NOT EXISTS (SELECT FROM data.remote_ftp_methods m
            WHERE (m.tenant_id,m.id,m.protocol)=(realm,p_device,p_operation)) THEN RETURN;
        END IF;
    END IF;
    RETURN QUERY SELECT c.username::varchar,c.auth_type::varchar,c.encrypted_password,c.encrypted_private_key
    FROM data.device_credentials c WHERE (c.tenant_id,c.protocol,c.id)=(realm,p_protocol,p_credential)
      AND c.ownership_state='OWNED' AND data.asset_department_active(c.tenant_id,c.department_id);
END $$;
REVOKE ALL ON FUNCTION api.connection_credential(text,text,text,text) FROM PUBLIC;
