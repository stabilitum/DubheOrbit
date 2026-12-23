-- 仅对本次实际插入的新设备接受显式首次分配，不接受调用方指定的受让人或租户。
CREATE FUNCTION api.register_device(
  p_id text,p_name text,p_type text,p_status text,p_ip text,p_port integer,p_username text,
  p_credential text,p_auth text,p_protocol text,p_validate boolean,p_fingerprint text,p_hostkey text,
  p_description text,p_address text,p_node text,p_node_name text,p_location text,p_now bigint,p_assign_self boolean,
  p_department text DEFAULT NULL,p_owner text DEFAULT NULL,p_co_owners text[] DEFAULT '{}'
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),'');
  required record;
BEGIN
  IF p_assign_self IS NULL OR realm IS NULL OR actor IS NULL THEN RAISE insufficient_privilege; END IF;
  IF NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=actor
      AND api_code='POST:/api/v1/my-assets/devices') THEN RAISE insufficient_privilege; END IF;
  FOR required IN SELECT * FROM (VALUES
    ('feature.my-assets.device-management.create','POST:/api/v1/my-assets/devices',false),
    ('feature.usage-management.user-management.create','POST:/api/v1/usage/user-creation',true)
  ) AS needed(feature,endpoint,allocation) WHERE NOT allocation OR p_assign_self ORDER BY feature LOOP
    PERFORM FROM data.iam_users u JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id)=(u.tenant_id,u.id)
      JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id) AND r.status
      JOIN data.iam_user_groups dept ON (dept.tenant_id,dept.id)=(b.tenant_id,b.group_id) AND dept.status
      JOIN data.iam_role_feature_grants g ON g.role_id=r.id AND g.feature_key=required.feature
      JOIN data.iam_role_effective_api_grants e ON e.role_id=r.id AND e.api_code=required.endpoint
      JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(g.feature_key,e.api_code)
      JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
      JOIN data.tenant_package_features f ON (f.package_id,f.feature_key)=(t.package_id,g.feature_key)
      WHERE u.tenant_id=realm AND u.id=actor AND u.status
        AND (NOT required.allocation OR (r.system_builtin AND r.code='admin' AND NOT dept.hidden))
      ORDER BY r.id,dept.id LIMIT 1 FOR SHARE OF u,b,r,dept,g,e,l,t,f;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
  END LOOP;
  PERFORM api.create_device(p_id,p_name,p_type,p_status,p_ip,p_port,p_username,p_credential,p_auth,p_protocol,
    p_validate,p_fingerprint,p_hostkey,p_description,p_address,p_node,p_node_name,p_location,p_now,
    p_department,p_owner,p_co_owners);
  IF p_assign_self THEN
    INSERT INTO data.user_resources(tenant_id,user_id,resource_id,device_id) VALUES(realm,actor,p_id,p_id);
  END IF;
END $$;
REVOKE ALL ON FUNCTION api.register_device(text,text,text,text,text,integer,text,text,text,text,boolean,text,text,text,text,text,text,text,bigint,boolean,text,text,text[]) FROM PUBLIC;
