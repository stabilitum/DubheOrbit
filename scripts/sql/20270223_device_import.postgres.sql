-- 两个入口共享登记、归属和通知触发器。平台代建只登记连接参数，凭据由目标租户自行绑定。
CREATE FUNCTION api.import_devices(p_customer text,p_rows jsonb) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE caller_realm uuid:=data.session_tenant(); realm uuid; actor text:=nullif(current_setting('adms.actor_id',true),'');
    previous_platform text:=coalesce(current_setting('adms.platform_scope',true),'');
    spec jsonb; preset jsonb; method jsonb; device text; primary_protocol text; port integer; auth text; credential text;
    department text; owner_id text; helpers text[]; ts bigint:=(extract(epoch FROM statement_timestamp())*1000)::bigint;
BEGIN
    IF jsonb_typeof(p_rows) IS DISTINCT FROM 'array' OR jsonb_array_length(p_rows) NOT BETWEEN 1 AND 100 THEN
        RAISE invalid_parameter_value; END IF;
    IF p_customer IS NULL THEN
        realm:=caller_realm;
        IF NOT EXISTS (SELECT FROM data.member_effective_scopes s JOIN data.principal_role_features f USING(tenant_id,user_id)
            JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
            JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id,b.role_id)=(f.tenant_id,f.user_id,f.role_id)
            WHERE (s.tenant_id,s.user_id)=(realm,actor) AND f.feature_key='asset.device.import'
              AND data.asset_department_active(realm,b.group_id)
              AND r.tenant_role_key IN ('tenant.owner','tenant.admin') AND data.asset_department_active(realm,s.group_id))
           OR NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=actor AND api_code='POST:/api/v1/my-assets/devices/import')
           THEN RAISE insufficient_privilege; END IF;
    ELSE
        SELECT t.id INTO realm FROM data.tenants t WHERE t.enabled AND NOT t.is_system
            AND lower(t.code COLLATE "C")=lower(p_customer COLLATE "C") FOR SHARE;
        IF realm IS NULL OR NOT (
            (caller_realm IS NULL AND EXISTS (SELECT FROM data.platform_administrators WHERE id=actor))
            OR (data.has_jurisdiction(realm,actor,'manage') AND EXISTS (SELECT FROM data.tenants WHERE id=caller_realm AND is_system AND enabled)
                AND EXISTS (SELECT FROM data.principal_role_features WHERE (user_id,tenant_id,feature_key)=
                    (actor,caller_realm,'feature.system.customer-operations.device-create'))
                AND EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=actor AND api_code='POST:/api/v1/tenant/customers/{id}/devices'))
        ) OR NOT EXISTS (SELECT FROM data.tenants t JOIN data.tenant_package_features f ON f.package_id=t.package_id
            WHERE t.id=realm AND f.feature_key='feature.my-assets.device-management.create') THEN RAISE insufficient_privilege; END IF;
        PERFORM set_config('adms.platform_scope','true',true);
        PERFORM set_config('adms.tenant_id',realm::text,true);
    END IF;
    FOR spec IN SELECT value FROM jsonb_array_elements(p_rows) LOOP
        IF jsonb_typeof(spec)<>'object' OR spec-ARRAY['name','address','platform','protocol','port','credentialId','departmentId',
            'ownerId','coOwnerIds','groupName','description','sshHostKeyLine','sshHostKeyFingerprint']<>'{}'::jsonb
          OR coalesce(octet_length(spec->>'name'),0) NOT BETWEEN 1 AND 255
          OR coalesce(octet_length(spec->>'address'),0) NOT BETWEEN 1 AND 255
          OR coalesce(octet_length(spec->>'platform'),0) NOT BETWEEN 1 AND 64
          OR concat(spec->>'name',spec->>'address',spec->>'platform') ~ '[[:cntrl:]]'
          OR coalesce(octet_length(spec->>'description'),0)>1000 THEN RAISE invalid_parameter_value; END IF;
        SELECT defaults INTO STRICT preset FROM data.device_platforms WHERE tenant_id=realm AND name=spec->>'platform' FOR SHARE;
        primary_protocol:=coalesce(spec->>'protocol',preset->>'protocol');
        SELECT v INTO STRICT method FROM jsonb_array_elements(preset#>'{layout,methods}') v WHERE v->>'protocol'=primary_protocol;
        port:=coalesce((spec->>'port')::integer,(method->>'port')::integer);
        IF port IS NULL OR port NOT BETWEEN 1 AND 65535 OR (primary_protocol='ssh' AND
            (nullif(spec->>'sshHostKeyLine','') IS NULL OR nullif(spec->>'sshHostKeyFingerprint','') IS NULL)) THEN
            RAISE invalid_parameter_value; END IF;
        department:=spec->>'departmentId'; owner_id:=spec->>'ownerId'; credential:=spec->>'credentialId';
        IF p_customer IS NOT NULL AND (owner_id IS NULL OR department IS NULL OR credential IS NOT NULL) THEN
            RAISE invalid_parameter_value; END IF;
        IF primary_protocol='nfs' AND credential IS NOT NULL THEN RAISE invalid_parameter_value; END IF;
        IF p_customer IS NULL AND primary_protocol<>'nfs' AND credential IS NULL THEN RAISE invalid_parameter_value; END IF;
        auth:=CASE WHEN primary_protocol='nfs' THEN 'none' WHEN credential IS NULL THEN 'pending' ELSE 'credential' END;
        IF jsonb_typeof(coalesce(spec->'coOwnerIds','[]'))<>'array' THEN RAISE invalid_parameter_value; END IF;
        helpers:=ARRAY(SELECT jsonb_array_elements_text(coalesce(spec->'coOwnerIds','[]')));
        device:='dev-'||gen_random_uuid();
        IF p_customer IS NULL THEN
            PERFORM api.register_device(device,spec->>'name',spec->>'platform','unknown',spec->>'address',port,NULL,credential,
                auth,primary_protocol,true,spec->>'sshHostKeyFingerprint',spec->>'sshHostKeyLine',spec->>'description',
                spec->>'address',NULL,NULL,NULL,ts,false,department,owner_id,helpers);
        ELSE
            PERFORM api.create_device(device,spec->>'name',spec->>'platform','unknown',spec->>'address',port,NULL,NULL,
                auth,primary_protocol,true,spec->>'sshHostKeyFingerprint',spec->>'sshHostKeyLine',spec->>'description',
                spec->>'address',NULL,NULL,NULL,ts,department,owner_id,helpers);
            PERFORM audit.append_command_audit('platform.asset.created','device',device,
                jsonb_build_object('tenantId',realm,'departmentId',department,'ownerId',owner_id,'coOwnerIds',helpers),ts);
        END IF;
        PERFORM api.assign_device_group(device,coalesce(spec->>'groupName','DEFAULT'));
        PERFORM api.set_device_layout(device,spec->>'platform',jsonb_build_object('systemType',preset->>'systemType',
            'methods',jsonb_build_array(method||jsonb_build_object('port',port)),
            'accounts',CASE WHEN credential IS NULL THEN '[]'::jsonb ELSE jsonb_build_array(credential) END));
    END LOOP;
    IF p_customer IS NOT NULL THEN
        PERFORM set_config('adms.tenant_id',coalesce(caller_realm::text,''),true);
        PERFORM set_config('adms.platform_scope',previous_platform,true);
    END IF;
    RETURN jsonb_array_length(p_rows);
END $$;
REVOKE ALL ON FUNCTION api.import_devices(text,jsonb) FROM PUBLIC;

-- 名册、跟进与代建分别授予。只在超管明确选择代建时，为运营账号绑定单一功能的部门角色。
CREATE FUNCTION api.grant_device_proxy_role(member_id text, department text, reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid; rid text; role_code text:='operator-device-'||department;
    feature constant text:='feature.system.customer-operations.device-create';
    endpoint constant text:='POST:/api/v1/tenant/customers/{id}/devices';
    ts bigint:=(extract(epoch FROM statement_timestamp())*1000)::bigint;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators
        WHERE id=current_setting('adms.actor_id',true)) THEN RAISE insufficient_privilege; END IF;
    IF reason IS NULL OR length(btrim(reason)) NOT BETWEEN 1 AND 256 OR reason ~ '[[:cntrl:]]'
        THEN RAISE invalid_parameter_value; END IF;
    SELECT t.id INTO STRICT realm FROM data.tenants t JOIN data.tenant_package_features p ON t.package_id=p.package_id
        WHERE t.enabled AND t.is_system AND p.feature_key=feature FOR SHARE OF t,p;
    PERFORM FROM data.iam_user_groups d JOIN data.iam_user_group_members m ON (d.tenant_id,d.id)=(m.tenant_id,m.group_id)
        JOIN data.iam_users u ON (u.tenant_id,u.id)=(m.tenant_id,m.user_id)
        WHERE (d.tenant_id,d.id,u.id)=(realm,department,member_id) AND d.status AND NOT d.hidden AND d.allow_member_bind
            AND NOT d.system_builtin AND m.primary_group AND u.status AND NOT u.bootstrap_admin FOR UPDATE OF d;
    IF NOT FOUND THEN RAISE no_data_found; END IF;
    SELECT r.id INTO rid FROM data.iam_roles r WHERE r.tenant_id=realm AND r.code=role_code
        AND r.group_id=department AND r.system_builtin AND r.status AND NOT(r.editable OR r.deletable OR r.assignable)
        FOR SHARE;
    IF NOT FOUND THEN
        rid:=gen_random_uuid()::text;
        INSERT INTO data.iam_roles(tenant_id,id,name,code,group_id,system_builtin,editable,deletable,assignable,created_at,updated_at)
            VALUES(realm,rid,'客户设备代建',role_code,department,true,false,false,false,ts,ts);
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES(rid,feature,ts);
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(rid,endpoint,ts);
    ELSIF (SELECT array_agg(feature_key::text) FROM data.iam_role_feature_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY[feature]
        OR (SELECT array_agg(api_code::text) FROM data.iam_role_effective_api_grants WHERE role_id=rid) IS DISTINCT FROM ARRAY[endpoint]
        OR EXISTS (SELECT FROM data.iam_role_api_overrides WHERE role_id=rid) THEN RAISE insufficient_privilege;
    END IF;
    INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at) VALUES(realm,member_id,rid,department,ts);
    PERFORM audit.append_command_audit('operator.device-proxy.authorized','user',member_id,
        jsonb_build_object('roleId',rid,'departmentId',department,'reason',btrim(reason)),ts);
END $$;
REVOKE ALL ON FUNCTION api.grant_device_proxy_role(text,text,text) FROM PUBLIC;
