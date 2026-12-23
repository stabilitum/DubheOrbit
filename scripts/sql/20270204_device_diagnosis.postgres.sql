-- 工单由客户在 ADMS 内签发。编号只定位记录，不是票据；只读能力仅投影一台设备的观测字段。
CREATE TABLE data.device_diagnoses (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), customer_id uuid NOT NULL, issuer_id text NOT NULL,
    device_id text NOT NULL, ownership_version bigint NOT NULL CHECK(ownership_version>0),
    operator_tenant uuid NOT NULL, operator_id text NOT NULL,
    customer_epoch bigint NOT NULL, issuer_version bigint NOT NULL, operator_epoch bigint NOT NULL, operator_version bigint NOT NULL,
    reason text NOT NULL CHECK(length(btrim(reason)) BETWEEN 1 AND 256 AND reason !~ '[[:cntrl:]]'),
    issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, closed_at timestamptz, opened_at timestamptz,
    UNIQUE(customer_id,id),
    FOREIGN KEY(customer_id,issuer_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY(operator_tenant,operator_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY(customer_id,device_id) REFERENCES alert_internal.device_origin(tenant_id,device_id),
    CHECK(issuer_id<>operator_id AND expires_at>issued_at AND expires_at<=issued_at+interval '15 minutes')
);
ALTER TABLE data.device_diagnoses ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.device_diagnoses FORCE ROW LEVEL SECURITY;
CREATE POLICY diagnosis_parties ON data.device_diagnoses TO CURRENT_USER
    USING ((customer_id=data.session_tenant() AND issuer_id=current_setting('adms.actor_id',true)) OR
           (operator_tenant=data.session_tenant() AND operator_id=current_setting('adms.actor_id',true)))
    WITH CHECK ((customer_id=data.session_tenant() AND issuer_id=current_setting('adms.actor_id',true)) OR
                (operator_tenant=data.session_tenant() AND operator_id=current_setting('adms.actor_id',true)));
CREATE INDEX diagnosis_issuer ON data.device_diagnoses(customer_id,issuer_id,issued_at DESC);
CREATE INDEX diagnosis_operator ON data.device_diagnoses(operator_tenant,operator_id,issued_at DESC);

-- 系统通知没有个人发布者，只能来自同一客户的工单。普通发布接口不能指定诊断来源。
ALTER TABLE data.tenant_notices ALTER COLUMN author_id DROP NOT NULL,
    ADD COLUMN diagnosis_id uuid,
    ADD FOREIGN KEY(tenant_id,diagnosis_id) REFERENCES data.device_diagnoses(customer_id,id) ON DELETE CASCADE,
    ADD CONSTRAINT notice_system_origin CHECK ((author_id IS NULL) = (diagnosis_id IS NOT NULL)),
    ADD CHECK (diagnosis_id IS NULL OR audience='user');
CREATE UNIQUE INDEX notice_diagnosis_entry ON data.tenant_notices(diagnosis_id,user_target) WHERE diagnosis_id IS NOT NULL;
CREATE POLICY diagnosis_entry_notice ON data.tenant_notices FOR INSERT TO CURRENT_USER WITH CHECK (
    author_id IS NULL AND audience='user' AND tenant_id=data.session_tenant()
    AND EXISTS(SELECT FROM data.device_diagnoses d WHERE (d.customer_id,d.id)=(tenant_notices.tenant_id,tenant_notices.diagnosis_id)
        AND d.issuer_id=current_setting('adms.actor_id',true) AND d.opened_at IS NOT NULL)
);

-- 诊断许可与现有客户资产运营权限无关。由持有专用功能和接口的同一角色批准，目标仍须分配给批准人。
CREATE FUNCTION data.has_diagnosis_grant(p_endpoint text,p_device text) RETURNS boolean LANGUAGE sql SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
        JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id)=(u.tenant_id,u.id)
        JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id) AND r.status
        JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id) AND g.status
        JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
        JOIN data.iam_role_feature_grants f ON f.role_id=r.id AND f.feature_key=CASE p_endpoint
            WHEN 'POST:/api/v1/user-center/device-diagnoses' THEN 'feature.system.diagnostics.approve'
            WHEN 'GET:/api/v1/user-center/device-diagnoses/{id}/status' THEN 'feature.system.diagnostics.read' END
        JOIN data.tenant_package_features pf ON (pf.package_id,pf.feature_key)=(t.package_id,f.feature_key)
        JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,p_endpoint)
        JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(r.id,l.api_code)
        WHERE u.tenant_id=data.session_tenant() AND u.id=current_setting('adms.actor_id',true) AND u.status AND NOT u.bootstrap_admin
        AND CASE WHEN f.feature_key='feature.system.diagnostics.read' THEN p_device IS NULL ELSE EXISTS (
            SELECT FROM data.devices d JOIN data.user_resources a ON (a.tenant_id,a.device_id)=(d.tenant_id,d.id)
            JOIN data.iam_role_feature_grants gf ON gf.role_id=r.id AND gf.feature_key='feature.my-assets.device-management.manage'
            JOIN data.tenant_package_features mf ON (mf.package_id,mf.feature_key)=(t.package_id,gf.feature_key)
            JOIN data.iam_feature_api_links ml ON ml.feature_key=gf.feature_key AND ml.api_code='GET:/api/v1/my-assets/devices/{id}/monitoring'
            JOIN data.iam_role_effective_api_grants me ON (me.role_id,me.api_code)=(r.id,ml.api_code)
            WHERE d.id=p_device AND d.tenant_id=u.tenant_id AND a.user_id=u.id FOR SHARE OF d,a,gf,mf,ml,me
        ) END FOR SHARE OF u,t,b,r,g,m,f,pf,l,e);
$$;
REVOKE ALL ON FUNCTION data.has_diagnosis_grant(text,text) FROM PUBLIC;

-- 在签发人的租户上下文取共享锁；消费与归属变更必须按设备行锁排序。
CREATE FUNCTION data.lock_diagnosis_asset(p_device text,p_expected bigint) RETURNS bigint
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE version bigint;
BEGIN
    SELECT ownership_version INTO version FROM data.devices WHERE tenant_id=data.session_tenant()
        AND id=p_device AND (p_expected IS NULL OR ownership_version=p_expected) FOR SHARE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    RETURN version;
END $$;
REVOKE ALL ON FUNCTION data.lock_diagnosis_asset(text,bigint) FROM PUBLIC;

CREATE FUNCTION api.issue_device_diagnosis(p_device text,p_code text,p_login text,p_reason text,p_version bigint,p_epoch bigint) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE cust uuid:=data.session_tenant(); me text:=current_setting('adms.actor_id',true); op record; ts timestamptz; ticket uuid; version bigint;
BEGIN
    IF p_device IS NULL OR length(p_device) NOT BETWEEN 1 AND 64 OR p_code IS NULL OR p_code COLLATE "C" !~ '^[A-Za-z][A-Za-z0-9_-]{0,47}$' OR
      p_login IS NULL OR length(p_login) NOT BETWEEN 1 AND 128 OR p_login ~ '[[:cntrl:]]' OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    PERFORM FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id WHERE u.id=me AND u.tenant_id=cust AND u.authz_version=p_version AND t.session_epoch=p_epoch AND NOT t.is_system FOR SHARE OF u,t;
    IF NOT FOUND OR NOT data.has_diagnosis_grant('POST:/api/v1/user-center/device-diagnoses',p_device) THEN RAISE insufficient_privilege; END IF;
    SELECT t.id AS realm,t.session_epoch,u.id,u.authz_version INTO op FROM data.tenants t JOIN data.iam_users u ON u.tenant_id=t.id
        WHERE t.enabled AND (t.is_system OR t.id=cust) AND lower(t.code COLLATE "C")=lower(p_code COLLATE "C") AND u.status AND NOT u.bootstrap_admin AND u.id<>me AND lower(u.username COLLATE "C")=lower(p_login COLLATE "C") FOR SHARE OF t,u;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.tenant_id',op.realm::text,true),set_config('adms.actor_id',op.id,true);
    IF NOT data.has_diagnosis_grant('GET:/api/v1/user-center/device-diagnoses/{id}/status',NULL) THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.tenant_id',cust::text,true),set_config('adms.actor_id',me,true);
    version:=data.lock_diagnosis_asset(p_device,NULL);
    ts:=clock_timestamp();
    INSERT INTO data.device_diagnoses(customer_id,issuer_id,device_id,ownership_version,operator_tenant,operator_id,customer_epoch,issuer_version,operator_epoch,operator_version,reason,issued_at,expires_at)
      VALUES(cust,me,p_device,version,op.realm,op.id,p_epoch,p_version,op.session_epoch,op.authz_version,btrim(p_reason),ts,ts+interval '15 minutes') RETURNING id INTO ticket;
    PERFORM audit.append_command_audit('diagnosis.approved','device_diagnosis',ticket::text,jsonb_build_object('deviceId',p_device,'operatorId',op.id,'reason',btrim(p_reason)),(extract(epoch FROM ts)*1000)::bigint);
    RETURN ticket;
END $$;
CREATE FUNCTION api.read_device_diagnosis(p_id uuid) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE w data.device_diagnoses; result jsonb; ts bigint; customer_event uuid;
BEGIN
    SELECT d.* INTO w FROM data.device_diagnoses d JOIN data.iam_users o ON (o.tenant_id,o.id,o.authz_version)=(d.operator_tenant,d.operator_id,d.operator_version) AND o.status
    JOIN data.iam_users c ON (c.tenant_id,c.id,c.authz_version)=(d.customer_id,d.issuer_id,d.issuer_version) AND c.status
    JOIN data.tenants ot ON (ot.id,ot.session_epoch)=(d.operator_tenant,d.operator_epoch) AND ot.enabled
    JOIN data.tenants ct ON (ct.id,ct.session_epoch)=(d.customer_id,d.customer_epoch) AND ct.enabled AND NOT ct.is_system
    WHERE d.id=p_id AND d.operator_tenant=data.session_tenant() AND d.operator_id=current_setting('adms.actor_id',true) AND d.closed_at IS NULL AND d.expires_at>clock_timestamp() FOR UPDATE OF d FOR SHARE OF o,c,ot,ct;
    IF NOT FOUND OR NOT data.has_diagnosis_grant('GET:/api/v1/user-center/device-diagnoses/{id}/status',NULL) THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.tenant_id',w.customer_id::text,true),set_config('adms.actor_id',w.issuer_id,true);
    PERFORM data.lock_diagnosis_asset(w.device_id,w.ownership_version);
    IF NOT data.has_diagnosis_grant('POST:/api/v1/user-center/device-diagnoses',w.device_id) THEN RAISE insufficient_privilege; END IF;
    SELECT jsonb_build_object('name',name,'status',status,'checkedAt',status_checked_at,'expiresAt',w.expires_at) INTO STRICT result FROM data.devices WHERE tenant_id=w.customer_id AND id=w.device_id;
    IF w.opened_at IS NULL THEN
        UPDATE data.device_diagnoses SET opened_at=clock_timestamp() WHERE id=w.id;
        INSERT INTO data.tenant_notices(tenant_id,diagnosis_id,audience,user_target,title,body)
        SELECT w.customer_id,w.id,'user',recipients.id,'设备只读诊断已开始：'||w.device_id,
            format('诊断员 [%s]%s 已按工单 %s 查看设备 %s 的状态。',ot.code,o.username,w.id,w.device_id)
        FROM (SELECT w.issuer_id AS id UNION
            SELECT u.id FROM data.iam_users u
            JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id)=(u.tenant_id,u.id)
            JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id) AND r.status AND r.system_builtin AND r.code='admin'
            JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id) AND g.status
            JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
            WHERE u.tenant_id=w.customer_id AND u.status) recipients
        JOIN data.iam_users o ON o.id=w.operator_id AND o.tenant_id=w.operator_tenant JOIN data.tenants ot ON ot.id=o.tenant_id;
    END IF;
    PERFORM set_config('adms.tenant_id',w.operator_tenant::text,true),set_config('adms.actor_id',w.operator_id,true);
    IF w.expires_at<=clock_timestamp() THEN RAISE insufficient_privilege; END IF;
    ts:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
    PERFORM audit.append_command_audit('diagnosis.status.read','device_diagnosis',w.id::text,jsonb_build_object('deviceId',w.device_id),ts);
    IF w.customer_id<>w.operator_tenant THEN
        PERFORM set_config('adms.tenant_id',w.customer_id::text,true);
        customer_event:=audit.append_command_audit('diagnosis.status.read','device_diagnosis',w.id::text,jsonb_build_object('deviceId',w.device_id),ts);
        UPDATE audit.audit_event e SET actor_tenant_id=t.id,actor_tenant_code=t.code,actor_login_name=u.username
          FROM data.tenants t JOIN data.iam_users u ON u.tenant_id=t.id WHERE e.event_id=customer_event AND t.id=w.operator_tenant AND u.id=w.operator_id;
        PERFORM set_config('adms.tenant_id',w.operator_tenant::text,true);
    END IF;
    RETURN result;
END $$;
CREATE FUNCTION api.close_device_diagnosis(p_id uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    UPDATE data.device_diagnoses SET closed_at=clock_timestamp() WHERE id=p_id AND closed_at IS NULL AND
        ((customer_id=data.session_tenant() AND issuer_id=current_setting('adms.actor_id',true)) OR (operator_tenant=data.session_tenant() AND operator_id=current_setting('adms.actor_id',true)));
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM audit.append_command_audit('diagnosis.closed','device_diagnosis',p_id::text,'{}'::jsonb,(extract(epoch FROM clock_timestamp())*1000)::bigint); RETURN true;
END $$;
REVOKE ALL ON FUNCTION api.issue_device_diagnosis(text,text,text,text,bigint,bigint),api.read_device_diagnosis(uuid),api.close_device_diagnosis(uuid) FROM PUBLIC;

-- 列表只展示双方各自的工单收件箱；不在列表中带出观测结果。
CREATE FUNCTION api.my_device_diagnoses(p_limit integer,p_offset bigint) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000000 THEN RAISE invalid_parameter_value; END IF;
    RETURN (WITH mine AS MATERIALIZED (SELECT * FROM data.device_diagnoses WHERE
        (customer_id=data.session_tenant() AND issuer_id=current_setting('adms.actor_id',true)) OR
        (operator_tenant=data.session_tenant() AND operator_id=current_setting('adms.actor_id',true))),
        page AS (SELECT * FROM mine ORDER BY issued_at DESC,id DESC LIMIT p_limit OFFSET p_offset)
        SELECT jsonb_build_object('total',(SELECT count(*) FROM mine),'list',coalesce(jsonb_agg(jsonb_build_object('id',p.id,
            'customer',ct.code,'operator',ot.code||'/'||u.username,'received',p.operator_id=current_setting('adms.actor_id',true),
            'deviceId',p.device_id,'openedAt',p.opened_at,'expiresAt',p.expires_at,'state',CASE WHEN p.closed_at IS NOT NULL THEN 'closed' WHEN p.expires_at<=clock_timestamp() THEN 'expired' ELSE 'open' END)
            ORDER BY p.issued_at DESC,p.id DESC),'[]'::jsonb)) FROM page p JOIN data.tenants ct ON ct.id=p.customer_id
            JOIN data.tenants ot ON ot.id=p.operator_tenant JOIN data.iam_users u ON u.id=p.operator_id);
END $$;
REVOKE ALL ON FUNCTION api.my_device_diagnoses(integer,bigint) FROM PUBLIC;
