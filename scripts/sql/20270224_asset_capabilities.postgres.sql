-- 工单本身即申请记录，审批后才可消费。委托不会改变双方的角色或原有资产授权。
CREATE TABLE data.asset_capabilities (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),tenant_id uuid NOT NULL DEFAULT data.session_tenant(),
    kind text NOT NULL CHECK(kind IN ('delegation','work_order')),device_id varchar(64) NOT NULL,
    action text NOT NULL CHECK(action IN ('read','connect')),protocol text NOT NULL DEFAULT '',
    issuer_id varchar(64) NOT NULL,executor_id varchar(64) NOT NULL CHECK(issuer_id<>executor_id),
    issuer_version bigint NOT NULL,executor_version bigint NOT NULL,ownership_version bigint NOT NULL,tenant_epoch bigint NOT NULL,
    reason text NOT NULL CHECK(length(btrim(reason)) BETWEEN 1 AND 256 AND reason !~ '[[:cntrl:]]'),
    issued_at timestamptz NOT NULL,expires_at timestamptz NOT NULL,approved_at timestamptz,closed_at timestamptz,
    CHECK ((action='read' AND protocol='') OR (action='connect' AND protocol IN ('ssh','rdp','telnet','vnc'))),
    CHECK (expires_at>issued_at AND expires_at<=issued_at+CASE WHEN kind='delegation' THEN interval '168 hours' ELSE interval '24 hours' END),
    FOREIGN KEY (tenant_id,issuer_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,executor_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,device_id) REFERENCES data.devices(tenant_id,id)
);
ALTER TABLE data.asset_capabilities ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.asset_capabilities FORCE ROW LEVEL SECURITY;
CREATE POLICY capability_parties ON data.asset_capabilities TO CURRENT_USER USING (
    tenant_id=data.session_tenant() AND current_setting('adms.actor_id',true) IN (issuer_id,executor_id));
CREATE INDEX live_asset_capabilities ON data.asset_capabilities(tenant_id,executor_id,device_id,expires_at) WHERE closed_at IS NULL;
CREATE INDEX issued_asset_capabilities ON data.asset_capabilities(tenant_id,issuer_id,issued_at DESC,id);
CREATE INDEX received_asset_capabilities ON data.asset_capabilities(tenant_id,executor_id,issued_at DESC,id);

-- 原生范围与 DENY 在同一投影计算，拒绝及冻结仍约束受托方。授权人只能使用原生范围，杜绝转委托。
CREATE FUNCTION data.capability_party(p_device text,p_action text,p_protocol text,p_issuer boolean) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT CASE WHEN p_action='read' THEN
        EXISTS(SELECT FROM data.device_scope_candidates WHERE device_id=p_device AND action='read' AND (native OR NOT p_issuer))
        AND EXISTS(SELECT FROM data.principal_effective_apis WHERE user_id=current_setting('adms.actor_id',true)
            AND api_code='GET:/api/v1/my-assets/devices')
      ELSE EXISTS(SELECT FROM data.remote_role_candidates WHERE id=p_device AND protocol=p_protocol AND can_connect
        AND (native OR NOT p_issuer)) END
$$;
-- 两端执行时的有效权限仍须同时成立，临时切换的主体在函数返回前恢复。
CREATE FUNCTION data.capability_valid(c data.asset_capabilities) RETURNS boolean
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE actor text:=current_setting('adms.actor_id',true); allowed boolean;
BEGIN
    IF c.tenant_id IS DISTINCT FROM data.session_tenant() OR actor IS NULL OR actor NOT IN (c.issuer_id,c.executor_id)
        OR c.closed_at IS NOT NULL OR c.expires_at<=statement_timestamp() THEN RETURN false; END IF;
    IF NOT EXISTS(SELECT FROM data.devices d JOIN data.tenants t ON t.id=d.tenant_id
        JOIN data.iam_users i ON (i.tenant_id,i.id,i.authz_version)=(t.id,c.issuer_id,c.issuer_version) AND i.status
        JOIN data.iam_users e ON (e.tenant_id,e.id,e.authz_version)=(t.id,c.executor_id,c.executor_version) AND e.status
        WHERE (d.tenant_id,d.id,d.ownership_version)=(c.tenant_id,c.device_id,c.ownership_version) AND d.ownership_state='OWNED'
        AND t.enabled AND NOT t.is_system AND t.session_epoch=c.tenant_epoch) THEN RETURN false; END IF;
    PERFORM set_config('adms.actor_id',c.issuer_id,true);
    allowed:=data.capability_party(c.device_id,c.action,c.protocol,true) AND EXISTS (
        SELECT FROM data.principal_effective_apis WHERE user_id=c.issuer_id AND api_code=CASE WHEN c.kind='work_order'
            THEN 'POST:/api/v1/my-assets/capabilities/{id}/approve' ELSE 'POST:/api/v1/my-assets/capabilities' END);
    PERFORM set_config('adms.actor_id',c.executor_id,true);
    allowed:=allowed AND data.capability_party(c.device_id,c.action,c.protocol,false) AND
        (c.kind='delegation' OR EXISTS(SELECT FROM data.principal_effective_apis WHERE user_id=c.executor_id
            AND api_code='POST:/api/v1/my-assets/capabilities'));
    PERFORM set_config('adms.actor_id',actor,true);
    RETURN allowed;
END $$;
REVOKE ALL ON FUNCTION data.capability_party(text,text,text,boolean),data.capability_valid(data.asset_capabilities) FROM PUBLIC;

CREATE FUNCTION api.active_asset_capabilities() RETURNS TABLE(device_id varchar,action text,protocol text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE c data.asset_capabilities;
BEGIN
    FOR c IN SELECT a.* FROM data.asset_capabilities a WHERE a.tenant_id=data.session_tenant()
        AND a.executor_id=current_setting('adms.actor_id',true) AND a.approved_at IS NOT NULL AND a.closed_at IS NULL
        AND a.expires_at>statement_timestamp() LOOP
        IF data.capability_valid(c) THEN device_id:=c.device_id; action:=c.action; protocol:=c.protocol; RETURN NEXT; END IF;
    END LOOP;
END $$;
-- 临时读只扩大设备名册，不能借用设备范围读取告警、录像或变更配置。
CREATE OR REPLACE VIEW data.readable_device_ids WITH (security_invoker=true,security_barrier=true) AS
SELECT s.tenant_id,s.device_id FROM data.current_device_scope s WHERE s.action='read' AND EXISTS (
    SELECT FROM data.principal_effective_apis p WHERE p.user_id=current_setting('adms.actor_id',true)
      AND p.api_code='GET:/api/v1/my-assets/devices')
UNION SELECT data.session_tenant(),c.device_id::varchar(64) FROM api.active_asset_capabilities() c WHERE c.action='read';
CREATE OR REPLACE VIEW data.remote_role_methods WITH (security_invoker=false,security_barrier=true) AS
SELECT r.tenant_id,r.id,r.name,r.group_name,r.protocol,r.position,r.role_id,r.can_connect,
    coalesce(r.can_files AND r.native,false) AS can_files,coalesce(r.can_database AND r.native,false) AS can_database
FROM data.remote_role_candidates r WHERE r.native OR EXISTS(SELECT FROM api.active_asset_capabilities() c
    WHERE (c.device_id,c.protocol,c.action)=(r.id,r.protocol,'connect'));

CREATE OR REPLACE VIEW data.device_method_accounts WITH (security_barrier=true) AS
SELECT b.* FROM data.device_method_bindings b
WHERE EXISTS (SELECT FROM data.principal_role_features f WHERE f.tenant_id=b.tenant_id
        AND f.user_id=current_setting('adms.actor_id',true) AND f.feature_key='asset.credential.use')
  AND (EXISTS (SELECT FROM data.current_device_scope s WHERE (s.tenant_id,s.device_id,s.action)=(b.tenant_id,b.device_id,'connect'))
    OR EXISTS (SELECT FROM api.active_asset_capabilities() c WHERE (c.device_id,c.protocol,c.action)=(b.device_id,b.protocol,'connect')));

CREATE FUNCTION api.create_asset_capability(p_kind text,p_device text,p_partner text,p_action text,p_protocol text,
    p_minutes integer,p_reason text) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=current_setting('adms.actor_id',true); c data.asset_capabilities;
BEGIN
    IF num_nonnulls(p_kind,p_device,p_partner,p_action,p_protocol,p_minutes,p_reason)<>7
        OR p_kind NOT IN ('work_order','delegation') OR p_action NOT IN ('read','connect') OR p_minutes NOT BETWEEN 1 AND 10080
        OR (p_kind='work_order' AND p_minutes>1440) OR p_partner=actor OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256
        OR p_reason ~ '[[:cntrl:]]' OR NOT ((p_action='read' AND p_protocol='') OR (p_action='connect' AND p_protocol IN ('ssh','rdp','telnet','vnc')))
        THEN RAISE invalid_parameter_value; END IF;
    IF NOT EXISTS(SELECT FROM data.principal_effective_apis WHERE user_id=actor AND api_code='POST:/api/v1/my-assets/capabilities')
        THEN RAISE insufficient_privilege; END IF;
    c.kind:=p_kind;c.tenant_id:=data.session_tenant();c.device_id:=p_device;c.action:=p_action;c.protocol:=p_protocol;
    c.issuer_id:=CASE WHEN p_kind='delegation' THEN actor ELSE p_partner END;
    c.executor_id:=CASE WHEN p_kind='delegation' THEN p_partner ELSE actor END;
    c.issued_at:=clock_timestamp();c.expires_at:=c.issued_at+make_interval(mins=>p_minutes);
    SELECT t.session_epoch,d.ownership_version,i.authz_version,e.authz_version
        INTO c.tenant_epoch,c.ownership_version,c.issuer_version,c.executor_version FROM data.devices d
        JOIN data.tenants t ON t.id=d.tenant_id JOIN data.iam_users i ON (i.tenant_id,i.id)=(t.id,c.issuer_id)
        JOIN data.iam_users e ON (e.tenant_id,e.id)=(t.id,c.executor_id)
        WHERE (d.tenant_id,d.id)=(c.tenant_id,c.device_id) FOR SHARE OF d,t,i,e;
    IF NOT FOUND OR NOT data.capability_valid(c) THEN RAISE insufficient_privilege; END IF;
    INSERT INTO data.asset_capabilities(tenant_id,kind,device_id,action,protocol,issuer_id,executor_id,issuer_version,executor_version,
      ownership_version,tenant_epoch,reason,issued_at,expires_at,approved_at)
    VALUES(c.tenant_id,c.kind,c.device_id,c.action,c.protocol,c.issuer_id,c.executor_id,c.issuer_version,c.executor_version,
      c.ownership_version,c.tenant_epoch,btrim(p_reason),c.issued_at,c.expires_at,CASE WHEN p_kind='delegation' THEN c.issued_at END)
    RETURNING id INTO c.id;
    PERFORM audit.append_command_audit('asset.capability.created','asset_capability',c.id::text,
        jsonb_build_object('device',p_device,'action',p_action,'protocol',p_protocol,'issuer',c.issuer_id,'executor',c.executor_id,
            'kind',p_kind,'reason',btrim(p_reason),'expiresAt',c.expires_at),(extract(epoch FROM c.issued_at)*1000)::bigint);
    RETURN c.id;
END $$;

CREATE FUNCTION api.change_asset_capability(p_id uuid,p_approve boolean,p_reason text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE c data.asset_capabilities; actor text:=current_setting('adms.actor_id',true); ts timestamptz:=clock_timestamp();
BEGIN
    IF p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' OR p_approve IS NULL THEN RAISE invalid_parameter_value; END IF;
    SELECT * INTO c FROM data.asset_capabilities WHERE tenant_id=data.session_tenant() AND id=p_id FOR UPDATE;
    IF NOT FOUND OR actor IS NULL OR actor NOT IN (c.issuer_id,c.executor_id) OR NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=actor AND api_code=CASE WHEN p_approve THEN
        'POST:/api/v1/my-assets/capabilities/{id}/approve' ELSE 'POST:/api/v1/my-assets/capabilities/{id}/close' END)
        THEN RAISE insufficient_privilege; END IF;
    IF p_approve THEN
        PERFORM FROM data.devices d JOIN data.tenants t ON t.id=d.tenant_id
          JOIN data.iam_users i ON (i.tenant_id,i.id)=(t.id,c.issuer_id)
          JOIN data.iam_users e ON (e.tenant_id,e.id)=(t.id,c.executor_id)
          WHERE (d.tenant_id,d.id)=(c.tenant_id,c.device_id) FOR SHARE OF d,t,i,e;
        IF c.kind<>'work_order' OR c.issuer_id<>actor OR NOT data.capability_valid(c) THEN RAISE insufficient_privilege; END IF;
        UPDATE data.asset_capabilities SET approved_at=ts WHERE id=p_id AND approved_at IS NULL AND closed_at IS NULL;
    ELSE UPDATE data.asset_capabilities SET closed_at=ts WHERE id=p_id AND closed_at IS NULL; END IF;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM audit.append_command_audit(CASE WHEN p_approve THEN 'asset.capability.approved' ELSE 'asset.capability.closed' END,
        'asset_capability',p_id::text,jsonb_build_object('device',c.device_id,'reason',btrim(p_reason)),(extract(epoch FROM ts)*1000)::bigint);
    RETURN true;
END $$;
CREATE FUNCTION api.my_asset_capabilities(p_after uuid DEFAULT NULL) RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'device',device_id,'action',action,'protocol',protocol,'kind',kind,
        'issuer',issuer_id,'executor',executor_id,'canApprove',issuer_id=current_setting('adms.actor_id',true),
        'state',CASE WHEN closed_at IS NOT NULL THEN 'closed' WHEN expires_at<=statement_timestamp() THEN 'expired'
        WHEN NOT data.capability_valid(c.ticket) THEN 'invalid' WHEN approved_at IS NULL THEN 'pending' ELSE 'approved' END,
        'reason',reason,'expiresAt',expires_at) ORDER BY issued_at DESC,id DESC),'[]')
    FROM (SELECT a.*,a AS ticket FROM data.asset_capabilities a WHERE tenant_id=data.session_tenant() AND
        current_setting('adms.actor_id',true) IN (issuer_id,executor_id) AND (p_after IS NULL OR (a.issued_at,a.id) <
          (SELECT b.issued_at,b.id FROM data.asset_capabilities b WHERE b.tenant_id=data.session_tenant()
            AND b.id=p_after AND current_setting('adms.actor_id',true) IN (b.issuer_id,b.executor_id)))
        ORDER BY issued_at DESC,id DESC LIMIT 21) c
$$;
REVOKE ALL ON FUNCTION api.active_asset_capabilities(),api.create_asset_capability(text,text,text,text,text,integer,text),
    api.change_asset_capability(uuid,boolean,text),api.my_asset_capabilities(uuid) FROM PUBLIC;
