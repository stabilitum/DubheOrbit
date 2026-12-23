CREATE TABLE data.cross_tenant_transfers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    source_id uuid NOT NULL REFERENCES data.tenants(id),
    destination_id uuid NOT NULL REFERENCES data.tenants(id),
    source_epoch bigint NOT NULL,
    destination_epoch bigint NOT NULL,
    device_id text NOT NULL,
    device_version bigint NOT NULL,
    department_id text NOT NULL,
    department_version bigint NOT NULL,
    owner_id text NOT NULL,
    requester text NOT NULL,
    reason text NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','rejected','executed','canceled')),
    source_approver text,
    source_approver_version bigint,
    destination_approver text,
    destination_approver_version bigint,
    new_device_id text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (source_id<>destination_id)
);
CREATE UNIQUE INDEX cross_transfer_one_pending ON data.cross_tenant_transfers(source_id,device_id) WHERE state='pending';
ALTER TABLE data.cross_tenant_transfers ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.cross_tenant_transfers FORCE ROW LEVEL SECURITY;
CREATE POLICY cross_transfer_maintainer ON data.cross_tenant_transfers TO CURRENT_USER USING (true) WITH CHECK (true);

-- 数据库函数属主在资产交接时仅获工单存在性检查所需的读取范围。
CREATE POLICY diagnosis_transfer_check ON data.device_diagnoses FOR SELECT TO CURRENT_USER
  USING (customer_id=data.session_tenant() AND EXISTS (SELECT FROM data.platform_administrators
    WHERE id=current_setting('adms.actor_id',true)));

CREATE FUNCTION data.cross_transfer_owner(realm uuid,person text) RETURNS bigint
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT u.authz_version FROM data.iam_users u
    WHERE (u.tenant_id,u.id)=(realm,person) AND u.status
      AND EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=person
        AND api_code='POST:/api/v1/my-assets/cross-transfers/{id}/review')
      AND data.asset_department_active(realm,data.asset_user_department(realm,person))
      AND EXISTS (SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r
          ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id) AND r.status AND r.tenant_role_key='tenant.owner'
          WHERE (b.tenant_id,b.user_id)=(realm,person) AND data.asset_department_active(realm,b.group_id))
$$;
REVOKE ALL ON FUNCTION data.cross_transfer_owner(uuid,text) FROM PUBLIC;

CREATE FUNCTION api.open_cross_transfer(source uuid,destination uuid,device text,department text,recipient text,reason text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=nullif(current_setting('adms.actor_id',true),''); src bigint; dst bigint; dv bigint; gv bigint; ticket uuid;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor)
        THEN RAISE insufficient_privilege; END IF;
    IF source=destination OR reason IS NULL OR length(btrim(reason)) NOT BETWEEN 1 AND 256 OR reason ~ '[[:cntrl:]]'
        THEN RAISE invalid_parameter_value; END IF;
    PERFORM FROM data.tenants WHERE id IN (source,destination) ORDER BY id FOR UPDATE;
    SELECT session_epoch INTO STRICT src FROM data.tenants WHERE id=source AND enabled AND NOT is_system;
    SELECT session_epoch INTO STRICT dst FROM data.tenants WHERE id=destination AND enabled AND NOT is_system;
    PERFORM set_config('adms.tenant_id',source::text,true);
    SELECT ownership_version INTO STRICT dv FROM data.devices WHERE (tenant_id,id)=(source,device)
      AND ownership_state='OWNED' FOR UPDATE;
    PERFORM set_config('adms.tenant_id',destination::text,true);
    SELECT dept_version INTO STRICT gv FROM data.iam_user_groups WHERE (tenant_id,id)=(destination,department)
      AND data.asset_department_active(destination,department) AND data.asset_owner_eligible(destination,department,recipient);
    INSERT INTO data.cross_tenant_transfers(source_id,destination_id,source_epoch,destination_epoch,device_id,device_version,
        department_id,department_version,owner_id,requester,reason)
      VALUES(source,destination,src,dst,device,dv,department,gv,recipient,actor,btrim(reason)) RETURNING id INTO ticket;
    PERFORM set_config('adms.tenant_id','',true);
    PERFORM audit.append_command_audit('asset.cross_transfer.requested','transfer',ticket::text,
        jsonb_build_object('source',source,'destination',destination,'device',device,'reason',reason),
        (extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN ticket;
END $$;

CREATE FUNCTION api.review_cross_transfer(ticket uuid,consent boolean,note text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true);
    item data.cross_tenant_transfers%ROWTYPE; av bigint;
BEGIN
    IF note IS NULL OR length(btrim(note)) NOT BETWEEN 1 AND 256 OR note ~ '[[:cntrl:]]' OR consent IS NULL
        THEN RAISE invalid_parameter_value; END IF;
    PERFORM FROM data.tenants WHERE id=realm AND enabled AND NOT is_system FOR UPDATE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    SELECT * INTO STRICT item FROM data.cross_tenant_transfers WHERE id=ticket AND realm IN (source_id,destination_id)
       AND state='pending' FOR UPDATE;
    av:=data.cross_transfer_owner(realm,actor);
    IF consent AND realm=item.source_id AND NOT EXISTS (
        SELECT FROM data.device_scope_candidates WHERE tenant_id=realm
            AND device_id=item.device_id AND action='manage' AND native)
        THEN RAISE insufficient_privilege; END IF;
    IF av IS NULL OR NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=actor
        AND api_code='POST:/api/v1/my-assets/cross-transfers/{id}/review') THEN RAISE insufficient_privilege; END IF;
    IF realm=item.source_id AND item.source_approver IS NOT NULL OR realm=item.destination_id AND item.destination_approver IS NOT NULL
        THEN RAISE EXCEPTION '重复审批' USING ERRCODE='AD409'; END IF;
    UPDATE data.cross_tenant_transfers SET
        source_approver=CASE WHEN realm=source_id THEN actor ELSE source_approver END,
        source_approver_version=CASE WHEN realm=source_id THEN av ELSE source_approver_version END,
        destination_approver=CASE WHEN realm=destination_id THEN actor ELSE destination_approver END,
        destination_approver_version=CASE WHEN realm=destination_id THEN av ELSE destination_approver_version END,
        state=CASE WHEN consent THEN 'pending' ELSE 'rejected' END WHERE id=ticket;
    PERFORM audit.append_command_audit('asset.cross_transfer.reviewed','transfer',ticket::text,
        jsonb_build_object('approved',consent,'reason',note),(extract(epoch FROM clock_timestamp())*1000)::bigint);
END $$;

CREATE FUNCTION api.execute_cross_transfer(ticket uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=current_setting('adms.actor_id',true); item data.cross_tenant_transfers%ROWTYPE;
    device data.devices%ROWTYPE; new_id text:=gen_random_uuid()::text; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor)
        THEN RAISE insufficient_privilege; END IF;
    SELECT * INTO STRICT item FROM data.cross_tenant_transfers WHERE id=ticket;
    PERFORM FROM data.tenants WHERE id IN (item.source_id,item.destination_id) ORDER BY id FOR UPDATE;
    SELECT * INTO STRICT item FROM data.cross_tenant_transfers WHERE id=ticket AND state='pending' FOR UPDATE;
    IF item.source_approver IS NULL OR item.destination_approver IS NULL OR item.source_approver=item.destination_approver
       OR NOT EXISTS (SELECT FROM data.tenants WHERE (id,session_epoch)=(item.source_id,item.source_epoch) AND enabled)
       OR NOT EXISTS (SELECT FROM data.tenants WHERE (id,session_epoch)=(item.destination_id,item.destination_epoch) AND enabled)
       THEN RAISE EXCEPTION '审批或租户状态不满足交接条件' USING ERRCODE='AD409'; END IF;
    PERFORM set_config('adms.ownership_ticket',ticket::text,true),set_config('adms.ownership_reason',item.reason,true);
    PERFORM set_config('adms.tenant_id',item.source_id::text,true);
    SELECT * INTO STRICT device FROM data.devices WHERE (tenant_id,id,ownership_version)=(item.source_id,item.device_id,item.device_version)
      AND ownership_state='OWNED' FOR UPDATE;
    -- 使用审批人自己的范围复核显式拒绝，再恢复平台操作者进行交接并署名。
    PERFORM set_config('adms.actor_id',item.source_approver,true);
    IF NOT EXISTS (SELECT FROM data.device_scope_candidates WHERE tenant_id=item.source_id
        AND device_id=item.device_id AND action='manage' AND native) THEN
        RAISE EXCEPTION '来源审批人的设备权限已变化' USING ERRCODE='AD409';
    END IF;
    PERFORM set_config('adms.actor_id',actor,true);
    IF data.cross_transfer_owner(item.source_id,item.source_approver) IS DISTINCT FROM item.source_approver_version
      OR EXISTS (SELECT FROM data.asset_capabilities WHERE tenant_id=item.source_id AND device_id=device.id
          AND kind='work_order' AND closed_at IS NULL AND expires_at>clock_timestamp())
      OR EXISTS (SELECT FROM data.device_diagnoses WHERE customer_id=item.source_id AND device_id=device.id
          AND closed_at IS NULL AND expires_at>clock_timestamp())
      OR EXISTS (SELECT FROM data.department_asset_transfer_items i JOIN data.department_asset_transfers d ON d.id=i.ticket
          WHERE i.tenant_id=item.source_id AND i.device_id=device.id AND d.state='pending')
      OR EXISTS (SELECT FROM data.remote_sessions WHERE tenant_id=item.source_id AND device_id=device.id
          AND state IN ('CREATED','CONNECTING','ACTIVE')) THEN RAISE EXCEPTION '来源设备无法交接' USING ERRCODE='AD409'; END IF;
    UPDATE data.devices SET ownership_state='ARCHIVED' WHERE (tenant_id,id)=(item.source_id,device.id);
    PERFORM set_config('adms.tenant_id',item.destination_id::text,true);
    IF data.cross_transfer_owner(item.destination_id,item.destination_approver) IS DISTINCT FROM item.destination_approver_version
       OR NOT EXISTS (SELECT FROM data.iam_user_groups WHERE (tenant_id,id,dept_version)=
          (item.destination_id,item.department_id,item.department_version))
       OR NOT data.asset_owner_eligible(item.destination_id,item.department_id,item.owner_id)
       THEN RAISE EXCEPTION '目标部门或接收人已变更' USING ERRCODE='AD409'; END IF;
    PERFORM api.create_device(new_id,device.name,device.type,'offline',device.ip,device.ssh_port,NULL,NULL,'pending',
       device.protocol,true,NULL,NULL,device.description,device.address,NULL,NULL,NULL,ts,item.department_id,item.owner_id,'{}');
    UPDATE data.cross_tenant_transfers SET state='executed',new_device_id=new_id WHERE id=ticket;
    PERFORM set_config('adms.tenant_id','',true),set_config('adms.ownership_ticket','',true),set_config('adms.ownership_reason','',true);
    RETURN new_id;
END $$;
CREATE FUNCTION api.cancel_cross_transfer(ticket uuid,note text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=current_setting('adms.actor_id',true);
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators WHERE id=actor)
        THEN RAISE insufficient_privilege; END IF;
    IF note IS NULL OR length(btrim(note)) NOT BETWEEN 1 AND 256 OR note ~ '[[:cntrl:]]'
        THEN RAISE invalid_parameter_value; END IF;
    UPDATE data.cross_tenant_transfers SET state='canceled' WHERE id=ticket AND state='pending' AND requester=actor;
    IF NOT FOUND THEN RAISE no_data_found; END IF;
    PERFORM audit.append_command_audit('asset.cross_transfer.canceled','transfer',ticket::text,
        jsonb_build_object('reason',btrim(note)),(extract(epoch FROM clock_timestamp())*1000)::bigint);
END $$;
REVOKE ALL ON FUNCTION api.cancel_cross_transfer(uuid,text) FROM PUBLIC;

CREATE FUNCTION api.cross_transfer_page(cursor_id uuid,row_limit integer) RETURNS SETOF jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true); platform boolean;
BEGIN
    IF row_limit IS NULL OR row_limit NOT BETWEEN 1 AND 100 THEN RAISE invalid_parameter_value; END IF;
    platform:=realm IS NULL AND EXISTS (SELECT FROM data.platform_administrators WHERE id=actor);
    IF NOT platform AND (data.cross_transfer_owner(realm,actor) IS NULL OR NOT EXISTS
       (SELECT FROM data.principal_effective_apis WHERE user_id=actor AND api_code='GET:/api/v1/my-assets/cross-transfers'))
       THEN RAISE insufficient_privilege; END IF;
    RETURN QUERY SELECT jsonb_build_object('id',t.id,'source',s.code,'destination',d.code,'device',t.device_id,
      'owner',t.owner_id,'department',t.department_id,'reason',t.reason,'state',t.state,
      'sourceApproved',t.source_approver IS NOT NULL,'destinationApproved',t.destination_approver IS NOT NULL,
      'canApprove',t.state='pending' AND (realm=t.source_id AND t.source_approver IS NULL
        OR realm=t.destination_id AND t.destination_approver IS NULL),
      'canCancel',platform AND t.state='pending' AND t.requester=actor,
      'canExecute',platform AND t.state='pending' AND t.source_approver IS NOT NULL AND t.destination_approver IS NOT NULL,
      'newDeviceId',t.new_device_id)
    FROM data.cross_tenant_transfers t JOIN data.tenants s ON s.id=t.source_id JOIN data.tenants d ON d.id=t.destination_id
    WHERE (platform OR realm IN (t.source_id,t.destination_id)) AND (cursor_id IS NULL OR t.id>cursor_id)
    ORDER BY t.id LIMIT row_limit;
END $$;
REVOKE ALL ON FUNCTION api.cross_transfer_page(uuid,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION api.open_cross_transfer(uuid,uuid,text,text,text,text),api.review_cross_transfer(uuid,boolean,text),
    api.execute_cross_transfer(uuid) FROM PUBLIC;
