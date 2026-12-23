-- 审批记录保存当时的身份和归属版本，账号调岗或设备变更后不能复用旧审批。
CREATE TABLE data.department_asset_transfers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL DEFAULT data.session_tenant() REFERENCES data.tenants(id),
    target_department text NOT NULL,
    target_owner text NOT NULL,
    requester text NOT NULL,
    manager_request boolean NOT NULL,
    needs_admin boolean NOT NULL,
    reason text NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','executed','rejected')),
    manager_approval text,
    admin_approval text,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE (tenant_id,id),
    CHECK (requester IS DISTINCT FROM manager_approval AND requester IS DISTINCT FROM admin_approval),
    CHECK (admin_approval IS NULL OR (needs_admin AND admin_approval IS DISTINCT FROM manager_approval))
);
CREATE INDEX department_transfer_page ON data.department_asset_transfers(tenant_id,id);
CREATE TABLE data.department_asset_transfer_items (
    tenant_id uuid NOT NULL DEFAULT data.session_tenant(),
    ticket uuid NOT NULL,
    device_id text NOT NULL,
    source_department text NOT NULL,
    ownership_version bigint NOT NULL CHECK (ownership_version>0),
    PRIMARY KEY (ticket,device_id),
    FOREIGN KEY (tenant_id,ticket) REFERENCES data.department_asset_transfers(tenant_id,id)
);
-- 即使运行账号获得 data 全表 SELECT，也须通过受限接口读取工单。
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['department_asset_transfers','department_asset_transfer_items'] LOOP
        EXECUTE format('ALTER TABLE data.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format('ALTER TABLE data.%I FORCE ROW LEVEL SECURITY',t);
        EXECUTE format('CREATE POLICY transfer_realm ON data.%I TO %I USING (tenant_id=data.session_tenant())',t,current_user);
    END LOOP;
END $$;

CREATE FUNCTION data.transfer_role(p_actor text,endpoint text,roles text[]) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT current_setting('adms.platform_scope',true) IS DISTINCT FROM 'true'
      AND data.asset_department_active(data.session_tenant(),data.asset_user_department(data.session_tenant(),p_actor))
      AND EXISTS (
        SELECT FROM data.principal_role_features f
        JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
        JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id,b.role_id)=(f.tenant_id,f.user_id,f.role_id)
        JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,endpoint)
        JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(r.id,endpoint)
        JOIN data.principal_effective_apis a ON (a.user_id,a.api_code)=(p_actor,endpoint)
        WHERE (f.tenant_id,f.user_id)=(data.session_tenant(),p_actor) AND r.tenant_role_key=ANY(roles)
          AND data.asset_department_active(f.tenant_id,b.group_id)
      )
$$;

-- 此内部检查仅切换只读的授权主体，以同一套范围和 DENY 规则复验发起人及执行人。
-- 正常返回前恢复调用方的操作者。抛错时事务回滚临时设置，写入与审计使用实际执行人。
CREATE FUNCTION data.check_department_transfer_item(p_actor text,endpoint text,is_manager boolean,
    device_key text,expected bigint,destination text) RETURNS text
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE d data.devices%ROWTYPE; realm uuid:=data.session_tenant();
    previous_actor text:=current_setting('adms.actor_id',true);
BEGIN
    PERFORM set_config('adms.actor_id',p_actor,true);
    IF NOT EXISTS (SELECT FROM data.asset_creation_departments WHERE (tenant_id,id)=(realm,destination))
       OR NOT data.lock_device_action(device_key,endpoint,'manage') THEN RAISE insufficient_privilege; END IF;
    SELECT * INTO STRICT d FROM data.devices WHERE (tenant_id,id)=(realm,device_key);
    IF d.ownership_state<>'OWNED' OR d.ownership_version<>expected THEN
        RAISE EXCEPTION '资产归属已变化' USING ERRCODE='AD409';
    END IF;
    IF d.department_id=destination THEN RAISE invalid_parameter_value; END IF;
    IF NOT data.asset_department_active(realm,d.department_id)
       OR (is_manager AND data.asset_user_department(realm,p_actor) IS DISTINCT FROM d.department_id) THEN
        RAISE insufficient_privilege;
    END IF;
    PERFORM set_config('adms.actor_id',coalesce(previous_actor,''),true);
    RETURN d.department_id;
END $$;

CREATE FUNCTION api.request_department_asset_transfer(destination text,recipient text,devices text[],
    versions bigint[],explanation text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=nullif(current_setting('adms.actor_id',true),''); realm uuid:=data.session_tenant();
    endpoint constant text:='POST:/api/v1/my-assets/department-transfers';
    manager boolean; ticket_id uuid; item record; source text;
BEGIN
    IF num_nonnulls(destination,recipient,devices,versions,explanation)<>5 OR cardinality(devices) NOT BETWEEN 1 AND 100
      OR cardinality(devices)<>cardinality(versions) OR array_ndims(devices)<>1 OR array_ndims(versions)<>1
      OR cardinality(devices)<>(SELECT count(DISTINCT id) FROM unnest(devices) id)
      OR EXISTS (SELECT FROM unnest(versions) v WHERE v IS NULL OR v<1)
      OR length(btrim(explanation)) NOT BETWEEN 1 AND 256 OR explanation ~ '[[:cntrl:]]' THEN
        RAISE invalid_parameter_value; END IF;
    PERFORM FROM data.tenants WHERE id=realm AND enabled AND NOT is_system FOR UPDATE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    manager:=NOT data.transfer_role(actor,endpoint,ARRAY['tenant.owner','tenant.admin']);
    IF manager AND (cardinality(devices)>1 OR NOT data.transfer_role(actor,endpoint,ARRAY['dept.manager'])) THEN
        RAISE insufficient_privilege; END IF;
    IF NOT data.asset_owner_eligible(realm,destination,recipient) THEN RAISE invalid_parameter_value; END IF;
    INSERT INTO data.department_asset_transfers(target_department,target_owner,requester,manager_request,needs_admin,reason)
        VALUES(destination,recipient,actor,manager,manager OR cardinality(devices)>1,btrim(explanation)) RETURNING id INTO ticket_id;
    FOR item IN SELECT * FROM unnest(devices,versions) AS x(id,version) ORDER BY id LOOP
        source:=data.check_department_transfer_item(actor,endpoint,manager,item.id,item.version,destination);
        INSERT INTO data.department_asset_transfer_items(ticket,device_id,source_department,ownership_version)
            VALUES(ticket_id,item.id,source,item.version);
    END LOOP;
    PERFORM audit.append_command_audit('asset.transfer.requested','transfer',ticket_id::text,
        jsonb_build_object('tenantId',realm,'targetDepartment',destination,'ownerId',recipient,'deviceIds',devices,
            'reason',btrim(explanation)),(extract(epoch FROM statement_timestamp())*1000)::bigint);
    RETURN ticket_id;
END $$;

CREATE FUNCTION data.can_review_department_transfer(t data.department_asset_transfers,reviewer text,slot text)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT reviewer IS NOT NULL AND t.requester<>reviewer AND CASE slot
      WHEN 'manager' THEN data.transfer_role(reviewer,'POST:/api/v1/my-assets/department-transfers/{id}/review',
          ARRAY['dept.manager']) AND data.asset_user_department(t.tenant_id,reviewer)=t.target_department
      WHEN 'admin' THEN t.needs_admin AND data.transfer_role(reviewer,
          'POST:/api/v1/my-assets/department-transfers/{id}/review',ARRAY['tenant.admin'])
      ELSE false END
$$;

CREATE FUNCTION api.review_department_asset_transfer(ticket_id uuid,slot text,approve boolean,explanation text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=nullif(current_setting('adms.actor_id',true),''); realm uuid:=data.session_tenant(); t data.department_asset_transfers;
BEGIN
    IF num_nonnulls(slot,approve,explanation)<>3 OR slot NOT IN ('admin','manager')
      OR length(btrim(explanation)) NOT BETWEEN 1 AND 256 OR explanation ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    PERFORM FROM data.tenants WHERE id=realm AND enabled AND NOT is_system FOR UPDATE;
    SELECT * INTO t FROM data.department_asset_transfers WHERE (tenant_id,id)=(realm,ticket_id) FOR UPDATE;
    IF NOT FOUND OR data.can_review_department_transfer(t,actor,slot) IS NOT TRUE THEN RAISE insufficient_privilege; END IF;
    IF t.state<>'pending' OR actor IN (coalesce(t.manager_approval,''),coalesce(t.admin_approval,''))
      OR (slot='admin' AND t.admin_approval IS NOT NULL) OR (slot='manager' AND t.manager_approval IS NOT NULL) THEN
        RAISE EXCEPTION '工单审批已变化' USING ERRCODE='AD409'; END IF;
    UPDATE data.department_asset_transfers SET
        manager_approval=CASE WHEN approve AND slot='manager' THEN actor ELSE manager_approval END,
        admin_approval=CASE WHEN approve AND slot='admin' THEN actor ELSE admin_approval END,
        state=CASE WHEN approve THEN state ELSE 'rejected' END
        WHERE id=ticket_id RETURNING state INTO t.state;
    PERFORM audit.append_command_audit(CASE WHEN approve THEN 'asset.transfer.approved' ELSE 'asset.transfer.rejected' END,
        'transfer',ticket_id::text,jsonb_build_object('tenantId',realm,'slot',slot,'reason',btrim(explanation)),
        (extract(epoch FROM statement_timestamp())*1000)::bigint);
    RETURN t.state;
END $$;

CREATE FUNCTION api.execute_department_asset_transfer(ticket_id uuid) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=nullif(current_setting('adms.actor_id',true),''); realm uuid:=data.session_tenant();
    endpoint constant text:='POST:/api/v1/my-assets/department-transfers/{id}/execute';
    previous_ticket text:=current_setting('adms.ownership_ticket',true);
    previous_reason text:=current_setting('adms.ownership_reason',true);
    request_api constant text:='POST:/api/v1/my-assets/department-transfers';
    t data.department_asset_transfers; item data.department_asset_transfer_items; moved integer:=0;
BEGIN
    PERFORM FROM data.tenants WHERE id=realm AND enabled AND NOT is_system FOR UPDATE;
    IF NOT FOUND OR NOT data.transfer_role(actor,endpoint,ARRAY['tenant.owner','tenant.admin']) THEN
        RAISE insufficient_privilege; END IF;
    SELECT * INTO t FROM data.department_asset_transfers WHERE (tenant_id,id)=(realm,ticket_id) FOR UPDATE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    IF t.state<>'pending' OR data.can_review_department_transfer(t,t.manager_approval,'manager') IS NOT TRUE
      OR (t.needs_admin AND data.can_review_department_transfer(t,t.admin_approval,'admin') IS NOT TRUE)
      OR NOT data.transfer_role(t.requester,request_api,CASE WHEN t.manager_request THEN ARRAY['dept.manager']
        ELSE ARRAY['tenant.owner','tenant.admin'] END) OR NOT data.asset_owner_eligible(realm,t.target_department,t.target_owner)
      THEN RAISE EXCEPTION '工单状态或相关人员的资格已变化' USING ERRCODE='AD409'; END IF;
    PERFORM set_config('adms.ownership_ticket',ticket_id::text,true);
    PERFORM set_config('adms.ownership_reason',t.reason,true);
    FOR item IN SELECT * FROM data.department_asset_transfer_items WHERE ticket=ticket_id ORDER BY device_id LOOP
        IF data.check_department_transfer_item(t.requester,request_api,t.manager_request,item.device_id,item.ownership_version,
            t.target_department)<>item.source_department THEN RAISE EXCEPTION '来源部门已变化' USING ERRCODE='AD409'; END IF;
        PERFORM data.check_department_transfer_item(actor,endpoint,false,item.device_id,item.ownership_version,t.target_department);
        DELETE FROM data.asset_co_owners c WHERE (c.tenant_id,c.device_id)=(realm,item.device_id)
          AND (c.user_id=t.target_owner OR NOT data.asset_owner_eligible(realm,t.target_department,c.user_id));
        UPDATE data.devices SET department_id=t.target_department,owner_id=t.target_owner,group_name='DEFAULT',
            custodian_id=NULL,interim_until=NULL WHERE (tenant_id,id)=(realm,item.device_id);
        -- 迁入后生效的部门及分组拒绝也不能被转移绕开。
        IF NOT EXISTS (SELECT FROM data.current_device_scope s WHERE (s.tenant_id,s.device_id,s.action)=(realm,item.device_id,'manage'))
          THEN RAISE insufficient_privilege; END IF;
        moved:=moved+1;
    END LOOP;
    UPDATE data.department_asset_transfers SET state='executed' WHERE id=ticket_id;
    PERFORM audit.append_command_audit('asset.transfer.executed','transfer',ticket_id::text,
        jsonb_build_object('tenantId',realm,'count',moved,'reason',t.reason),(extract(epoch FROM statement_timestamp())*1000)::bigint);
    PERFORM set_config('adms.ownership_ticket',coalesce(previous_ticket,''),true),
        set_config('adms.ownership_reason',coalesce(previous_reason,''),true);
    RETURN moved;
END $$;

CREATE FUNCTION api.list_department_asset_transfers(after_id uuid,page_size int) RETURNS SETOF jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=nullif(current_setting('adms.actor_id',true),''); realm uuid:=data.session_tenant();
    endpoint constant text:='GET:/api/v1/my-assets/department-transfers'; wide boolean;
BEGIN
    IF page_size IS NULL OR page_size NOT BETWEEN 1 AND 100 THEN RAISE invalid_parameter_value; END IF;
    wide:=data.transfer_role(actor,endpoint,ARRAY['tenant.owner','tenant.admin']);
    IF NOT wide AND NOT data.transfer_role(actor,endpoint,ARRAY['dept.manager']) THEN RAISE insufficient_privilege; END IF;
    RETURN QUERY SELECT jsonb_build_object('id',t.id,'targetDepartmentId',t.target_department,'ownerId',t.target_owner,
        'requesterId',t.requester,'reason',t.reason,'state',t.state,'adminRequired',t.needs_admin,
        'managerApproval',t.manager_approval,'adminApproval',t.admin_approval,'createdAt',t.created_at,
        'devices',(SELECT jsonb_agg(jsonb_build_object('deviceId',i.device_id,'sourceDepartmentId',i.source_department,
            'ownershipVersion',i.ownership_version) ORDER BY i.device_id) FROM data.department_asset_transfer_items i WHERE i.ticket=t.id))
        FROM data.department_asset_transfers t WHERE t.tenant_id=realm AND (after_id IS NULL OR t.id>after_id)
          AND (wide OR t.target_department=data.asset_user_department(realm,actor) OR (t.requester=actor AND EXISTS (
             SELECT FROM data.department_asset_transfer_items i WHERE i.ticket=t.id AND i.source_department=data.asset_user_department(realm,actor))))
        ORDER BY t.id LIMIT page_size;
END $$;
REVOKE ALL ON FUNCTION data.transfer_role(text,text,text[]),data.check_department_transfer_item(text,text,boolean,text,bigint,text),
    data.can_review_department_transfer(data.department_asset_transfers,text,text),
    api.request_department_asset_transfer(text,text,text[],bigint[],text),api.review_department_asset_transfer(uuid,text,boolean,text),
    api.execute_department_asset_transfer(uuid),api.list_department_asset_transfers(uuid,int) FROM PUBLIC;
