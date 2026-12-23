-- 每张工单最多一份当前报告；每次重新拟定都会更换不可复用的版本号，旧内容保留在操作审计。
ALTER TABLE data.device_diagnoses ADD COLUMN report_id uuid, ADD COLUMN rule_id text,
    ADD COLUMN rule_name text, ADD COLUMN rule_revision bigint, ADD COLUMN old_seconds integer,
    ADD COLUMN new_seconds integer, ADD COLUMN approved_at timestamptz, ADD COLUMN execution_refused boolean NOT NULL DEFAULT false, ADD COLUMN applied_revision bigint,
    ADD CONSTRAINT diagnosis_report_payload CHECK((report_id IS NULL AND rule_id IS NULL AND rule_name IS NULL AND rule_revision IS NULL
        AND old_seconds IS NULL AND new_seconds IS NULL AND approved_at IS NULL AND applied_revision IS NULL) OR
        (report_id IS NOT NULL AND rule_id IS NOT NULL AND rule_name IS NOT NULL AND rule_revision IS NOT NULL AND rule_revision>=0
        AND old_seconds IS NOT NULL AND new_seconds IS NOT NULL AND old_seconds BETWEEN 60 AND 7200 AND new_seconds BETWEEN 60 AND 7200
        AND old_seconds<>new_seconds AND (approved_at IS NOT NULL OR applied_revision IS NULL)));
-- 只存执行对账所需的定位信息；运行账号不能直接读取后台队列。
CREATE TABLE data.nodata_pending_dispatch (
    report_id uuid PRIMARY KEY, ticket_id uuid NOT NULL UNIQUE REFERENCES data.device_diagnoses(id) ON DELETE RESTRICT,
    operator_tenant uuid NOT NULL, operator_id text NOT NULL, until_ms bigint NOT NULL
);
ALTER TABLE data.nodata_pending_dispatch ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.nodata_pending_dispatch FORCE ROW LEVEL SECURITY;
CREATE POLICY nodata_queue_owner ON data.nodata_pending_dispatch TO CURRENT_USER USING(true) WITH CHECK(true);
CREATE INDEX nodata_dispatch_due ON data.nodata_pending_dispatch(until_ms,report_id);
-- 已确认关闭意味着执行面也已给出终局结果。未发起分发的工单不依赖插件即可关闭。
CREATE FUNCTION data.guard_nodata_dispatch() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF (NEW.closed_at,NEW.report_id) IS DISTINCT FROM (OLD.closed_at,OLD.report_id) AND EXISTS(SELECT FROM data.nodata_pending_dispatch WHERE ticket_id=OLD.id) THEN RAISE lock_not_available; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER guard_nodata_dispatch BEFORE UPDATE OF closed_at,report_id ON data.device_diagnoses FOR EACH ROW EXECUTE FUNCTION data.guard_nodata_dispatch();
-- 签发人是这张工单的具名客户审批人。变更还要求他在同一角色下拥有此次设备的签发、管理和触发规则编辑许可。
CREATE FUNCTION data.lock_nodata_diagnosis(p_id uuid,p_customer boolean) RETURNS data.device_diagnoses
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE w data.device_diagnoses%ROWTYPE; realm uuid:=data.session_tenant(); actor text:=current_setting('adms.actor_id',true);
BEGIN
    SELECT d.* INTO w FROM data.device_diagnoses d JOIN data.iam_users o ON (o.tenant_id,o.id,o.authz_version)=(d.operator_tenant,d.operator_id,d.operator_version) AND o.status
      JOIN data.iam_users c ON (c.tenant_id,c.id,c.authz_version)=(d.customer_id,d.issuer_id,d.issuer_version) AND c.status
      JOIN data.tenants ot ON (ot.id,ot.session_epoch)=(d.operator_tenant,d.operator_epoch) AND ot.enabled
      JOIN data.tenants ct ON (ct.id,ct.session_epoch)=(d.customer_id,d.customer_epoch) AND ct.enabled AND NOT ct.is_system
      WHERE d.id=p_id AND CASE WHEN p_customer THEN (d.customer_id,d.issuer_id)=(realm,actor) ELSE (d.operator_tenant,d.operator_id)=(realm,actor) END
      AND d.closed_at IS NULL FOR UPDATE OF d FOR SHARE OF o,c,ot,ct;
    IF NOT FOUND OR w.expires_at<=clock_timestamp() THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.tenant_id',w.operator_tenant::text,true),set_config('adms.actor_id',w.operator_id,true);
    IF NOT data.has_diagnosis_grant('GET:/api/v1/user-center/device-diagnoses/{id}/status',NULL) THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.tenant_id',w.customer_id::text,true),set_config('adms.actor_id',w.issuer_id,true);
    PERFORM data.lock_diagnosis_asset(w.device_id,w.ownership_version);
    IF NOT data.has_diagnosis_grant('POST:/api/v1/user-center/device-diagnoses',w.device_id) THEN RAISE insufficient_privilege; END IF;
    PERFORM FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id) AND r.status
      JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id) AND g.status
      JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
      WHERE b.tenant_id=w.customer_id AND b.user_id=w.issuer_id AND NOT EXISTS (
        SELECT FROM (VALUES ('feature.system.diagnostics.approve','POST:/api/v1/user-center/device-diagnoses'),
          ('feature.my-assets.device-management.manage','GET:/api/v1/my-assets/devices/{id}/monitoring'),
          ('feature.alert-panel.trigger-rules.manage','POST:/api/v1/snmp/triggers')) x(feature,endpoint)
        WHERE NOT EXISTS (SELECT FROM data.iam_role_feature_grants f JOIN data.iam_feature_api_links l ON l.feature_key=f.feature_key
          JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(f.role_id,l.api_code)
          JOIN data.tenants t ON t.id=w.customer_id JOIN data.tenant_package_features pf ON (pf.package_id,pf.feature_key)=(t.package_id,f.feature_key)
          WHERE f.role_id=r.id AND (f.feature_key,l.api_code)=(x.feature,x.endpoint) FOR SHARE OF f,l,e,pf)) FOR SHARE OF b,r,g,m;
    IF NOT FOUND OR w.expires_at<=clock_timestamp() THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.tenant_id',realm::text,true),set_config('adms.actor_id',actor,true);
    RETURN w;
END $$;
REVOKE ALL ON FUNCTION data.lock_nodata_diagnosis(uuid,boolean) FROM PUBLIC;
CREATE FUNCTION api.nodata_diagnosis_target(p_id uuid) RETURNS TABLE(realm uuid,device text) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT w.customer_id,w.device_id FROM data.lock_nodata_diagnosis(p_id,false) w;
$$;
CREATE FUNCTION api.nodata_report(p_id uuid,p_customer boolean) RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT jsonb_build_object('version',w.report_id,'ruleId',w.rule_id,'ruleName',w.rule_name,'oldSeconds',w.old_seconds,'newSeconds',w.new_seconds,
        'approved',w.approved_at IS NOT NULL,'applied',w.applied_revision IS NOT NULL,'refused',w.execution_refused,
        'pending',EXISTS(SELECT FROM data.nodata_pending_dispatch WHERE ticket_id=w.id)) FROM data.lock_nodata_diagnosis(p_id,p_customer) w;
$$;
-- 双方各自的审计视图保留同一报告版本和真实操作者；同租户时只记一次。
CREATE FUNCTION data.audit_nodata_report(w data.device_diagnoses,p_event text,p_details jsonb) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); other_realm uuid; actor text:=current_setting('adms.actor_id',true);
    ts bigint:=floor(extract(epoch FROM clock_timestamp())*1000)::bigint; event uuid;
BEGIN
    PERFORM audit.append_command_audit(p_event,'device_diagnosis',w.id::text,p_details,ts);
    IF w.customer_id=w.operator_tenant THEN RETURN; END IF;
    other_realm:=CASE WHEN realm=w.customer_id THEN w.operator_tenant ELSE w.customer_id END;
    PERFORM set_config('adms.tenant_id',other_realm::text,true);
    event:=audit.append_command_audit(p_event,'device_diagnosis',w.id::text,p_details,ts);
    UPDATE audit.audit_event e SET actor_tenant_id=t.id,actor_tenant_code=t.code,actor_login_name=u.username
      FROM data.tenants t JOIN data.iam_users u ON u.tenant_id=t.id WHERE e.event_id=event AND t.id=realm AND u.id=actor;
    PERFORM set_config('adms.tenant_id',realm::text,true);
END $$;
REVOKE ALL ON FUNCTION data.audit_nodata_report(data.device_diagnoses,text,jsonb) FROM PUBLIC;
CREATE FUNCTION api.propose_nodata_report(p_id uuid,p_previous uuid,p_rule text,p_name text,p_revision bigint,p_old integer,p_new integer) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE w data.device_diagnoses%ROWTYPE:=data.lock_nodata_diagnosis(p_id,false); v uuid:=gen_random_uuid();
BEGIN
    IF w.report_id IS DISTINCT FROM p_previous OR w.applied_revision IS NOT NULL THEN RAISE serialization_failure; END IF;
    IF NOT audit.is_safe_token(p_rule,64) OR NOT audit.is_bounded_text(p_name,255) OR p_revision IS NULL OR p_revision<0 OR p_old IS NULL OR p_new IS NULL
        OR p_old NOT BETWEEN 60 AND 7200 OR p_new NOT BETWEEN 60 AND 7200 OR p_old=p_new THEN RAISE invalid_parameter_value; END IF;
    UPDATE data.device_diagnoses SET report_id=v,rule_id=p_rule,rule_name=p_name,rule_revision=p_revision,old_seconds=p_old,new_seconds=p_new,approved_at=NULL,execution_refused=false WHERE id=p_id;
    PERFORM data.audit_nodata_report(w,'diagnosis.nodata.proposed',jsonb_build_object('version',v,'deviceId',w.device_id,'ruleId',p_rule,'revision',p_revision,'before',p_old,'after',p_new));
    RETURN v;
END $$;
CREATE FUNCTION api.approve_nodata_report(p_id uuid,p_version uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE w data.device_diagnoses%ROWTYPE:=data.lock_nodata_diagnosis(p_id,true);
BEGIN
    IF p_version IS NULL OR w.report_id IS DISTINCT FROM p_version OR w.approved_at IS NOT NULL THEN RAISE serialization_failure; END IF;
    UPDATE data.device_diagnoses SET approved_at=clock_timestamp() WHERE id=p_id;
    PERFORM data.audit_nodata_report(w,'diagnosis.nodata.approved',jsonb_build_object('version',p_version,'deviceId',w.device_id,'ruleId',w.rule_id,'before',w.old_seconds,'after',w.new_seconds));
END $$;
CREATE FUNCTION data.nodata_execution_payload(p_id uuid,p_version uuid) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE w data.device_diagnoses%ROWTYPE:=data.lock_nodata_diagnosis(p_id,false);
BEGIN
    IF p_version IS NULL OR w.report_id IS DISTINCT FROM p_version OR w.approved_at IS NULL OR w.applied_revision IS NOT NULL OR w.execution_refused THEN RAISE serialization_failure; END IF;
    RETURN jsonb_build_object('tenant_id',w.customer_id,'report_id',w.report_id,'ticket_id',w.id,'device_id',w.device_id,'rule_id',w.rule_id,
        'revision',w.rule_revision,'old_seconds',w.old_seconds,'new_seconds',w.new_seconds,'executor_id',w.operator_id,'reviewer_id',w.issuer_id,'deadline_ms',floor(extract(epoch FROM w.expires_at)*1000)::bigint);
END $$;
REVOKE ALL ON FUNCTION data.nodata_execution_payload(uuid,uuid),data.guard_nodata_dispatch() FROM PUBLIC;
CREATE FUNCTION api.reserve_nodata_execution(p_id uuid,p_version uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE payload jsonb:=data.nodata_execution_payload(p_id,p_version); w data.device_diagnoses%ROWTYPE;
BEGIN
    INSERT INTO data.nodata_pending_dispatch VALUES(p_version,p_id,data.session_tenant(),current_setting('adms.actor_id',true),
      least((payload->>'deadline_ms')::bigint,floor(extract(epoch FROM clock_timestamp())*1000)::bigint+2000)) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RAISE lock_not_available; END IF;
    SELECT * INTO STRICT w FROM data.device_diagnoses WHERE id=p_id;
    PERFORM data.audit_nodata_report(w,'diagnosis.nodata.dispatched',jsonb_build_object('version',p_version,'ruleId',w.rule_id,'before',w.old_seconds,'after',w.new_seconds));
END $$;
CREATE FUNCTION api.authorize_nodata_execution(p_id uuid,p_version uuid) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE payload jsonb:=data.nodata_execution_payload(p_id,p_version); until_ms bigint;
BEGIN
    SELECT q.until_ms INTO until_ms FROM data.nodata_pending_dispatch q WHERE (q.ticket_id,q.report_id)=(p_id,p_version);
    IF NOT FOUND OR until_ms<=floor(extract(epoch FROM clock_timestamp())*1000)::bigint THEN RAISE serialization_failure; END IF;
    RETURN payload || jsonb_build_object('dispatch_until_ms',until_ms);
END $$;
-- 以下恢复入口仅供无用户上下文的后台对账；不签发执行许可，只允许按已有分发记录封存结果。
CREATE FUNCTION api.pending_nodata_recovery(p_after uuid) RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT report_id FROM data.nodata_pending_dispatch WHERE data.session_tenant() IS NULL AND nullif(current_setting('adms.actor_id',true),'') IS NULL
      AND until_ms < floor(extract(epoch FROM statement_timestamp())*1000)::bigint-5000 AND (p_after IS NULL OR report_id>p_after) ORDER BY report_id LIMIT 32;
$$;
CREATE FUNCTION api.lock_nodata_recovery(p_version uuid) RETURNS TABLE(realm uuid,ticket uuid) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE q data.nodata_pending_dispatch%ROWTYPE;
BEGIN
    IF data.session_tenant() IS NOT NULL OR nullif(current_setting('adms.actor_id',true),'') IS NOT NULL THEN RAISE insufficient_privilege; END IF;
    SELECT * INTO q FROM data.nodata_pending_dispatch WHERE report_id=p_version AND until_ms<floor(extract(epoch FROM clock_timestamp())*1000)::bigint-5000;
    IF NOT FOUND THEN RETURN; END IF;
    PERFORM set_config('adms.tenant_id',q.operator_tenant::text,true),set_config('adms.actor_id',q.operator_id,true);
    RETURN QUERY SELECT d.customer_id,d.id FROM data.device_diagnoses d WHERE (d.id,d.report_id)=(q.ticket_id,p_version) AND d.applied_revision IS NULL AND NOT d.execution_refused FOR UPDATE SKIP LOCKED;
    PERFORM set_config('adms.tenant_id','',true),set_config('adms.actor_id','',true);
END $$;
CREATE FUNCTION api.record_nodata_execution(p_id uuid,p_version uuid,p_revision bigint) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE w data.device_diagnoses%ROWTYPE;
BEGIN
    -- 调用方在同一事务中已锁定权限及工单；记录已发生的执行结果不能因响应抵达时刚好到期而失败。
    UPDATE data.device_diagnoses SET applied_revision=p_revision,execution_refused=(p_revision IS NULL) WHERE id=p_id AND report_id=p_version AND approved_at IS NOT NULL AND applied_revision IS NULL
        AND operator_tenant=data.session_tenant() AND operator_id=current_setting('adms.actor_id',true) AND (p_revision IS NULL OR p_revision>rule_revision) AND EXISTS (SELECT FROM data.nodata_pending_dispatch WHERE (ticket_id,report_id)=(p_id,p_version)) RETURNING * INTO w;
    IF NOT FOUND THEN RAISE serialization_failure; END IF;
    DELETE FROM data.nodata_pending_dispatch WHERE (ticket_id,report_id)=(p_id,p_version);
    PERFORM data.audit_nodata_report(w,CASE WHEN p_revision IS NULL THEN 'diagnosis.nodata.not_applied' ELSE 'diagnosis.nodata.applied' END,jsonb_build_object('version',p_version,'deviceId',w.device_id,'ruleId',w.rule_id,'reviewer',w.issuer_id,'before',w.old_seconds,'after',w.new_seconds,'revision',p_revision));
END $$;
-- 只在函数内借用分发时保存的身份；同一连接的下一条语句仍是无用户上下文。
CREATE FUNCTION api.settle_recovered_nodata(p_version uuid,p_revision bigint) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE q data.nodata_pending_dispatch%ROWTYPE;
BEGIN
    IF NOT EXISTS(SELECT FROM api.lock_nodata_recovery(p_version)) THEN RAISE serialization_failure; END IF;
    SELECT * INTO STRICT q FROM data.nodata_pending_dispatch WHERE report_id=p_version;
    PERFORM set_config('adms.tenant_id',q.operator_tenant::text,true),set_config('adms.actor_id',q.operator_id,true);
    PERFORM api.record_nodata_execution(q.ticket_id,p_version,p_revision);
    PERFORM set_config('adms.tenant_id','',true),set_config('adms.actor_id','',true);
END $$;
REVOKE ALL ON FUNCTION api.settle_recovered_nodata(uuid,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION api.nodata_diagnosis_target(uuid),api.nodata_report(uuid,boolean),api.propose_nodata_report(uuid,uuid,text,text,bigint,integer,integer),api.approve_nodata_report(uuid,uuid),api.authorize_nodata_execution(uuid,uuid),api.record_nodata_execution(uuid,uuid,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION api.reserve_nodata_execution(uuid,uuid),api.pending_nodata_recovery(uuid),api.lock_nodata_recovery(uuid) FROM PUBLIC;
