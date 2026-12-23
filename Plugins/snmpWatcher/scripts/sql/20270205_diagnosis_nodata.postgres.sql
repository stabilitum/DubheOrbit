-- 仅在当前事务的租户范围内返回工单候选项；通配规则和其他设备均不参与。
CREATE FUNCTION api.diagnosis_nodata_rules(p_device text,p_rule text) RETURNS TABLE(id text,name text,seconds integer,revision bigint)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
    SELECT r.id,r.name,r.nodata_seconds,r.updated_at FROM data.snmp_trigger_rule r
    WHERE r.tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid AND r.device_id=p_device AND r.operator='nodata'
        AND (p_rule IS NULL OR r.id=p_rule) ORDER BY r.created_at DESC,r.id DESC;
$$;
REVOKE ALL ON FUNCTION api.diagnosis_nodata_rules(text,text) FROM PUBLIC;

-- 执行回执与规则更新同事务保存；跨库调用丢失响应时，相同报告不能执行两次。
CREATE TABLE audit.diagnosis_nodata_receipts (
    tenant_id uuid NOT NULL, report_id uuid NOT NULL, ticket_id uuid NOT NULL, device_id text NOT NULL,
    rule_id text NOT NULL, revision bigint NOT NULL, old_seconds integer NOT NULL, new_seconds integer NOT NULL,
    executor_id text NOT NULL, reviewer_id text NOT NULL, deadline_ms bigint NOT NULL, applied_revision bigint NOT NULL,
    PRIMARY KEY(tenant_id, report_id)
);
ALTER TABLE audit.diagnosis_nodata_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.diagnosis_nodata_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY nodata_receipt_realm ON audit.diagnosis_nodata_receipts TO CURRENT_USER
    USING(tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
-- 主库回收无响应分发时，持有和执行相同的锁。封存成功后再晚到的旧 IPC 也不能生效。
CREATE TABLE audit.nodata_sealed_reports(tenant_id uuid NOT NULL,report_id uuid NOT NULL,ticket_id uuid NOT NULL,PRIMARY KEY(tenant_id,report_id));
ALTER TABLE audit.nodata_sealed_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.nodata_sealed_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY nodata_seal_realm ON audit.nodata_sealed_reports TO CURRENT_USER USING(tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid);
CREATE FUNCTION api.seal_nodata_result(p_report uuid,p_ticket uuid) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=nullif(current_setting('adms.tenant_id',true),'')::uuid; result bigint;
BEGIN
    IF realm IS NULL OR p_report IS NULL OR p_ticket IS NULL THEN RAISE invalid_parameter_value; END IF;
    IF NOT pg_try_advisory_xact_lock(hashtextextended(p_report::text,0)) THEN RAISE lock_not_available; END IF;
    SELECT applied_revision INTO result FROM audit.diagnosis_nodata_receipts WHERE (tenant_id,report_id,ticket_id)=(realm,p_report,p_ticket);
    IF FOUND THEN RETURN result; END IF;
    INSERT INTO audit.nodata_sealed_reports VALUES(realm,p_report,p_ticket) ON CONFLICT DO NOTHING;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION api.seal_nodata_result(uuid,uuid) FROM PUBLIC;
CREATE FUNCTION api.apply_diagnosis_nodata(p_report uuid,p_ticket uuid,p_device text,p_rule text,p_revision bigint,
    p_old integer,p_new integer,p_executor text,p_reviewer text,p_deadline bigint,p_dispatch_until bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=nullif(current_setting('adms.tenant_id',true),'')::uuid;
    prior audit.diagnosis_nodata_receipts%ROWTYPE; applied bigint;
BEGIN
    IF realm IS NULL OR p_report IS NULL OR p_ticket IS NULL OR NOT audit.is_safe_token(p_device,64) OR NOT audit.is_safe_token(p_rule,64)
        OR NOT audit.is_safe_token(p_executor,128) OR NOT audit.is_safe_token(p_reviewer,128) OR p_executor=p_reviewer
        OR p_revision IS NULL OR p_revision<0 OR p_deadline IS NULL OR p_dispatch_until IS NULL OR p_old IS NULL OR p_new IS NULL OR p_old=p_new
        OR p_old NOT BETWEEN 60 AND 7200 OR p_new NOT BETWEEN 60 AND 7200 THEN RAISE invalid_parameter_value; END IF;
    IF NOT pg_try_advisory_xact_lock(hashtextextended(p_report::text,0)) THEN RETURN NULL; END IF;
    SELECT * INTO prior FROM audit.diagnosis_nodata_receipts WHERE (tenant_id,report_id)=(realm,p_report);
    IF FOUND THEN
        IF (prior.ticket_id,prior.device_id,prior.rule_id,prior.revision,prior.old_seconds,prior.new_seconds,prior.executor_id,prior.reviewer_id,prior.deadline_ms)
            IS DISTINCT FROM (p_ticket,p_device,p_rule,p_revision,p_old,p_new,p_executor,p_reviewer,p_deadline) THEN RETURN NULL; END IF;
        RETURN prior.applied_revision;
    END IF;
    IF EXISTS(SELECT FROM audit.nodata_sealed_reports WHERE tenant_id=realm AND report_id=p_report) THEN RETURN NULL; END IF;
    -- 诊断写操作不能排队等退役或常规编辑释放锁；已执行的重试只取持久化回执。
    IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('snmp-device:'||p_device,0)) THEN RETURN NULL; END IF;
    PERFORM data.lock_active_snmp_device(p_device);
    PERFORM FROM data.snmp_trigger_rule WHERE (tenant_id,id,device_id,operator,updated_at,nodata_seconds)=(realm,p_rule,p_device,'nodata',p_revision,p_old) FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN RETURN NULL; END IF;
    applied:=floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
    IF applied>=least(p_deadline,p_dispatch_until) THEN RETURN NULL; END IF;
    applied:=greatest(applied,p_revision+1);
    UPDATE data.snmp_trigger_rule SET nodata_seconds=p_new,updated_at=applied WHERE tenant_id=realm AND id=p_rule;
    INSERT INTO audit.diagnosis_nodata_receipts VALUES(realm,p_report,p_ticket,p_device,p_rule,p_revision,p_old,p_new,p_executor,p_reviewer,p_deadline,applied);
    RETURN applied;
END $$;
REVOKE ALL ON FUNCTION api.apply_diagnosis_nodata(uuid,uuid,text,text,bigint,integer,integer,text,text,bigint,bigint) FROM PUBLIC;
