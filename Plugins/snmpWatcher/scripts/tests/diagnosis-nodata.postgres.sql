-- 以生产等价的受限身份调用；所有样本及回执随事务一起回滚。
SET ROLE snmp_test_app;
BEGIN;
SELECT set_config('adms.tenant_id','00000000-0000-4000-8000-000000000001',true);
DO $$ DECLARE
    report uuid:=gen_random_uuid(); ticket uuid:=gen_random_uuid(); sealed uuid:=gen_random_uuid();
    deadline bigint:=floor(extract(epoch FROM clock_timestamp())*1000)::bigint+60000;
    rev bigint; before_row jsonb; after_row jsonb; candidate record;
BEGIN
    PERFORM api.upsert_snmp_trigger_rule('diag-rule','诊断测试','diag-device','diag-item','nodata',NULL,300,'WARN',false,'保留说明',1,NULL);
    PERFORM api.upsert_snmp_trigger_rule('diag-global','通配规则',NULL,NULL,'nodata',NULL,300,'WARN',true,NULL,1,NULL);
    PERFORM api.upsert_snmp_trigger_rule('diag-other','阈值规则','diag-device',NULL,'gt','1',300,'WARN',true,NULL,1,NULL);
    IF (SELECT array_agg(id) FROM api.diagnosis_nodata_rules('diag-device',NULL)) IS DISTINCT FROM ARRAY['diag-rule'] OR
       EXISTS(SELECT FROM api.diagnosis_nodata_rules('diag-device','diag-global')) OR EXISTS(SELECT FROM api.diagnosis_nodata_rules('another-device','diag-rule')) THEN RAISE EXCEPTION '候选规则包含其他设备或非无数据规则'; END IF;
    IF api.seal_nodata_result(sealed,ticket) IS NOT NULL OR api.apply_diagnosis_nodata(sealed,ticket,'diag-device','diag-rule',1,300,90,'operator','approver',deadline,deadline) IS NOT NULL THEN RAISE EXCEPTION '封存后迟到的请求仍然执行'; END IF;
    IF api.apply_diagnosis_nodata(report,ticket,'diag-device','diag-rule',1,300,90,'operator','approver',deadline,1) IS NOT NULL THEN RAISE EXCEPTION '过期分发在工单有效期内仍执行'; END IF;
    FOR candidate IN SELECT * FROM (VALUES ('diag-global','diag-device',1,300,deadline),('diag-other','diag-device',1,300,deadline),
        ('diag-rule','another-device',1,300,deadline),('diag-rule','diag-device',2,300,deadline),('diag-rule','diag-device',1,301,deadline),
        ('unknown','diag-device',1,300,deadline),('diag-rule','diag-device',1,300,1::bigint)) x(rule,device,revision,prior,until_ms) LOOP
        IF api.apply_diagnosis_nodata(report,ticket,candidate.device,candidate.rule,candidate.revision,candidate.prior,90,'operator','approver',candidate.until_ms,deadline) IS NOT NULL THEN
            RAISE EXCEPTION '不匹配的申请不应写入规则：%',candidate.rule;
        END IF;
    END LOOP;
    BEGIN
        PERFORM api.apply_diagnosis_nodata(report,ticket,'diag-device','diag-rule',1,300,7201,'operator','approver',deadline,deadline);
        RAISE EXCEPTION '接受了越界等待时间';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    PERFORM set_config('adms.tenant_id','00000000-0000-4000-8000-000000000002',true);
    IF EXISTS(SELECT FROM api.diagnosis_nodata_rules('diag-device',NULL)) OR api.apply_diagnosis_nodata(report,ticket,'diag-device','diag-rule',1,300,90,'operator','approver',deadline,deadline) IS NOT NULL THEN RAISE EXCEPTION '租户不符仍然执行'; END IF;
    PERFORM set_config('adms.tenant_id','00000000-0000-4000-8000-000000000001',true);
    SELECT to_jsonb(r) INTO STRICT before_row FROM data.snmp_trigger_rule r WHERE id='diag-rule';
    rev:=api.apply_diagnosis_nodata(report,ticket,'diag-device','diag-rule',1,300,90,'operator','approver',deadline,deadline);
    IF api.seal_nodata_result(report,ticket) IS DISTINCT FROM rev THEN RAISE EXCEPTION '已经执行却没有取得回执'; END IF;
    SELECT to_jsonb(r) INTO STRICT after_row FROM data.snmp_trigger_rule r WHERE id='diag-rule';
    IF rev IS NULL OR rev<=1 OR after_row IS DISTINCT FROM (before_row || jsonb_build_object('updated_at',rev,'nodata_seconds',90)) THEN RAISE EXCEPTION '未能仅更新秒数和修订号'; END IF;
    IF api.apply_diagnosis_nodata(report,ticket,'diag-device','diag-rule',1,300,90,'operator','approver',deadline,1) IS DISTINCT FROM rev OR
       api.apply_diagnosis_nodata(report,ticket,'diag-device','diag-rule',1,300,120,'operator','approver',deadline,deadline) IS NOT NULL THEN RAISE EXCEPTION '报告重试与持久化回执不一致'; END IF;
END $$;
ROLLBACK;
RESET ROLE;
