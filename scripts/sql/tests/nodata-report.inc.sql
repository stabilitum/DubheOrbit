-- 复用同一张具名工单，对照申请、客户复验批准、执行三种身份和版本约束。
GRANT EXECUTE ON FUNCTION api.reserve_nodata_execution(uuid,uuid),api.pending_nodata_recovery(uuid),api.lock_nodata_recovery(uuid),api.settle_recovered_nodata(uuid,bigint),api.nodata_report(uuid,boolean),api.propose_nodata_report(uuid,uuid,text,text,bigint,integer,integer),api.approve_nodata_report(uuid,uuid),api.authorize_nodata_execution(uuid,uuid),api.record_nodata_execution(uuid,uuid,bigint) TO diag_client;
SET LOCAL ROLE diag_client;
SELECT api.propose_nodata_report(:'ticket',NULL,'r1','未收到采样',101,300,600) AS v1 \gset
SELECT set_config('qa.v1',:'v1',true);
DO $$ BEGIN
 BEGIN PERFORM api.approve_nodata_report(current_setting('qa.ticket')::uuid,current_setting('qa.v1')::uuid); RAISE EXCEPTION '诊断员可以自批'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM api.authorize_nodata_execution(current_setting('qa.ticket')::uuid,current_setting('qa.v1')::uuid); RAISE EXCEPTION '未批先执行'; EXCEPTION WHEN serialization_failure THEN NULL; END;
END $$;
SELECT set_config('adms.tenant_id',:'other',true),set_config('adms.actor_id',:'outsider',true);
DO $$ BEGIN BEGIN PERFORM api.approve_nodata_report(current_setting('qa.ticket')::uuid,current_setting('qa.v1')::uuid); RAISE EXCEPTION '其他客户可以批准'; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $$;
SELECT set_config('adms.tenant_id',:'cust',true),set_config('adms.actor_id',:'issuer',true);
SELECT api.approve_nodata_report(:'ticket',:'v1');
SELECT set_config('adms.tenant_id',:'sys',true),set_config('adms.actor_id',:'op',true);
SELECT api.propose_nodata_report(:'ticket',:'v1','r1','未收到采样',101,300,900) AS v2 \gset
SELECT set_config('qa.v2',:'v2',true);
DO $$ BEGIN BEGIN PERFORM api.authorize_nodata_execution(current_setting('qa.ticket')::uuid,current_setting('qa.v1')::uuid); RAISE EXCEPTION '旧批准可执行'; EXCEPTION WHEN serialization_failure THEN NULL; END; END $$;
SELECT set_config('adms.tenant_id',:'cust',true),set_config('adms.actor_id',:'issuer',true);
SELECT api.approve_nodata_report(:'ticket',:'v2');
SELECT set_config('adms.tenant_id',:'sys',true),set_config('adms.actor_id',:'op',true);
-- 受让与再转回并不使旧工单复活。签发人始终保有租户 owner 权限，不能仅靠重新判断角色覆盖本用例。
RESET ROLE;
SAVEPOINT diagnosis_ownership_change;
SET LOCAL ROLE diag_client;
SELECT api.reserve_nodata_execution(:'ticket',:'v2');
RESET ROLE;
SELECT set_config('adms.tenant_id',:'cust',true),set_config('adms.actor_id',:'issuer',true);
UPDATE data.devices SET owner_id='diag-admin-two' WHERE tenant_id=:'cust' AND id='diag-device';
UPDATE data.devices SET owner_id=:'issuer' WHERE tenant_id=:'cust' AND id='diag-device';
SET LOCAL ROLE diag_client;
DO $$ BEGIN
    BEGIN PERFORM api.nodata_report(current_setting('qa.ticket')::uuid,true);
        RAISE EXCEPTION '客户可继续使用原设备版本的变更报告';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
-- 相同双方仍可重新签发，排除角色或部门权限误伤导致的假阳性。
SELECT api.issue_device_diagnosis('diag-device','SysAdmin','qa_diag_ops','重新签发',:ver,:epoch) AS fresh_ticket \gset
SELECT set_config('adms.tenant_id',:'sys',true),set_config('adms.actor_id',:'op',true);
SELECT api.read_device_diagnosis(:'fresh_ticket');
DO $$ DECLARE ticket uuid:=current_setting('qa.ticket')::uuid; report uuid:=current_setting('qa.v2')::uuid;
BEGIN
    BEGIN PERFORM api.read_device_diagnosis(ticket); RAISE EXCEPTION '转回原负责人后旧诊断仍可读取';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.propose_nodata_report(ticket,report,'r1','测试',101,300,900);
        RAISE EXCEPTION '归属变化后仍可拟定报告'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.authorize_nodata_execution(ticket,report); RAISE EXCEPTION '已预留执行的旧报告仍能取用';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK TO diagnosis_ownership_change;
SET LOCAL ROLE diag_client;
SELECT api.reserve_nodata_execution(:'ticket',:'v2');
DO $$ BEGIN
 BEGIN PERFORM api.reserve_nodata_execution(current_setting('qa.ticket')::uuid,current_setting('qa.v2')::uuid); RAISE EXCEPTION '重复分发'; EXCEPTION WHEN lock_not_available THEN NULL; END;
 BEGIN PERFORM api.close_device_diagnosis(current_setting('qa.ticket')::uuid); RAISE EXCEPTION '结果未经核对就关闭'; EXCEPTION WHEN lock_not_available THEN NULL; END;
 BEGIN PERFORM api.lock_nodata_recovery(current_setting('qa.v2')::uuid); RAISE EXCEPTION '交互用户取得后台恢复入口'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
DO $$ DECLARE req jsonb:=api.authorize_nodata_execution(current_setting('qa.ticket')::uuid,current_setting('qa.v2')::uuid); BEGIN
 IF req->>'device_id' IS DISTINCT FROM 'diag-device' OR (req->>'new_seconds')::integer IS DISTINCT FROM 900 THEN RAISE EXCEPTION '签名执行参数未绑定新报告'; END IF;
END $$;
-- 模拟主库丢失执行响应：两种权威回执均能在撤权后对账，对账不签发第二次写许可。
RESET ROLE;
UPDATE data.nodata_pending_dispatch SET until_ms=1 WHERE report_id=:'v2';
SAVEPOINT recovery;
UPDATE data.device_diagnoses SET expires_at=issued_at + interval '1 millisecond' WHERE id=:'ticket';
SET LOCAL ROLE diag_client;
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','',true);
DO $$ BEGIN
 IF NOT EXISTS(SELECT FROM api.pending_nodata_recovery(NULL) v WHERE v=current_setting('qa.v2')::uuid) OR NOT EXISTS(SELECT FROM api.lock_nodata_recovery(current_setting('qa.v2')::uuid)) THEN RAISE EXCEPTION '超时分发未获恢复'; END IF;
 BEGIN PERFORM api.authorize_nodata_execution(current_setting('qa.ticket')::uuid,current_setting('qa.v2')::uuid); RAISE EXCEPTION '对账重新签发了过期授权'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT api.settle_recovered_nodata(:'v2',NULL);
RESET ROLE;
DO $$ BEGIN IF NOT EXISTS(SELECT FROM data.device_diagnoses WHERE id=current_setting('qa.ticket')::uuid AND execution_refused AND applied_revision IS NULL) THEN RAISE EXCEPTION '封存未执行的结果不正确'; END IF; END $$;
ROLLBACK TO SAVEPOINT recovery;
SET LOCAL ROLE diag_client;
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','',true);
SELECT * FROM api.lock_nodata_recovery(:'v2');
DO $$ BEGIN IF nullif(current_setting('adms.actor_id',true),'') IS NOT NULL OR nullif(current_setting('adms.tenant_id',true),'') IS NOT NULL THEN RAISE EXCEPTION '恢复锁泄露身份'; END IF; END $$;
SELECT api.settle_recovered_nodata(:'v2',102);
DO $$ BEGIN IF nullif(current_setting('adms.actor_id',true),'') IS NOT NULL OR nullif(current_setting('adms.tenant_id',true),'') IS NOT NULL THEN RAISE EXCEPTION '恢复完成后泄露身份'; END IF; END $$;
SELECT set_config('adms.tenant_id',:'sys',true),set_config('adms.actor_id',:'op',true);
DO $$ BEGIN BEGIN PERFORM api.authorize_nodata_execution(current_setting('qa.ticket')::uuid,current_setting('qa.v2')::uuid); RAISE EXCEPTION '已执行报告再次授权'; EXCEPTION WHEN serialization_failure THEN NULL; END; END $$;
RESET ROLE;
DO $$ DECLARE w data.device_diagnoses%ROWTYPE; expected record; BEGIN
 SELECT * INTO STRICT w FROM data.device_diagnoses WHERE id=current_setting('qa.ticket')::uuid;
 FOR expected IN SELECT * FROM (VALUES ('diagnosis.nodata.proposed','qa_diag_ops'),('diagnosis.nodata.approved','qa-diag-admin'),('diagnosis.nodata.applied','qa_diag_ops')) x(action,login) LOOP
    IF (SELECT array_agg(DISTINCT tenant_id ORDER BY tenant_id) FROM audit.audit_event
      WHERE aggregate_id=w.id::text AND action=expected.action AND actor_login_name=expected.login AND detail->>'version'=w.report_id::text
        AND detail->>'before'='300' AND detail->>'after'='900') IS DISTINCT FROM
        (SELECT array_agg(t ORDER BY t) FROM unnest(ARRAY[w.operator_tenant,w.customer_id]) t) THEN
      RAISE EXCEPTION '工单双方审计缺失或操作者、报告版本、变更不一致：%',expected.action;
    END IF;
 END LOOP;
END $$;
