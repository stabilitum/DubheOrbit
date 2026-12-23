-- 仅 CI 的独立 SNMP 数据库。两租户刻意使用相同规则、告警、通道和目标。
BEGIN;
INSERT INTO data.snmp_notification_grants VALUES
 ('00000000-0000-4000-8000-000000000001','email','ops@example.test','profile-a'),
 ('00000000-0000-4000-8000-000000000002','email','ops@example.test','profile-b');
SET LOCAL ROLE snmp_test_app;
DO $$ DECLARE realm uuid; row_id text; BEGIN
 FOR realm,row_id IN SELECT * FROM (VALUES ('00000000-0000-4000-8000-000000000001'::uuid,'row-a'),('00000000-0000-4000-8000-000000000002'::uuid,'row-b')) AS v(t,id) LOOP
   PERFORM set_config('adms.tenant_id',realm::text,true);
   PERFORM api.upsert_snmp_action_rule('dispatch-rule','规则','test',1,true,NULL,1);
   PERFORM api.insert_snmp_action_dispatch(row_id,'alert','dispatch-rule','规则','escalate','ops@example.test','scheduled',NULL,20,NULL,10);
   BEGIN
     PERFORM api.insert_snmp_action_dispatch('denied','alert','dispatch-rule','规则','email','other@example.test','pending',NULL,NULL,NULL,10);
     RAISE EXCEPTION '未获授权的目标也能入队';
   EXCEPTION WHEN insufficient_privilege THEN NULL; END;
   IF (SELECT count(*) FROM data.snmp_action_dispatch) <> 1 THEN RAISE EXCEPTION '同名作业未隔离'; END IF;
 END LOOP;
END $$;
COMMIT;

-- 领取前更换 A 的适配器。旧任务不得使用新目标配置，B 的任务仍可领取。
BEGIN;
UPDATE data.snmp_notification_grants SET profile='replacement' WHERE profile='profile-a';
SET LOCAL ROLE snmp_test_app;
DO $$ BEGIN
 BEGIN
   DELETE FROM data.snmp_notification_grants;
   RAISE EXCEPTION '执行身份不应能撤销目标许可';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 PERFORM set_config('adms.notification_permitted','true',true);
 IF EXISTS (SELECT FROM data.snmp_action_dispatch) THEN RAISE EXCEPTION '池连接泄漏'; END IF;
 PERFORM set_config('adms.tenant_id','00000000-0000-4000-8000-000000000001',true);
 IF (SELECT count(*) FROM api.promote_due_snmp_escalations(20,10)) <> 1 THEN RAISE EXCEPTION '升级没有按租户隔离'; END IF;
 IF EXISTS (SELECT FROM api.claim_due_snmp_notifications(20,10,60)) THEN RAISE EXCEPTION '变更适配器后仍返回了旧任务'; END IF;
 IF NOT EXISTS (SELECT FROM data.snmp_action_dispatch WHERE id='row-a' AND status='dead_letter' AND dead_lettered_at=20 AND lease_until IS NULL) THEN RAISE EXCEPTION '拒绝未持久化'; END IF;
 PERFORM set_config('adms.tenant_id','00000000-0000-4000-8000-000000000002',true);
 IF api.replay_snmp_notification_dead_letter('alert','row-a',22) THEN RAISE EXCEPTION '跨租户重放'; END IF;
 PERFORM api.promote_due_snmp_escalations(22,10);
 IF NOT EXISTS (SELECT FROM api.claim_due_snmp_notifications(22,1,60) WHERE id='row-b' AND profile='profile-b' AND attempt_count=1) THEN RAISE EXCEPTION 'B 无法领取自己的任务'; END IF;
 PERFORM set_config('adms.tenant_id','00000000-0000-4000-8000-000000000001',true);
 IF api.mark_snmp_notification_sent('row-b',1,'receipt',25) OR api.mark_snmp_notification_failure('row-b',1,'fail',false,25,25) THEN RAISE EXCEPTION '跨租户修改回执'; END IF;
 PERFORM set_config('adms.tenant_id','00000000-0000-4000-8000-000000000002',true);
 IF NOT api.mark_snmp_notification_sent('row-b',1,'receipt',25) THEN RAISE EXCEPTION '合法回执失败'; END IF;
 PERFORM api.insert_snmp_action_dispatch('no-package','other-alert','dispatch-rule','规则','email','ops@example.test','pending',NULL,NULL,NULL,25);
 PERFORM set_config('adms.notification_permitted','false',true);
 IF EXISTS (SELECT FROM api.claim_due_snmp_notifications(27,1,60)) THEN RAISE EXCEPTION '撤销套餐后任务仍被认领'; END IF;
 IF NOT EXISTS (SELECT FROM data.snmp_action_dispatch WHERE id='no-package' AND status='dead_letter' AND attempt_count=0 AND lease_until IS NULL) THEN RAISE EXCEPTION '套餐撤权未结清'; END IF;
 PERFORM set_config('adms.notification_permitted','true',true);
 PERFORM api.insert_snmp_action_dispatch('expired','expired-alert','dispatch-rule','规则','email','ops@example.test','pending',NULL,NULL,NULL,30);
 IF NOT EXISTS (SELECT FROM api.claim_due_snmp_notifications(30,1,40) WHERE id='expired') THEN RAISE EXCEPTION '租约未建立'; END IF;
END $$;
RESET ROLE;
DELETE FROM data.snmp_notification_grants WHERE tenant_id='00000000-0000-4000-8000-000000000002';
SET LOCAL ROLE snmp_test_app;
DO $$ BEGIN
 IF EXISTS (SELECT FROM api.claim_due_snmp_notifications(41,1,55)) THEN RAISE EXCEPTION '撤销目标后重新认领了旧租约'; END IF;
 IF api.replay_snmp_notification_dead_letter('other-alert','expired',45) THEN RAISE EXCEPTION '错误的告警可以重放'; END IF;
 IF NOT EXISTS (SELECT FROM data.snmp_action_dispatch WHERE id='expired' AND status='dead_letter' AND attempt_count=1 AND lease_until IS NULL) THEN RAISE EXCEPTION '过期租约撤权未结清'; END IF;
 IF NOT api.replay_snmp_notification_dead_letter('expired-alert','expired',45) THEN RAISE EXCEPTION '合法重放未入队'; END IF;
 IF api.replay_snmp_notification_dead_letter('expired-alert','expired',46) THEN RAISE EXCEPTION '同一投递重复入队'; END IF;
 IF EXISTS (SELECT FROM api.claim_due_snmp_notifications(46,1,60)) THEN RAISE EXCEPTION '人工重放绕过投递授权'; END IF;
END $$;
ROLLBACK;
