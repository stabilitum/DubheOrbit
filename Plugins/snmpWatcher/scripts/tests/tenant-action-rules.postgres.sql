-- 验证函数的实际执行身份；超级用户即使面对 FORCE RLS 也会绕过策略。
DO $$ BEGIN
  IF EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
             JOIN pg_roles r ON r.oid=p.proowner
             WHERE n.nspname='api' AND p.prosecdef
               AND (r.rolsuper OR r.rolbypassrls OR r.rolname<>'snmp_test_owner')) THEN
    RAISE EXCEPTION 'SNMP 专项测试的函数属主不符合生产权限';
  END IF;
END $$;
-- 同一个运行角色和同一条连接，跨事务切换可信租户上下文。
SET ROLE snmp_test_app;
BEGIN;
SELECT set_config('adms.tenant_id','00000000-0000-4000-8000-000000000001',true);
DO $$ DECLARE source text := E'WHEN level >= ERROR\nTHEN silence(for=30m)'; BEGIN
  IF (api.upsert_snmp_action_rule('private-a','仅 A',source,1,true,NULL,1)).rule_text IS DISTINCT FROM source THEN
    RAISE EXCEPTION '多行规则没有原样保存';
  END IF;
  BEGIN
    PERFORM api.upsert_snmp_action_rule('control','无效',source || chr(1),1,true,NULL,1);
    RAISE EXCEPTION '规则不应包含控制字符';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
END $$;
SELECT api.upsert_snmp_action_rule('shared-id','A 的规则','test',1,true,NULL,1);
COMMIT;

DO $$ BEGIN
  IF EXISTS (SELECT FROM data.snmp_action_rule) THEN RAISE EXCEPTION '连接复用泄漏租户上下文'; END IF;
  BEGIN
    PERFORM api.upsert_snmp_action_rule('orphan','无归属','test',1,true,NULL,1);
    RAISE EXCEPTION '允许了无归属写入';
  EXCEPTION WHEN not_null_violation OR insufficient_privilege THEN NULL;
  END;
END $$;

BEGIN;
SELECT set_config('adms.tenant_id','00000000-0000-4000-8000-000000000002',true);
DO $$ BEGIN
  IF EXISTS (SELECT FROM data.snmp_action_rule) THEN RAISE EXCEPTION 'B 可读取 A 的规则'; END IF;
  IF EXISTS (SELECT FROM api.edit_snmp_action_rule('private-a','串租户','test',1,true,NULL,2)) THEN RAISE EXCEPTION '越权编辑创建了同名影子规则'; END IF;
  IF api.set_snmp_action_rule_status('private-a',false,2) OR api.delete_snmp_action_rule('private-a') THEN
    RAISE EXCEPTION 'B 可修改或删除 A 的规则';
  END IF;
  PERFORM api.upsert_snmp_action_rule('shared-id','B 的规则','test',2,true,NULL,2);
  IF NOT api.set_snmp_action_rule_status('shared-id',false,3) THEN RAISE EXCEPTION 'B 无法停用自己的规则'; END IF;
  IF NOT EXISTS (
    SELECT FROM data.snmp_action_rule WHERE id='shared-id' AND name='B 的规则' AND NOT enabled
  ) THEN RAISE EXCEPTION 'B 无法管理自己的同 ID 规则'; END IF;
  IF NOT EXISTS (SELECT FROM api.edit_snmp_action_rule('shared-id','新名称','test',0,false,NULL,4) WHERE priority=0 AND NOT enabled AND name='新名称') THEN RAISE EXCEPTION '租户内合法编辑失败'; END IF;
  IF NOT api.delete_snmp_action_rule('shared-id') THEN RAISE EXCEPTION 'B 无法删除自己的规则'; END IF;
END $$;
COMMIT;

BEGIN;
SELECT set_config('adms.tenant_id','00000000-0000-4000-8000-000000000001',true);
DO $$ BEGIN
  IF (SELECT count(*) FROM data.snmp_action_rule WHERE enabled AND updated_at=1 AND id IN ('private-a','shared-id')) <> 2
     OR NOT EXISTS (SELECT FROM data.snmp_action_rule WHERE id='shared-id' AND name='A 的规则') THEN
    RAISE EXCEPTION 'B 的操作影响了 A 的规则';
  END IF;
END $$;
COMMIT;
RESET ROLE;
