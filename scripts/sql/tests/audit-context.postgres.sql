-- 仅供独立临时 CI 数据库执行，测试完成回滚。
BEGIN;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT tenant_id AS realm,principal_id AS principal FROM api.provision_tenant('audit-home','审计快照',
  (SELECT id FROM data.tenant_packages WHERE code='default'),'avatar_operator') \gset
SELECT tenant_id AS other_realm,principal_id AS other_principal FROM api.provision_tenant('avatar-other','头像隔离对照',
  (SELECT id FROM data.tenant_packages WHERE code='default'),'avatar_other_user') \gset
CREATE ROLE audit_test_runtime NOLOGIN;
GRANT USAGE ON SCHEMA data, api, audit TO audit_test_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA data, audit TO audit_test_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO audit_test_runtime;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA audit FROM PUBLIC;
SET LOCAL ROLE audit_test_runtime;
SELECT set_config('adms.tenant_id',:'realm',true);
SELECT api.set_audit_context(:'principal', 'request-audit-test', NULL, NULL);
SELECT api.update_iam_user_avatar(:'principal','00000000-0000-4000-8000-000000000002','fixture','image/png','/avatar',1001);
SELECT api.update_iam_user_avatar(:'other_principal','00000000-0000-4000-8000-000000000003','fixture','image/png','/other',1002) AS crossed \gset
\if :crossed
  DO $$ BEGIN RAISE EXCEPTION '跨租户写头像未拒绝'; END $$;
\endif
SELECT set_config('adms.tenant_id',:'other_realm',true);
SELECT api.update_iam_user_avatar(:'principal','00000000-0000-4000-8000-000000000004','fixture','image/png','/wrong-realm',1003) AS crossed \gset
\if :crossed
  DO $$ BEGIN RAISE EXCEPTION '错误租户上下文仍可更新本人头像'; END $$;
\endif
SELECT set_config('adms.tenant_id',:'realm',true);
SELECT api.insert_audit_log(
  '00000000-0000-4000-8000-000000000001', 'INFO', 'rdaemon', 'ADMS_RDaemon',
  'iam.user.avatar_uploaded', '用户更新头像', '不可信展示名', NULL, '{}', 1002, NULL, 'audit-user'
);
RESET ROLE;
DO $$ BEGIN
  IF (SELECT avatar FROM data.iam_users WHERE username='avatar_operator') IS DISTINCT FROM '/avatar'
     OR EXISTS (SELECT FROM data.iam_users WHERE username='avatar_other_user' AND avatar_operation_id IS NOT NULL) THEN
    RAISE EXCEPTION '被拒绝的操作修改了头像引用';
  END IF;
END $$;
UPDATE data.tenants SET code='new-audit-code' WHERE id=:'realm';
UPDATE data.iam_users SET username='renamed_operator' WHERE id=:'principal';
SET LOCAL ROLE audit_test_runtime;
DO $$
BEGIN
  IF has_table_privilege(current_user, 'audit.audit_event', 'UPDATE') THEN
    RAISE EXCEPTION '运行角色不应持有直接 UPDATE 权限';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM data.audit_logs
    WHERE event_type = 'iam.user.avatar_updated' AND username = '[audit-home]avatar_operator'
      AND source_name = '后端服务' AND source = 'backend' AND timestamp = 1001) THEN
    RAISE EXCEPTION '自动审计未保留操作人或来源';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM data.audit_logs
    WHERE event_type = 'iam.user.avatar_uploaded' AND username = '[audit-home]avatar_operator'
      AND source_name = 'ADMS_RDaemon') THEN
    RAISE EXCEPTION '业务审计未保留用户名';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM audit.audit_event
    WHERE event_id = '00000000-0000-4000-8000-000000000001'
      AND actor_id = current_setting('adms.actor_id') AND request_id = 'request-audit-test'
      AND actor_tenant_id = data.session_tenant() AND actor_tenant_code='audit-home' AND actor_login_name='avatar_operator') THEN
    RAISE EXCEPTION '审计稳定身份和请求标识丢失';
  END IF;
END;
$$;
ROLLBACK;
BEGIN;
DO $$
BEGIN
  IF NULLIF(current_setting('adms.actor_id', TRUE), '') IS NOT NULL THEN
    RAISE EXCEPTION '事务级操作人上下文未释放';
  END IF;
END;
$$;
ROLLBACK;
