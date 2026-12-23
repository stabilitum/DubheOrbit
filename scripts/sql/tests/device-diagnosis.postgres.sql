-- 真实权限目录、客户管理员和系统租户具名运维；运行账号仅可调用公开函数。
BEGIN;
SELECT id AS sys FROM data.tenants WHERE is_system \gset
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT tenant_id AS cust,principal_id AS issuer FROM api.provision_tenant('Diagnosis-A','客户甲',(SELECT id FROM data.tenant_packages WHERE code='default'),'qa-diag-admin') \gset
SELECT tenant_id AS other,principal_id AS outsider FROM api.provision_tenant('Diagnosis-B','客户乙',(SELECT id FROM data.tenant_packages WHERE code='default'),'qa-diag-b') \gset
INSERT INTO data.iam_user_groups(tenant_id,id,name,code,path,depth,created_at,updated_at) VALUES(:'sys','diag-ops','诊断组','diag-ops','/diag-ops',0,0,0);
SELECT api.provision_directory_operator('diag-ops','qa_diag_ops',4,'验证诊断');
SELECT id AS op FROM data.iam_users WHERE username='qa_diag_ops' \gset
SELECT role_id AS op_role FROM data.iam_user_role_bindings WHERE user_id=:'op' \gset
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES(:'op_role','feature.system.diagnostics.read',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES(:'op_role','GET:/api/v1/user-center/device-diagnoses/{id}/status',0);
SELECT set_config('adms.tenant_id',:'cust',true),set_config('adms.actor_id',:'issuer',true);
INSERT INTO data.devices(id,name,type,status) VALUES('diag-device','客户甲设备','server','online');
INSERT INTO data.user_resources(user_id,resource_id,device_id) VALUES(:'issuer','diag-device','diag-device');
-- 签发人同时是管理员；另一个在岗管理员也应收到通知，停用的管理员不应收到。
INSERT INTO data.iam_users(tenant_id,id,username,status,created_at,updated_at)
VALUES (:'cust','diag-admin-two','diag_admin_two',true,0,0),(:'cust','diag-admin-off','diag_admin_off',false,0,0);
INSERT INTO data.iam_user_group_members(tenant_id,user_id,group_id,created_at)
SELECT m.tenant_id,u.id,m.group_id,0 FROM data.iam_user_group_members m CROSS JOIN (VALUES('diag-admin-two'),('diag-admin-off')) u(id) WHERE m.user_id=:'issuer';
INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,group_id,role_id,created_at)
SELECT b.tenant_id,u.id,b.group_id,b.role_id,0 FROM data.iam_user_role_bindings b CROSS JOIN (VALUES('diag-admin-two'),('diag-admin-off')) u(id) WHERE b.user_id=:'issuer';
CREATE ROLE diag_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
-- 部署账号具有 data 表的 SELECT，但 RLS 不允许其直接读工单正文。
GRANT USAGE ON SCHEMA api,data TO diag_client;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO diag_client;
GRANT EXECUTE ON FUNCTION api.issue_device_diagnosis(text,text,text,text,bigint,bigint),api.read_device_diagnosis(uuid),api.my_device_diagnoses(integer,bigint),api.close_device_diagnosis(uuid) TO diag_client;
SELECT authz_version AS ver FROM data.iam_users WHERE id=:'issuer' \gset
SELECT session_epoch AS epoch FROM data.tenants WHERE id=:'cust' \gset
SET LOCAL ROLE diag_client;
SELECT api.issue_device_diagnosis('diag-device','SysAdmin','qa_diag_ops','设备离线排查',:ver,:epoch) AS ticket \gset
SELECT set_config('qa.ticket',:'ticket',true),set_config('qa.ver',:'ver',true),set_config('qa.epoch',:'epoch',true);
DO $$ BEGIN IF EXISTS(SELECT FROM data.device_diagnoses) THEN RAISE EXCEPTION '运行角色直接读到了工单表'; END IF; END $$;
SELECT set_config('adms.actor_id',:'outsider',true),set_config('adms.tenant_id',:'other',true);
DO $$ BEGIN
 IF api.my_device_diagnoses(10,0)->>'total'<>'0' OR api.close_device_diagnosis(current_setting('qa.ticket')::uuid) THEN RAISE EXCEPTION '其他客户能查看或关闭工单'; END IF;
 BEGIN PERFORM api.read_device_diagnosis(current_setting('qa.ticket')::uuid); RAISE EXCEPTION '非具名诊断员能读取设备'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
DO $$ BEGIN IF EXISTS(SELECT FROM data.tenant_notices WHERE diagnosis_id=current_setting('qa.ticket')::uuid) THEN RAISE EXCEPTION '未读工单却提前发送诊断通知'; END IF; END $$;
SET LOCAL ROLE diag_client;
SELECT set_config('adms.tenant_id',:'sys',true),set_config('adms.actor_id',:'op',true);
DO $$ DECLARE d jsonb; realm text:=current_setting('adms.tenant_id'); actor text:=current_setting('adms.actor_id'); BEGIN
 d:=api.read_device_diagnosis(current_setting('qa.ticket')::uuid);
 IF d->>'status' IS DISTINCT FROM 'online' OR d->>'name' IS DISTINCT FROM '客户甲设备' OR (d-ARRAY['status','name','expiresAt','checkedAt'])<>'{}' THEN RAISE EXCEPTION '返回字段不符合只读合同'; END IF;
 IF current_setting('adms.tenant_id')<>realm OR current_setting('adms.actor_id')<>actor OR api.my_device_diagnoses(10,0)#>>'{list,0,received}' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION '读取后身份未恢复'; END IF;
END $$;
RESET ROLE;
DO $$ BEGIN IF (SELECT count(*) FROM audit.audit_event WHERE aggregate_id=current_setting('qa.ticket') AND action='diagnosis.status.read' AND actor_login_name='qa_diag_ops')<>2 THEN RAISE EXCEPTION '客户及运维审计没有关联到实际操作者'; END IF; END $$;
SET LOCAL ROLE diag_client;
SELECT api.read_device_diagnosis(:'ticket');
RESET ROLE;
DO $$ BEGIN IF (SELECT count(*) FROM data.tenant_notices WHERE diagnosis_id=current_setting('qa.ticket')::uuid)<>2 OR NOT EXISTS(SELECT FROM data.tenant_notices WHERE diagnosis_id=current_setting('qa.ticket')::uuid AND user_target='diag-admin-two') THEN RAISE EXCEPTION '客户在岗管理员未各自收到唯一通知'; END IF; END $$;
SELECT set_config('adms.tenant_id',:'other',true),set_config('adms.actor_id',:'outsider',true);
SET LOCAL ROLE diag_client;
DO $$ BEGIN IF EXISTS(SELECT FROM data.tenant_notices WHERE diagnosis_id=current_setting('qa.ticket')::uuid) THEN RAISE EXCEPTION '客户读到其他客户的诊断通知'; END IF; END $$;
SELECT set_config('adms.tenant_id',:'cust',true),set_config('adms.actor_id',:'issuer',true);
DO $$ BEGIN IF NOT EXISTS(SELECT FROM data.tenant_notices WHERE diagnosis_id=current_setting('qa.ticket')::uuid AND author_id IS NULL AND user_target=current_setting('adms.actor_id') AND position('qa_diag_ops' in body)>0) THEN RAISE EXCEPTION '客户未收到实名系统通知'; END IF; END $$;
RESET ROLE;
SELECT set_config('adms.tenant_id',:'sys',true),set_config('adms.actor_id',:'op',true);
\ir nodata-report.inc.sql
SAVEPOINT split_grant;
SELECT set_config('adms.tenant_id',:'cust',true),set_config('adms.actor_id',:'issuer',true);
SELECT group_id AS grp,role_id AS issuer_role FROM data.iam_user_role_bindings WHERE user_id=:'issuer' \gset
SELECT api.create_tenant_role(:'grp','单独的监控许可','diag-mon-only','',true) AS monitor_role \gset
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,tenant_id,created_at) VALUES(:'issuer',:'monitor_role',:'grp',:'cust',0);
UPDATE data.iam_role_feature_grants SET role_id=:'monitor_role' WHERE role_id=:'issuer_role' AND feature_key='feature.my-assets.device-management.manage';
UPDATE data.iam_role_effective_api_grants SET role_id=:'monitor_role' WHERE role_id=:'issuer_role' AND api_code='GET:/api/v1/my-assets/devices/{id}/monitoring';
SET LOCAL ROLE diag_client;
DO $$ BEGIN BEGIN PERFORM api.issue_device_diagnosis('diag-device','SysAdmin','qa_diag_ops','不同来源角色',current_setting('qa.ver')::bigint,current_setting('qa.epoch')::bigint); RAISE EXCEPTION '不同角色拼接签发了工单'; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $$;
ROLLBACK TO split_grant;
SAVEPOINT package_shrink;
DELETE FROM data.tenant_package_features WHERE package_id=(SELECT package_id FROM data.tenants WHERE id=:'cust') AND feature_key='feature.system.diagnostics.approve';
SET LOCAL ROLE diag_client;
DO $$ DECLARE realm text:=current_setting('adms.tenant_id'); actor text:=current_setting('adms.actor_id'); BEGIN
 BEGIN PERFORM api.read_device_diagnosis(current_setting('qa.ticket')::uuid); RAISE EXCEPTION '签发套餐收缩后仍可读取'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 IF current_setting('adms.tenant_id') IS DISTINCT FROM realm OR current_setting('adms.actor_id') IS DISTINCT FROM actor THEN RAISE EXCEPTION '拒绝后身份未恢复'; END IF;
END $$;
ROLLBACK TO package_shrink;
SAVEPOINT revoked;
DELETE FROM data.iam_role_effective_api_grants WHERE role_id=:'op_role' AND api_code='GET:/api/v1/user-center/device-diagnoses/{id}/status';
SET LOCAL ROLE diag_client;
DO $$ BEGIN BEGIN PERFORM api.read_device_diagnosis(current_setting('qa.ticket')::uuid); RAISE EXCEPTION '撤权后仍可读取'; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $$;
ROLLBACK TO revoked;
SAVEPOINT unassigned;
INSERT INTO data.device_access_rules(tenant_id,user_id,device_id,action,effect)
    VALUES(:'cust',:'issuer','diag-device','manage','deny');
SET LOCAL ROLE diag_client;
DO $$ BEGIN BEGIN PERFORM api.read_device_diagnosis(current_setting('qa.ticket')::uuid); RAISE EXCEPTION '收回设备后仍可读取'; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $$;
ROLLBACK TO unassigned;
SAVEPOINT expired;
UPDATE data.device_diagnoses SET issued_at=now()-interval '1 hour',expires_at=now()-interval '46 minutes' WHERE id=:'ticket';
SET LOCAL ROLE diag_client;
DO $$ BEGIN BEGIN PERFORM api.read_device_diagnosis(current_setting('qa.ticket')::uuid); RAISE EXCEPTION '过期工单仍可读取'; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $$;
ROLLBACK TO expired;
SET LOCAL ROLE diag_client;
SELECT api.close_device_diagnosis(:'ticket');
DO $$ BEGIN BEGIN PERFORM api.read_device_diagnosis(current_setting('qa.ticket')::uuid); RAISE EXCEPTION '关闭后仍可读取'; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $$;
ROLLBACK;
