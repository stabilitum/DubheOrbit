-- 同一连接先后扮演两种运营角色与客户，所有账本、角色和上下文改动在末尾回滚。
BEGIN;
CREATE ROLE operator_directory_client NOLOGIN NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO operator_directory_client;
GRANT EXECUTE ON FUNCTION api.operator_customer_directory(text,boolean,integer,bigint), api.customer_followups(text,bigint), api.add_customer_followup(text,bigint,text) TO operator_directory_client;
SELECT id AS realm FROM data.tenants WHERE is_system \gset
INSERT INTO data.tenants(code,name,package_id) SELECT v.code,v.code,s.package_id FROM data.tenants s CROSS JOIN (VALUES ('op-east'),('op-shanghai'),('op-north')) v(code) WHERE s.is_system;
INSERT INTO data.iam_users(tenant_id,id,username,status,created_at,updated_at)
 SELECT t.id,v.handle,v.handle,v.enabled,0,0 FROM data.tenants t JOIN (VALUES
 ('op-east','qa_east_1',true),('op-east','qa_east_2',true),('op-east','qa_east_disabled',false),('op-north','qa_north_1',true)
 ) v(code,handle,enabled) ON t.code=v.code;
INSERT INTO data.iam_user_groups(tenant_id,id,name,code,parent_id,path,depth,created_at,updated_at) VALUES
 (:'realm','east','东','east',NULL,'/east',0,0,0),(:'realm','north','北','north',NULL,'/north',0,0,0),(:'realm','sh','上海','sh','east','/east/sh',1,0,0);
INSERT INTO data.iam_users(tenant_id,id,username,created_at,updated_at) VALUES (:'realm','sales','qa_ops_sales',0,0),(:'realm','manager','qa_ops_manager',0,0);
INSERT INTO data.iam_user_group_members(tenant_id,group_id,user_id,created_at) VALUES (:'realm','east','sales',0),(:'realm','east','manager',0);
INSERT INTO data.iam_roles(tenant_id,id,name,code,group_id,data_scope,created_at,updated_at) VALUES
 (:'realm','ops-self','员工','ops-self','east',4,0,0),(:'realm','ops-subtree','主管','ops-manager','east',2,0,0),(:'realm','ops-unrelated','其他角色','ops-other','east',1,0,0);
INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at) VALUES
 (:'realm','sales','ops-self','east',0),(:'realm','manager','ops-subtree','east',0),(:'realm','sales','ops-unrelated','east',0);
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES ('ops-self','feature.system.customer-operations.view',0),('ops-subtree','feature.system.customer-operations.view',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES ('ops-self','GET:/api/v1/tenant/customers',0),('ops-subtree','GET:/api/v1/tenant/customers',0),('ops-unrelated','GET:/api/v1/tenant/customers',0);
-- 操作署名、客户版本和即时撤销必须随同一张辖区单提交。
SELECT set_config('adms.actor_id','user-bootstrap-admin',true),set_config('adms.tenant_id','',true);
DO $$ DECLARE client uuid; epoch bigint; revision bigint; actor_version bigint; issued jsonb; BEGIN
    SELECT id,session_epoch,jurisdiction_version INTO STRICT client,epoch,revision FROM data.tenants WHERE code='op-east';
    SELECT jurisdiction_version INTO STRICT actor_version FROM data.iam_users WHERE id='sales';
    issued:=api.change_platform_jurisdiction(client,epoch,revision,'sales','manage',true,'开通验收');
    IF NOT data.has_jurisdiction(client,'sales','manage') OR data.has_jurisdiction(client,'sales','audit')
       OR NOT EXISTS (SELECT FROM data.platform_jurisdiction_orders WHERE id=(issued->>'orderId')::uuid AND actor_id='user-bootstrap-admin')
       OR NOT EXISTS (SELECT FROM audit.audit_event WHERE aggregate_type='jurisdiction_order'
          AND aggregate_id=issued->>'orderId' AND action='platform.jurisdiction.changed'
          AND actor_id='user-bootstrap-admin' AND detail->>'targetTenantId'=client::text
          AND detail->>'operatorId'='sales' AND detail->>'duty'='manage')
       THEN RAISE EXCEPTION '工单未原子关联具名管理辖区与审计'; END IF;
    PERFORM api.change_platform_jurisdiction(client,epoch,revision+1,'sales','manage',false,'撤回验收');
    IF data.has_jurisdiction(client,'sales','manage') OR NOT EXISTS (SELECT FROM data.iam_users
       WHERE id='sales' AND jurisdiction_version=actor_version+2) THEN RAISE EXCEPTION '撤回未生效'; END IF;
    PERFORM set_config('adms.actor_id','sales',true);
    BEGIN PERFORM api.change_platform_jurisdiction(client,epoch,revision+2,'manager','manage',true,'转授');
        RAISE EXCEPTION '允许转授权'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
INSERT INTO data.platform_jurisdictions(customer_id,operator_id,duty)
    SELECT id,person,'manage' FROM data.tenants CROSS JOIN unnest(ARRAY['manager','sales']) person
    WHERE code IN ('op-east','op-shanghai','op-north');
INSERT INTO data.customer_asset_assignments(customer_id,operator_tenant,department_id,employee_id,revision) SELECT c.id,:'realm',v.dept,v.employee,1 FROM (VALUES ('op-east','east','sales'),('op-shanghai','sh',NULL),('op-north','north',NULL)) v(code,dept,employee) JOIN data.tenants c ON c.code=v.code;
SELECT set_config('adms.tenant_id',:'realm',true);
SET LOCAL ROLE operator_directory_client;
DO $$ DECLARE page jsonb; BEGIN
    PERFORM set_config('adms.actor_id','manager',true);
    page:=api.operator_customer_directory('',NULL,1,1);
    IF page->>'total'<>'2' OR page#>>'{list,0,code}' IS DISTINCT FROM 'op-shanghai' OR page#>'{list,0,activeAccountCount}' IS DISTINCT FROM '0'::jsonb OR (page#>'{list,0}') ? 'id' THEN RAISE EXCEPTION '主管分页或字段范围错误: %',page; END IF;
    PERFORM set_config('adms.actor_id','sales',true);
    page:=api.operator_customer_directory('',NULL,20,0);
    IF page->>'total'<>'1' OR page#>>'{list,0,code}' IS DISTINCT FROM 'op-east' OR page#>'{list,0,activeAccountCount}' IS DISTINCT FROM '2'::jsonb THEN RAISE EXCEPTION '仅本人范围借用了另一角色的全部权限'; END IF;
    IF api.operator_customer_directory('north',true,20,0)->>'total'<>'0' THEN RAISE EXCEPTION '搜索总数泄漏其他部门客户'; END IF;
END $$;

DO $$ BEGIN
    BEGIN PERFORM api.add_customer_followup('op-east',1,'普通名册'); RAISE EXCEPTION '只读名册可写'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.customer_followups('op-east',NULL); RAISE EXCEPTION '只读名册可读跟进正文'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES ('ops-self','feature.system.customer-operations.followup',0);
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES ('ops-self','GET:/api/v1/tenant/customers/{id}/followups',0),('ops-unrelated','POST:/api/v1/tenant/customers/{id}/followups',0);
SET LOCAL ROLE operator_directory_client;
DO $$ BEGIN
    BEGIN PERFORM api.add_customer_followup('op-east',1,'拆分授权'); RAISE EXCEPTION '角色可拼接'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at) VALUES ('ops-self','POST:/api/v1/tenant/customers/{id}/followups',0);
SET LOCAL ROLE operator_directory_client;
DO $$ DECLARE page jsonb; BEGIN
    BEGIN PERFORM api.add_customer_followup('op-north',1,'跨部门'); RAISE EXCEPTION '可写其他部门客户'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.add_customer_followup('op-east',2,'旧表单'); RAISE check_violation; EXCEPTION WHEN raise_exception THEN NULL; END;
    BEGIN PERFORM api.add_customer_followup('op-east',1,E'\n '); RAISE EXCEPTION '接受空白记录'; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    FOR i IN 1..21 LOOP PERFORM api.add_customer_followup('OP-EAST',1,'客户记录'||i); END LOOP;
    page:=api.customer_followups('op-east',NULL);
    IF jsonb_array_length(page->'list')<>20 OR page#>>'{list,0,note}'<>'客户记录21' OR page#>>'{list,0,author}'<>'qa_ops_sales' OR page->>'next' IS NULL THEN RAISE EXCEPTION '跟进分页、排序或署名异常'; END IF;
    page:=api.customer_followups('op-east',(page->>'next')::bigint);
    IF jsonb_array_length(page->'list')<>1 OR page->>'next' IS NOT NULL THEN RAISE EXCEPTION '下一页重复或遗漏'; END IF;
END $$;
RESET ROLE;
DO $$ BEGIN
    IF (SELECT count(*) FROM audit.audit_event WHERE action='customer.followup.add' AND actor_id='sales' AND detail ? 'followupId')<>21 OR EXISTS (SELECT FROM audit.audit_event WHERE action='customer.followup.add' AND detail::text LIKE '%客户记录%') THEN RAISE EXCEPTION '跟进审计缺失或包含跟进正文'; END IF;
END $$;
GRANT SELECT ON data.customer_followups TO operator_directory_client;
SET LOCAL ROLE operator_directory_client;
DO $$ BEGIN
    IF EXISTS (SELECT FROM data.customer_followups) THEN RAISE EXCEPTION '运行角色绕过 API 读取正文'; END IF;
END $$;
RESET ROLE;
UPDATE data.customer_asset_assignments SET employee_id=NULL,revision=2 WHERE employee_id='sales';
SET LOCAL ROLE operator_directory_client;
DO $$ BEGIN
    BEGIN PERFORM api.customer_followups('op-east',NULL); RAISE EXCEPTION '转交后可读跟进'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.add_customer_followup('op-east',1,'转交后补写'); RAISE EXCEPTION '转交后可写'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    IF api.operator_customer_directory('',NULL,10,0)->>'total'<>'0' THEN RAISE EXCEPTION '撤回后员工仍看见客户'; END IF;
END $$;
RESET ROLE;
UPDATE data.iam_roles SET data_scope=3 WHERE id='ops-subtree';
SELECT set_config('adms.actor_id','manager',true);
SET LOCAL ROLE operator_directory_client;
DO $$ BEGIN
    IF api.operator_customer_directory('',NULL,20,0)->>'total'<>'1' THEN RAISE EXCEPTION '仅本部门含下级'; END IF;
END $$;
RESET ROLE;
UPDATE data.iam_roles SET data_scope=5 WHERE id='ops-subtree';
INSERT INTO data.role_selected_departments VALUES (:'realm','ops-subtree','north');
SET LOCAL ROLE operator_directory_client;
DO $$ DECLARE page jsonb; BEGIN
    page:=api.operator_customer_directory('',NULL,20,0);
    IF page->>'total'<>'1' OR page#>>'{list,0,code}' IS DISTINCT FROM 'op-north' OR page#>'{list,0,activeAccountCount}' IS DISTINCT FROM '1'::jsonb THEN RAISE EXCEPTION '自定义部门范围错误'; END IF;
END $$;
RESET ROLE;
UPDATE data.iam_roles SET data_scope=1 WHERE id='ops-subtree';
SET LOCAL ROLE operator_directory_client;
DO $$ BEGIN
    IF api.operator_customer_directory('',NULL,20,0)->>'total'<>'3' THEN RAISE EXCEPTION '本运营域全部范围不符'; END IF;
END $$;
RESET ROLE;
DELETE FROM data.tenant_package_features WHERE feature_key='feature.system.customer-operations.view';
SET LOCAL ROLE operator_directory_client;
DO $$ BEGIN
    BEGIN PERFORM api.operator_customer_directory('',NULL,10,0); RAISE EXCEPTION '套餐撤权后仍可读'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
SET LOCAL ROLE operator_directory_client;
DO $$ BEGIN
    BEGIN PERFORM api.operator_customer_directory('',NULL,10,0); RAISE EXCEPTION '客户上下文可枚举运营客户'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK;
