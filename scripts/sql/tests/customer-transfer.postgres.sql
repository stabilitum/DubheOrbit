-- 通过应用函数操作，调用角色无表权限。所有角色、账号和分配都随事务回滚。
BEGIN;
SELECT id AS realm FROM data.tenants WHERE is_system \gset
SELECT id AS customer,session_epoch AS epoch FROM data.tenants WHERE code='default' \gset
INSERT INTO data.iam_user_groups(tenant_id,id,name,code,parent_id,path,depth,created_at,updated_at) VALUES
 (:'realm','tr-east','华东','tr-east',NULL,'/tr-east',0,0,0),(:'realm','tr-north','华北','tr-north',NULL,'/tr-north',0,0,0),
 (:'realm','tr-sh','上海','tr-sh','tr-east','/tr-east/tr-sh',1,0,0);
CREATE ROLE customer_transfer_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA api TO customer_transfer_client;
GRANT EXECUTE ON FUNCTION api.provision_transfer_supervisor(text,text,text),api.provision_customer_operator(text,text,integer,text,boolean),api.transfer_customer_asset(text,bigint,text,text),api.assign_customer_asset(uuid,bigint,bigint,text,text,text),api.operator_customer_directory(text,boolean,integer,bigint) TO customer_transfer_client;
SET LOCAL ROLE customer_transfer_client;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT api.provision_transfer_supervisor('tr-east','qa_transfer_manager','开通主管') AS manager \gset
SELECT api.provision_transfer_supervisor('tr-north','qa_transfer_north','开通北区主管') AS north \gset
SELECT api.provision_customer_operator('tr-east','qa_transfer_east',4,'开通员工',true) AS east \gset
SELECT api.provision_customer_operator('tr-sh','qa_transfer_sh',4,'开通员工',false) AS sh \gset
RESET ROLE;
INSERT INTO data.platform_jurisdictions(customer_id,operator_id,duty)
    SELECT :'customer',person,'manage' FROM unnest(ARRAY[:'manager',:'north',:'east',:'sh']) person;
SET LOCAL ROLE customer_transfer_client;
SELECT api.assign_customer_asset(:'customer',:epoch,0,'tr-east',:'east','首次分配');
DO $$ BEGIN
    BEGIN PERFORM api.provision_transfer_supervisor('tr-east','qa_transfer_east','重名'); RAISE EXCEPTION '借用开通提高既有账号权限'; EXCEPTION WHEN unique_violation THEN NULL; END;
END $$;
RESET ROLE;
-- 故意给东区主管第二个北区角色；两个独立范围不能拼接成一个转交授权。
INSERT INTO data.iam_user_group_members(tenant_id,user_id,group_id,primary_group,created_at) VALUES(:'realm',:'manager','tr-north',false,0);
INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,group_id,role_id,created_at) SELECT :'realm',:'manager',group_id,id,0 FROM data.iam_roles WHERE code='operator-transfer-tr-north';
SET LOCAL ROLE customer_transfer_client;
SELECT set_config('adms.tenant_id',:'realm',true),set_config('adms.actor_id',:'east',true);
DO $$ BEGIN
    IF api.operator_customer_directory('default',NULL,10,0)#>'{list,0,canTransfer}' IS DISTINCT FROM 'false'::jsonb THEN RAISE EXCEPTION '跟进员工获转交入口'; END IF;
    BEGIN PERFORM api.transfer_customer_asset('default',1,'qa_transfer_sh','员工自行转交'); RAISE EXCEPTION '跟进角色能转交'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id',:'manager',true);
DO $$ BEGIN
    IF api.operator_customer_directory('default',NULL,10,0)#>'{list,0,canTransfer}' IS DISTINCT FROM 'true'::jsonb THEN RAISE EXCEPTION '主管不能从名册转交'; END IF;
    BEGIN PERFORM api.transfer_customer_asset('default',1,'qa_transfer_north','拼接角色'); RAISE EXCEPTION '可跨独立角色转交'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.transfer_customer_asset('default',1,'qa_transfer_manager','自行认领'); RAISE EXCEPTION '可转给自己'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    IF api.transfer_customer_asset('DEFAULT',1,'QA_TRANSFER_SH','转给上海下属')<>2 THEN RAISE EXCEPTION '成功版本不符'; END IF;
    BEGIN PERFORM api.transfer_customer_asset('default',1,'qa_transfer_east','先前打开的表单'); RAISE EXCEPTION '旧归属可覆盖' USING ERRCODE='XX000'; EXCEPTION WHEN raise_exception THEN NULL; END;
END $$;
SELECT set_config('adms.tenant_id',:'customer',true);
DO $$ BEGIN
    BEGIN PERFORM api.transfer_customer_asset('default',2,'qa_transfer_east','客户身份'); RAISE EXCEPTION '客户上下文可转交'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.tenant_id',:'realm',true);
RESET ROLE;
UPDATE data.iam_user_groups SET status=false WHERE id='tr-sh';
SET LOCAL ROLE customer_transfer_client;
DO $$ BEGIN
    BEGIN PERFORM api.transfer_customer_asset('default',2,'qa_transfer_east','禁用归属部门'); RAISE EXCEPTION '停用部门仍可转交'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
UPDATE data.iam_user_groups SET status=true WHERE id='tr-sh';
DELETE FROM data.tenant_package_features WHERE feature_key='feature.system.customer-operations.transfer' AND package_id=(SELECT package_id FROM data.tenants WHERE is_system);
SET LOCAL ROLE customer_transfer_client;
DO $$ BEGIN
    IF api.operator_customer_directory('default',NULL,10,0)#>'{list,0,canTransfer}' IS DISTINCT FROM 'false'::jsonb THEN RAISE EXCEPTION '套餐撤权后仍显示转交'; END IF;
    BEGIN PERFORM api.transfer_customer_asset('default',2,'qa_transfer_east','套餐撤权'); RAISE EXCEPTION '套餐撤权后仍可转交'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM data.customer_asset_assignments a JOIN data.iam_users u ON u.id=a.employee_id WHERE a.department_id='tr-sh' AND u.username='qa_transfer_sh' AND a.revision=2) OR
      (SELECT count(*) FROM audit.audit_event WHERE action='customer.asset.transfer' AND detail->>'targetTenantCode'='default' AND detail->'before'->>'departmentId'='tr-east' AND detail->'after'->>'departmentId'='tr-sh')<>1 THEN RAISE EXCEPTION '持久化归属或审计不符'; END IF;
END $$;
ROLLBACK;
