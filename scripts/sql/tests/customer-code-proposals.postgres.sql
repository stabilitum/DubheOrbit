-- 通过应用函数操作，调用角色无表权限。所有角色、账号和分配都随事务回滚。
BEGIN;
SELECT id AS realm FROM data.tenants WHERE is_system \gset
SELECT id AS customer,session_epoch AS epoch FROM data.tenants WHERE code='default' \gset
INSERT INTO data.iam_user_groups(tenant_id,id,name,code,parent_id,path,depth,created_at,updated_at) VALUES
 (:'realm','tr-east','华东','tr-east',NULL,'/tr-east',0,0,0),(:'realm','tr-north','华北','tr-north',NULL,'/tr-north',0,0,0),
 (:'realm','tr-sh','上海','tr-sh','tr-east','/tr-east/tr-sh',1,0,0);
CREATE ROLE proposal_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA api TO proposal_client;
GRANT EXECUTE ON FUNCTION api.provision_proposal_supervisor(text,text,text),api.request_customer_code(text,text,text,bigint),api.resolve_tenant_code_request(uuid,text,text),api.tenant_code_requests(integer,integer),api.provision_transfer_supervisor(text,text,text),api.provision_customer_operator(text,text,integer,text,boolean),api.transfer_customer_asset(text,bigint,text,text),api.assign_customer_asset(uuid,bigint,bigint,text,text,text),api.operator_customer_directory(text,boolean,integer,bigint) TO proposal_client;
SET LOCAL ROLE proposal_client;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT api.provision_proposal_supervisor('tr-east','qa_proposal_east','授权改码提案') AS manager \gset
SELECT api.provision_proposal_supervisor('tr-north','qa_proposal_north','其他部门') AS north \gset
SELECT api.provision_transfer_supervisor('tr-east','qa_proposal_transfer','仅转交') AS transfer_only \gset
RESET ROLE;
INSERT INTO data.platform_jurisdictions(customer_id,operator_id,duty)
    SELECT :'customer',person,'manage' FROM unnest(ARRAY[:'manager',:'north',:'transfer_only']) person;
SET LOCAL ROLE proposal_client;
SELECT api.assign_customer_asset(:'customer',:epoch,0,'tr-sh',NULL,'分配给子部门');
SELECT set_config('adms.tenant_id',:'realm',true),set_config('adms.actor_id',:'transfer_only',true);
DO $$ BEGIN
    IF api.operator_customer_directory('default',NULL,10,0)#>'{list,0,canProposeCode}' IS DISTINCT FROM 'false'::jsonb THEN RAISE EXCEPTION '转交权意外获得提案入口'; END IF;
    BEGIN PERFORM api.request_customer_code('default','Example','没有动作',1); RAISE EXCEPTION '转交权可以提交'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id',:'north',true);
DO $$ BEGIN
    BEGIN PERFORM api.request_customer_code('default','Example','跨部门',1); RAISE EXCEPTION '越过部门提交'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id',:'manager',true);
DO $$ BEGIN
    IF api.operator_customer_directory('default',NULL,10,0)#>'{list,0,canProposeCode}' IS DISTINCT FROM 'true'::jsonb THEN RAISE EXCEPTION '主管缺少提案入口'; END IF;
END $$;
SELECT api.request_customer_code('default','Proposed','名下客户申请',1) AS req \gset
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','user-bootstrap-admin',true);
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM jsonb_array_elements(api.tenant_code_requests(20,0)->'list') item WHERE item->>'applicant'='qa_proposal_east' AND item->>'state'='pending') THEN RAISE EXCEPTION '申请人或申请状态错误'; END IF;
END $$;
SELECT api.assign_customer_asset(:'customer',:epoch,1,'tr-north',NULL,'转出');
SELECT api.assign_customer_asset(:'customer',:epoch,2,'tr-sh',NULL,'转回');
SELECT set_config('qa.result',api.resolve_tenant_code_request(:'req','approve','尝试旧归属'),true);
DO $$ BEGIN IF current_setting('qa.result')<>'stale' THEN RAISE EXCEPTION '旧分配申请获准'; END IF; END $$;
SELECT set_config('adms.tenant_id',:'realm',true),set_config('adms.actor_id',:'manager',true);
SELECT api.request_customer_code('default','Proposed','撤权场景',3) AS req \gset
RESET ROLE;
DELETE FROM data.iam_role_effective_api_grants WHERE role_id=(SELECT id FROM data.iam_roles WHERE code='operator-propose-tr-east') AND api_code='POST:/api/v1/tenant/customers/{id}/code-requests';
SET LOCAL ROLE proposal_client;
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT set_config('qa.result',api.resolve_tenant_code_request(:'req','approve','已撤权'),true);
DO $$ BEGIN IF current_setting('qa.result')<>'stale' THEN RAISE EXCEPTION '原角色撤权后获准'; END IF; END $$;
SELECT api.assign_customer_asset(:'customer',:epoch,3,'tr-north',NULL,'北区接收');
SELECT set_config('adms.tenant_id',:'realm',true),set_config('adms.actor_id',:'north',true);
SELECT api.request_customer_code('default','ApprovedCustomer','有效提案',4) AS req \gset
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT set_config('qa.result',api.resolve_tenant_code_request(:'req','approve','核准'),true);
RESET ROLE;
DO $$ BEGIN
    IF current_setting('qa.result')<>'approved' OR NOT EXISTS (SELECT FROM data.tenants WHERE code='ApprovedCustomer') THEN RAISE EXCEPTION '有效审批未改码'; END IF;
END $$;
ROLLBACK;
