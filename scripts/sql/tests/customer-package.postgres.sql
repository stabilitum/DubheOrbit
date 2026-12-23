-- 验证真实分配、套餐绑定与会话代次。客户端不持有任何业务表权限。
BEGIN;
SELECT id AS realm FROM data.tenants WHERE is_system \gset
SELECT id AS customer,session_epoch AS epoch FROM data.tenants WHERE code='default' \gset
INSERT INTO data.tenant_packages(code,name) VALUES('qa_other','备用计划') RETURNING id AS other \gset
INSERT INTO data.iam_user_groups(tenant_id,id,name,code,parent_id,path,depth,created_at,updated_at) VALUES
 (:'realm','pk-east','华东','pk-east',NULL,'/pk-east',0,0,0),(:'realm','pk-north','华北','pk-north',NULL,'/pk-north',0,0,0),
 (:'realm','pk-sh','上海','pk-sh','pk-east','/pk-east/pk-sh',1,0,0);
CREATE ROLE package_operator_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA api TO package_operator_client;
GRANT EXECUTE ON FUNCTION api.provision_proposal_supervisor(text,text,text,boolean),api.provision_proposal_supervisor(text,text,text),api.request_customer_code(text,text,text,bigint),api.provision_package_supervisor(text,text,text),api.provision_transfer_supervisor(text,text,text),api.assign_customer_asset(uuid,bigint,bigint,text,text,text),api.operator_customer_directory(text,boolean,integer,bigint),api.customer_package_options(text,text,integer,bigint),api.change_customer_package(text,bigint,bigint,uuid,text) TO package_operator_client;
SET LOCAL ROLE package_operator_client;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true),set_config('qa.other',:'other',true),set_config('qa.epoch',:'epoch',true);
SELECT api.provision_package_supervisor('pk-east','qa_package_east','仅套餐') AS single_package \gset
SELECT api.provision_proposal_supervisor('pk-east','qa_single_proposal','仅改码提案') AS single_proposal \gset
SELECT api.provision_proposal_supervisor('pk-east','qa_combined','组合主管',true) AS manager \gset
SELECT api.provision_package_supervisor('pk-north','qa_package_north','其他部门主管') AS north \gset
SELECT api.provision_transfer_supervisor('pk-east','qa_package_transfer','仅转交') AS transfer_only \gset
RESET ROLE;
INSERT INTO data.platform_jurisdictions(customer_id,operator_id,duty)
    SELECT :'customer',person,'manage' FROM unnest(ARRAY[:'manager',:'north',:'transfer_only',:'single_package',:'single_proposal']) person;
SET LOCAL ROLE package_operator_client;
SELECT api.assign_customer_asset(:'customer',:epoch,0,'pk-sh',NULL,'客户分给下属部门');
SELECT set_config('adms.tenant_id',:'realm',true),set_config('adms.actor_id',:'transfer_only',true);
DO $$ BEGIN
    IF api.operator_customer_directory('default',NULL,10,0)#>'{list,0,canChangePackage}' IS DISTINCT FROM 'false'::jsonb THEN RAISE EXCEPTION '转交权产生换套餐入口'; END IF;
    BEGIN PERFORM api.customer_package_options('default','',10,0); RAISE EXCEPTION '无权读取备选套餐'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.change_customer_package('default',1,current_setting('qa.epoch')::bigint,current_setting('qa.other')::uuid,'无权'); RAISE EXCEPTION '无权切换成功'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id',:'single_package',true);
DO $$ BEGIN
    BEGIN PERFORM api.request_customer_code('default','Example','仅套餐',1); RAISE EXCEPTION '套餐权意外授予提案'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id',:'single_proposal',true);
DO $$ BEGIN
    BEGIN PERFORM api.customer_package_options('default','',10,0); RAISE EXCEPTION '提案权意外授予套餐'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id',:'north',true);
DO $$ BEGIN
    BEGIN PERFORM api.change_customer_package('default',1,current_setting('qa.epoch')::bigint,current_setting('qa.other')::uuid,'越过部门'); RAISE EXCEPTION '跨部门切换成功'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id',:'manager',true);
DO $$ BEGIN
    IF api.operator_customer_directory('default',NULL,10,0)#>'{list,0,canChangePackage}' IS DISTINCT FROM 'true'::jsonb OR api.customer_package_options('dEfaULT','备用',10,0)#>>'{list,0,id}' IS DISTINCT FROM current_setting('qa.other') THEN RAISE EXCEPTION '名下客户缺入口或选项'; END IF;
    BEGIN PERFORM api.change_customer_package('default',1,current_setting('qa.epoch')::bigint+1,current_setting('qa.other')::uuid,'过期页面'); RAISE check_violation; EXCEPTION WHEN raise_exception THEN NULL; END;
END $$;
SELECT api.request_customer_code('default','NewCode','组合主管提出申请',1);
SELECT api.change_customer_package('DeFaULT',1,:epoch,:'other','客户升级');
RESET ROLE;
DO $$ BEGIN
    IF NOT EXISTS(SELECT FROM data.tenants WHERE code='default' AND package_id=current_setting('qa.other')::uuid AND session_epoch=current_setting('qa.epoch')::bigint+1) THEN RAISE EXCEPTION '套餐未更新或未撤销旧登录'; END IF;
END $$;
SET LOCAL ROLE package_operator_client;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true),set_config('adms.tenant_id','',true);
SELECT api.assign_customer_asset(:'customer',:epoch+1,1,'pk-north',NULL,'转交华北');
SELECT set_config('adms.tenant_id',:'realm',true),set_config('adms.actor_id',:'manager',true);
DO $$ BEGIN
    BEGIN PERFORM api.request_customer_code('default','Example','转出后',2); RAISE EXCEPTION '转出后仍能改码提案'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.customer_package_options('default','',10,0); RAISE EXCEPTION '转出后仍能看选项'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.change_customer_package('default',1,current_setting('qa.epoch')::bigint+1,current_setting('qa.other')::uuid,'转交后的旧页面'); RAISE EXCEPTION '转交后仍能提交'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK;
