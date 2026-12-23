-- 所有角色和账号只存在本事务；调用方只有平台入口函数执行权。
BEGIN;
SELECT id AS realm FROM data.tenants WHERE is_system \gset
INSERT INTO data.iam_user_groups(tenant_id,id,name,code,path,depth,created_at,updated_at) VALUES(:'realm','onboard-east','华东','onboard-east','/onboard-east',0,0,0);
CREATE ROLE directory_provision_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA api TO directory_provision_client;
GRANT EXECUTE ON FUNCTION api.provision_directory_operator(text,text,integer,text), api.provision_customer_operator(text,text,integer,text,boolean) TO directory_provision_client;
SET LOCAL ROLE directory_provision_client;
DO $$ BEGIN
    BEGIN PERFORM api.provision_directory_operator('onboard-east','qa_staff',4,'入职'); RAISE EXCEPTION '匿名能开通账号'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    BEGIN PERFORM api.provision_directory_operator('grp-root-admins','qa_staff',4,'入职'); RAISE EXCEPTION '可加入受保护超管部门'; EXCEPTION WHEN no_data_found THEN NULL; END;
    BEGIN PERFORM api.provision_directory_operator('onboard-east','qa_staff',1,'入职'); RAISE EXCEPTION '可自选全部数据权限'; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    PERFORM api.provision_directory_operator('onboard-east','qa_staff',4,'员工入职');
    PERFORM api.provision_directory_operator('onboard-east','qa_staff_two',4,'另一员工入职');
    PERFORM api.provision_directory_operator('onboard-east','qa_manager',2,'主管入职');
    BEGIN PERFORM api.provision_directory_operator('onboard-east','qa_staff',2,'重试'); RAISE EXCEPTION '重复用户名可提升权限'; EXCEPTION WHEN unique_violation THEN NULL; END;
END $$;
SELECT set_config('adms.tenant_id',:'realm',true);
DO $$ BEGIN
    BEGIN PERFORM api.provision_directory_operator('onboard-east','qa_other',4,'普通会话'); RAISE EXCEPTION '租户会话可开通账号'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
DO $$ BEGIN
    IF (SELECT count(*) FROM data.iam_roles WHERE group_id='onboard-east')<>2 OR (SELECT count(*) FROM data.iam_user_group_members WHERE group_id='onboard-east')<>3 THEN RAISE EXCEPTION '成员或预设角色不符'; END IF;
    IF EXISTS (SELECT FROM data.platform_administrators a JOIN data.iam_users u USING (id) WHERE u.username IN ('qa_staff','qa_manager','qa_staff_two')) THEN RAISE EXCEPTION '运营人员获得了平台身份'; END IF;
    IF (SELECT count(*) FROM data.principal_effective_apis p JOIN data.iam_users u ON u.id=p.user_id WHERE u.username IN ('qa_staff','qa_manager','qa_staff_two') AND p.api_code='GET:/api/v1/tenant/customers')<>3 OR EXISTS (SELECT FROM data.principal_effective_apis p JOIN data.iam_users u ON u.id=p.user_id WHERE u.username IN ('qa_staff','qa_manager','qa_staff_two') AND p.api_code<>'GET:/api/v1/tenant/customers') THEN RAISE EXCEPTION '运营人员权限与名册权限不一致'; END IF;
END $$;
DELETE FROM data.iam_role_feature_grants WHERE role_id=(SELECT id FROM data.iam_roles WHERE group_id='onboard-east' AND data_scope=4);
SELECT set_config('adms.tenant_id','',true);
SET LOCAL ROLE directory_provision_client;
DO $$ BEGIN
    BEGIN PERFORM api.provision_directory_operator('onboard-east','qa_drift',4,'角色异常'); RAISE EXCEPTION '授予了已偏离预设的角色'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;

DO $$ BEGIN
    PERFORM api.provision_customer_operator('onboard-east','qa_followup',4,'跟进客户',true);
    PERFORM api.provision_customer_operator('onboard-east','qa_followup_two',4,'复用跟进预设',true);
END $$;
RESET ROLE;
SELECT set_config('adms.tenant_id',:'realm',true);
DO $$ BEGIN
    IF (SELECT count(*) FROM data.principal_effective_apis p JOIN data.iam_users u ON u.id=p.user_id WHERE u.username='qa_followup')<>3 THEN RAISE EXCEPTION '跟进预设的接口不符'; END IF;
END $$;
ROLLBACK;
