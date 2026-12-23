-- 普通运行角色即使有部署默认的 SELECT/EXECUTE，也不能枚举账本或在客户上下文分配。
BEGIN;
CREATE ROLE asset_assignment_client NOLOGIN NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO asset_assignment_client;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO asset_assignment_client;
GRANT EXECUTE ON FUNCTION api.assign_customer_asset(uuid,bigint,bigint,text,text,text), api.customer_asset_assignment(uuid) TO asset_assignment_client;
INSERT INTO data.iam_users (tenant_id,id,username,created_at,updated_at)
    SELECT id,'qa-sales','qa_assignment_sales',0,0 FROM data.tenants WHERE is_system;
INSERT INTO data.iam_users (tenant_id,id,username,created_at,updated_at)
    SELECT id,'qa-customer','qa_assignment_customer',0,0 FROM data.tenants WHERE code='default';
INSERT INTO data.iam_user_groups(tenant_id,id,name,code,path,depth,created_at,updated_at)
    SELECT id,'qa-east','华东','east','/east',0,0,0 FROM data.tenants WHERE is_system;
INSERT INTO data.iam_user_group_members(tenant_id,group_id,user_id,created_at)
    SELECT id,'qa-east','qa-sales',0 FROM data.tenants WHERE is_system;
SET LOCAL ROLE asset_assignment_client;
DO $$ DECLARE customer uuid; system_id uuid; epoch bigint;
BEGIN
    SELECT id,session_epoch INTO STRICT customer,epoch FROM data.tenants WHERE code='default';
    SELECT id INTO STRICT system_id FROM data.tenants WHERE is_system;
    PERFORM set_config('adms.actor_id','qa-sales',true);
    BEGIN PERFORM api.assign_customer_asset(customer,epoch,0,'qa-east','qa-sales','员工自行认领'); RAISE EXCEPTION '普通员工自行取得资产'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM api.customer_asset_assignment(customer); RAISE EXCEPTION '员工可读取平台分配'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    PERFORM set_config('adms.tenant_id',customer::text,true);
    BEGIN PERFORM api.assign_customer_asset(customer,epoch,0,'qa-east',NULL,'使用客户身份'); RAISE EXCEPTION '客户上下文取得平台权限'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.tenant_id','',true);
    BEGIN PERFORM api.assign_customer_asset(system_id,epoch,0,'qa-east',NULL,'系统租户'); RAISE EXCEPTION '系统租户被分配'; EXCEPTION WHEN no_data_found THEN NULL; END;
    BEGIN PERFORM api.assign_customer_asset(customer,epoch,0,'qa-east','qa-customer','客户内部用户'); RAISE EXCEPTION '客户用户可以作为运营员工'; EXCEPTION WHEN no_data_found THEN NULL; END;
    BEGIN PERFORM api.assign_customer_asset(customer,epoch,0,'grp-root-admins','qa-sales','非本部门'); RAISE EXCEPTION '可分配给其他部门成员'; EXCEPTION WHEN no_data_found THEN NULL; END;
    BEGIN PERFORM api.assign_customer_asset(customer,epoch-1,0,'qa-east',NULL,'旧租户版本'); RAISE EXCEPTION '旧租户版本写入' USING ERRCODE='XX000'; EXCEPTION WHEN raise_exception THEN NULL; END;
    IF api.assign_customer_asset(customer,epoch,0,'qa-east',NULL,'部门认领')<>1 THEN RAISE EXCEPTION '初次分配错误'; END IF;
    IF EXISTS(SELECT FROM data.customer_asset_assignments) THEN RAISE EXCEPTION '运行角色可枚举账本'; END IF;
    IF (api.customer_asset_assignment(customer)->>'departmentName') IS DISTINCT FROM '华东' THEN RAISE EXCEPTION '平台查询未返回当前分配'; END IF;
    BEGIN PERFORM api.assign_customer_asset(customer,epoch,0,'qa-east','qa-sales','旧表单'); RAISE EXCEPTION '旧表单覆盖分配' USING ERRCODE='XX000'; EXCEPTION WHEN raise_exception THEN NULL; END;
    IF api.assign_customer_asset(customer,epoch,1,'qa-east','qa-sales','指定跟进人')<>2 THEN RAISE EXCEPTION '分配员工失败'; END IF;
    IF api.assign_customer_asset(customer,epoch,2,NULL,NULL,'撤回')<>3 THEN RAISE EXCEPTION '撤回分配失败'; END IF;
    BEGIN PERFORM api.assign_customer_asset(customer,epoch,0,'qa-east','qa-sales','重新认领'); RAISE EXCEPTION '撤回后旧表单可复活分配' USING ERRCODE='XX000'; EXCEPTION WHEN raise_exception THEN NULL; END;
END $$;
RESET ROLE;
DO $$ BEGIN
    IF NOT EXISTS(SELECT FROM data.customer_asset_assignments WHERE customer_id=(SELECT id FROM data.tenants WHERE code='default') AND revision=3 AND department_id IS NULL AND employee_id IS NULL) THEN RAISE EXCEPTION '撤回未持久化'; END IF;
    IF (SELECT count(*) FROM audit.audit_event WHERE action='customer.asset.assign' AND actor_id='user-bootstrap-admin')<>3 OR NOT EXISTS(
        SELECT FROM audit.audit_event WHERE action='customer.asset.assign' AND detail->>'targetTenantCode'='default' AND detail->>'revision'='3'
        AND detail->'before'->>'employeeId'='qa-sales' AND detail->'after'->'employeeId'='null'::jsonb
    ) THEN RAISE EXCEPTION '客户转交审计与分配不一致'; END IF;
END $$;
ROLLBACK;
