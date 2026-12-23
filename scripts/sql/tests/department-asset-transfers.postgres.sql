-- 使用开通流程的真实角色与套餐，将数据库、运行账号和审计放在可回滚的同一夹具内。
BEGIN;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT tenant_id AS realm,principal_id AS owner FROM api.provision_tenant(
    'transfer-test','部门转移验收',(SELECT id FROM data.tenant_packages WHERE code='default'),'transfer-owner') \gset
SELECT set_config('adms.tenant_id',:'realm',true),set_config('adms.actor_id',:'owner',true),
    set_config('qa.transfer_owner',:'owner',true);
SELECT group_id AS root FROM data.iam_user_group_members WHERE user_id=:'owner' \gset
INSERT INTO data.iam_user_groups(id,parent_id,name,code,path,depth,created_at,updated_at)
    VALUES('transfer-target',:'root','接收部门','target','/admins/target',1,0,0);
INSERT INTO data.iam_users(id,username,default_scope,created_at,updated_at)
    SELECT name,name,'DEPT_SUBTREE',0,0 FROM unnest(ARRAY['tr-source','tr-target','tr-admin','tr-member']) name;
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES
    ('tr-source',:'root',0),('tr-target','transfer-target',0),('tr-admin',:'root',0),('tr-member','transfer-target',0);
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at)
    SELECT p.member,r.id,m.group_id,0 FROM (VALUES ('tr-source','dept.manager'),('tr-target','dept.manager'),
        ('tr-target','tenant.admin'),('tr-admin','tenant.admin'),('tr-member','tenant.member')) p(member,role_key)
    JOIN data.iam_user_group_members m ON m.user_id=p.member
    JOIN data.iam_roles r ON r.tenant_id=m.tenant_id AND r.tenant_role_key=p.role_key;
INSERT INTO data.devices(id,name,type,status) SELECT id,id,'other','offline'
    FROM unnest(ARRAY['tr-single','tr-first','tr-last','tr-rejected','tr-deny']) id;
INSERT INTO data.asset_co_owners(tenant_id,device_id,user_id) VALUES (:'realm','tr-single','tr-source'),(:'realm','tr-single','tr-member');
CREATE ROLE transfer_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO transfer_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO transfer_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA api TO transfer_runtime;
DO $$
DECLARE t uuid; batch uuid; rejected uuid; denied uuid; v bigint; moved integer; owner_id text:=current_setting('qa.transfer_owner');
BEGIN
    PERFORM set_config('adms.actor_id','tr-source',true);
    SELECT ownership_version INTO STRICT v FROM data.devices WHERE id='tr-single';
    BEGIN
        PERFORM api.request_department_asset_transfer('transfer-target','tr-member',ARRAY['tr-first','tr-last'],
            ARRAY[1,1]::bigint[],'批量越权');
        RAISE EXCEPTION '普通主管可发起批量转移';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    t:=api.request_department_asset_transfer('transfer-target','tr-member',ARRAY['tr-single'],ARRAY[v],'调拨单台设备');
    BEGIN
        PERFORM api.review_department_asset_transfer(t,'manager',true,'自行审批');
        RAISE EXCEPTION '发起人可审批自己工单';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id','tr-target',true);
    PERFORM api.review_department_asset_transfer(t,'manager',true,'接收');
    BEGIN
        PERFORM api.review_department_asset_transfer(t,'admin',true,'替另一岗审批');
        RAISE EXCEPTION '一人代替两岗审批';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
    PERFORM set_config('adms.actor_id',owner_id,true);
    BEGIN
        PERFORM api.execute_department_asset_transfer(t);
        RAISE EXCEPTION '主管发起的工单缺少管理员审批仍被执行';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
    PERFORM set_config('adms.actor_id','tr-admin',true);
    PERFORM api.review_department_asset_transfer(t,'admin',true,'批准');
    PERFORM set_config('adms.request_id','transfer-execution',true);
    moved:=api.execute_department_asset_transfer(t);
    IF moved<>1 OR NOT EXISTS (SELECT FROM data.devices d WHERE d.id='tr-single'
        AND d.owner_id='tr-member' AND d.department_id='transfer-target' AND d.group_name='默认分组'
        AND d.ownership_version>v) OR EXISTS (SELECT FROM data.asset_co_owners WHERE device_id='tr-single') THEN
        RAISE EXCEPTION '转移未同步更新部门、负责人、分组或协管'; END IF;
    IF NOT EXISTS (SELECT FROM audit.audit_event WHERE action='asset.ownership.transferred'
        AND aggregate_id='tr-single' AND actor_id='tr-admin' AND detail->>'ticketId'=t::text
        AND request_id='transfer-execution') THEN RAISE EXCEPTION '缺少工单执行人的归属审计'; END IF;
    BEGIN
        PERFORM api.execute_department_asset_transfer(t);
        RAISE EXCEPTION '已完成工单可再次执行';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;

    PERFORM set_config('adms.actor_id',owner_id,true);
    batch:=api.request_department_asset_transfer('transfer-target','tr-member',ARRAY['tr-first','tr-last'],
        ARRAY[1,1]::bigint[],'批量资产迁移');
    rejected:=api.request_department_asset_transfer('transfer-target','tr-member',ARRAY['tr-rejected'],ARRAY[1]::bigint[],'回绝用例');
    denied:=api.request_department_asset_transfer('transfer-target','tr-member',ARRAY['tr-deny'],ARRAY[1]::bigint[],'拒绝用例');
    PERFORM set_config('adms.actor_id','tr-target',true);
    PERFORM api.review_department_asset_transfer(batch,'manager',true,'同意');
    PERFORM api.review_department_asset_transfer(rejected,'manager',false,'回绝');
    PERFORM api.review_department_asset_transfer(denied,'manager',true,'同意');
    PERFORM set_config('adms.actor_id','tr-admin',true);
    PERFORM api.review_department_asset_transfer(batch,'admin',true,'批准');
    UPDATE data.iam_users SET status=false WHERE id='tr-target';
    BEGIN
        PERFORM api.execute_department_asset_transfer(batch);
        RAISE EXCEPTION '审批人员停用后仍可执行';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
    UPDATE data.iam_users SET status=true WHERE id='tr-target';
    BEGIN
        PERFORM api.execute_department_asset_transfer(rejected);
        RAISE EXCEPTION '已拒绝工单可执行';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
    UPDATE data.devices SET ownership_version=ownership_version+1 WHERE id='tr-last';
    BEGIN
        PERFORM api.execute_department_asset_transfer(batch);
        RAISE EXCEPTION '过期设备版本仍可执行';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
    IF EXISTS (SELECT FROM data.devices WHERE id IN ('tr-first','tr-last') AND department_id='transfer-target')
      OR EXISTS (SELECT FROM audit.audit_event WHERE action='asset.ownership.transferred' AND detail->>'ticketId'=batch::text)
      THEN RAISE EXCEPTION '失败的整批转移留下了部分归属或审计'; END IF;

    PERFORM set_config('adms.actor_id',owner_id,true);
    batch:=api.request_department_asset_transfer('transfer-target','tr-member',ARRAY['tr-first','tr-last'],
        ARRAY[1,2]::bigint[],'按最新版本重新发起');
    PERFORM set_config('adms.actor_id','tr-target',true);
    PERFORM api.review_department_asset_transfer(batch,'manager',true,'接收两台设备');
    PERFORM set_config('adms.actor_id','tr-admin',true);
    PERFORM api.review_department_asset_transfer(batch,'admin',true,'批准两台设备');
    moved:=api.execute_department_asset_transfer(batch);
    IF moved<>2 OR (SELECT count(*) FROM data.devices d
        WHERE d.id IN ('tr-first','tr-last') AND d.department_id='transfer-target' AND d.owner_id='tr-member')<>2 THEN
        RAISE EXCEPTION '重新审批后的批量转移未全部生效'; END IF;

    INSERT INTO data.device_access_rules(tenant_id,user_id,department_id,action,effect)
        VALUES(data.session_tenant(),'tr-admin','transfer-target','manage','deny');
    BEGIN
        PERFORM api.execute_department_asset_transfer(denied);
        RAISE EXCEPTION '迁入目标部门绕过执行人的显式拒绝';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    IF EXISTS (SELECT FROM data.devices WHERE id='tr-deny' AND department_id='transfer-target') THEN
        RAISE EXCEPTION '目标拒绝后未回滚设备'; END IF;
END $$;
SET LOCAL ROLE transfer_runtime;
DO $$
BEGIN
    PERFORM set_config('adms.actor_id','tr-admin',true);
    IF EXISTS (SELECT FROM data.department_asset_transfers) OR EXISTS (SELECT FROM data.department_asset_transfer_items)
      OR (SELECT count(*) FROM api.list_department_asset_transfers(NULL,100))<>5 THEN
        RAISE EXCEPTION '运行账号无法合法查询工单或可直接读取工单私表'; END IF;
    PERFORM set_config('adms.actor_id','tr-member',true);
    BEGIN
        PERFORM api.list_department_asset_transfers(NULL,100);
        RAISE EXCEPTION '普通成员可列出部门转移工单';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK;
