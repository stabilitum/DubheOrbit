-- 仅在隔离库调用实际登记入口。任何成员无效时，设备、创建者授权、通知和审计一并回滚。
BEGIN;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT tenant_id AS realm,principal_id AS creator FROM api.provision_tenant(
    'asset-registration','设备归属验收',(SELECT id FROM data.tenant_packages WHERE code='default'),'registration-owner'
) \gset
SELECT set_config('adms.tenant_id',:'realm',true),set_config('adms.actor_id',:'creator',true);
SELECT group_id AS home FROM data.iam_user_group_members WHERE tenant_id=:'realm' AND user_id=:'creator' \gset
INSERT INTO data.iam_users(id,username,created_at,updated_at)
SELECT 'creation-member-'||n,'creation-member-'||n,0,0 FROM generate_series(1,18) n;
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at)
SELECT 'creation-member-'||n,:'home',0 FROM generate_series(1,18) n;
CREATE FUNCTION pg_temp.register_asset(id text, owner_id text, co_owners text[]) RETURNS void LANGUAGE sql AS $$
    SELECT api.register_device(id,id,'other','offline',NULL,2049,NULL,NULL,'none','nfs',true,NULL,NULL,
        NULL,'192.0.2.5',NULL,NULL,NULL,1000,false,NULL,owner_id,co_owners)
$$;
SELECT pg_temp.register_asset('creation-default',NULL,'{}');
SELECT pg_temp.register_asset('creation-assigned','creation-member-18',
    ARRAY(SELECT 'creation-member-'||n FROM generate_series(1,16) n));
DO $$
DECLARE actor text:=current_setting('adms.actor_id'); failed text[];
BEGIN
    IF NOT EXISTS (SELECT FROM data.devices WHERE id='creation-default' AND owner_id=actor AND created_by=actor
        AND department_id=data.asset_user_department(data.session_tenant(),actor) AND ownership_version=1) THEN
        RAISE EXCEPTION '未指定归属时没有使用创建者及其主部门'; END IF;
    IF (SELECT count(*) FROM data.asset_co_owners WHERE device_id='creation-assigned')<>16
       OR NOT EXISTS (SELECT FROM data.asset_creator_grants WHERE device_id='creation-assigned' AND user_id=actor
           AND revoked_at IS NULL)
       OR NOT EXISTS (SELECT FROM data.tenant_notices WHERE ownership_device_id='creation-assigned'
           AND user_target='creation-member-18') THEN RAISE EXCEPTION '创建时归属、通知或创建者授权缺失'; END IF;
    FOR failed IN SELECT members FROM (VALUES
        (ARRAY(SELECT 'creation-member-'||n FROM generate_series(1,17) n)),
        (ARRAY['creation-member-1','creation-missing']), (ARRAY['creation-member-1','creation-member-1']),
        (ARRAY['creation-member-18'])) AS attempts(members) LOOP
        BEGIN
            PERFORM pg_temp.register_asset('creation-rejected','creation-member-18',failed);
            RAISE EXCEPTION '接受了不合格的协管集合';
        EXCEPTION WHEN invalid_parameter_value OR check_violation OR foreign_key_violation THEN NULL;
        END;
        IF EXISTS (SELECT FROM data.devices WHERE id='creation-rejected')
           OR EXISTS (SELECT FROM data.tenant_notices WHERE ownership_device_id='creation-rejected')
           OR EXISTS (SELECT FROM audit.audit_event WHERE related_resource='creation-rejected') THEN
            RAISE EXCEPTION '无效成员导致设备部分写入'; END IF;
    END LOOP;
END $$;
-- 走实际批量导入和平台代建入口，覆盖第二行失败时首行授权、审计和设备一并回滚。
INSERT INTO data.device_platforms(name,defaults) VALUES('import-nfs',
    '{"systemType":"unix","protocol":"nfs","layout":{"methods":[{"protocol":"nfs","port":2049}],"accounts":[]}}');
SELECT api.import_devices(NULL,'[{"name":"导入甲","platform":"import-nfs","address":"192.0.2.7"},
    {"name":"导入乙","platform":"import-nfs","address":"192.0.2.8","ownerId":"creation-member-1","coOwnerIds":["creation-member-2"]}]');
DO $$ BEGIN
    BEGIN
        PERFORM api.import_devices(NULL,'[{"name":"回滚甲","platform":"import-nfs","address":"192.0.2.7"},
            {"name":"回滚乙","platform":"import-nfs","address":"192.0.2.8","ownerId":"not-a-member"}]');
        RAISE EXCEPTION '无效第二行成功提交';
    EXCEPTION WHEN check_violation OR foreign_key_violation THEN NULL; END;
    IF EXISTS(SELECT FROM data.devices WHERE name IN ('回滚甲','回滚乙')) OR NOT EXISTS (
        SELECT FROM data.devices d JOIN data.asset_co_owners c ON (c.tenant_id,c.device_id)=(d.tenant_id,d.id)
        WHERE d.name='导入乙' AND d.owner_id='creation-member-1' AND c.user_id='creation-member-2') THEN
        RAISE EXCEPTION '导入不是原子操作或丢失设备归属'; END IF;
    BEGIN
        PERFORM api.import_devices('asset-registration','[{"name":"越界代建","platform":"Windows","address":"192.0.2.7"}]');
        RAISE EXCEPTION '租户主体可进入平台代建接口';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.tenant_id','',true),set_config('adms.platform_scope','true',true),
    api.set_audit_context('user-bootstrap-admin','device-proxy-fixture',NULL,NULL);
SELECT api.import_devices('asset-registration',jsonb_build_array(jsonb_build_object('name','代建甲','platform','Windows',
    'address','192.0.2.8','departmentId',:'home','ownerId','creation-member-1')));
SELECT set_config('adms.tenant_id',:'realm',true),set_config('adms.platform_scope','',true);
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM data.devices d JOIN audit.audit_event a ON (a.tenant_id,a.aggregate_id)=(d.tenant_id,d.id)
        WHERE d.name='代建甲' AND d.owner_id='creation-member-1' AND d.auth_type='pending' AND d.credential_id IS NULL
          AND d.created_by='user-bootstrap-admin' AND a.action='platform.asset.created'
          AND a.actor_id='user-bootstrap-admin' AND a.request_id='device-proxy-fixture') THEN
        RAISE EXCEPTION '代建设备未保留平台操作者、目标成员或待绑定状态'; END IF;
END $$;
SELECT set_config('adms.actor_id',:'creator',true);
DO $$ BEGIN
    IF EXISTS (SELECT FROM data.current_device_scope s JOIN data.devices d ON (s.tenant_id,s.device_id)=(d.tenant_id,d.id)
        WHERE d.name='代建甲' AND s.action='connect') THEN RAISE EXCEPTION '待绑定凭据的代建设备被允许连接'; END IF;
END $$;
-- 按真实运营账号和辖区变更单验收：只读名册、审计辖区、辖区撤销均不能代建。
SELECT set_config('adms.tenant_id','',true),set_config('adms.platform_scope','true',true),
    api.set_audit_context('user-bootstrap-admin','proxy-operator-setup',NULL,NULL);
SELECT id AS sys_realm FROM data.tenants WHERE is_system \gset
INSERT INTO data.iam_user_groups(tenant_id,id,name,code,path,depth,created_at,updated_at)
    VALUES(:'sys_realm','proxy-ops','代建运营部','proxy-ops','/proxy-ops',0,0,0);
SELECT api.provision_directory_operator('proxy-ops','proxy_operator',4,'验证辖区代建') AS operator \gset
SELECT api.change_platform_jurisdiction(id,session_epoch,jurisdiction_version,:'operator','manage',true,'分配管理辖区')
    FROM data.tenants WHERE id=:'realm';
SELECT set_config('adms.tenant_id',:'sys_realm',true),set_config('adms.platform_scope','',true),
    api.set_audit_context(:'operator','proxy-operator-create',NULL,NULL);
SELECT set_config('qa.proxy_row', jsonb_build_array(jsonb_build_object('name','运营代建','platform','Windows',
    'address','192.0.2.9','departmentId',:'home','ownerId','creation-member-1'))::text,true);
CREATE ROLE device_import_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA api TO device_import_client;
GRANT EXECUTE ON FUNCTION api.import_devices(text,jsonb) TO device_import_client;
CREATE FUNCTION pg_temp.expect_proxy_denied(customer text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    PERFORM api.import_devices(customer,current_setting('qa.proxy_row')::jsonb);
    RAISE EXCEPTION '无权运营账号成功代建';
EXCEPTION WHEN insufficient_privilege THEN RETURN;
END $$;
SET LOCAL ROLE device_import_client;
SELECT pg_temp.expect_proxy_denied('asset-registration');
RESET ROLE;
SELECT set_config('adms.tenant_id','',true),set_config('adms.platform_scope','true',true),
    api.set_audit_context('user-bootstrap-admin','proxy-role-grant',NULL,NULL);
SELECT api.grant_device_proxy_role(:'operator','proxy-ops','单独授予代建');
SELECT set_config('adms.tenant_id',:'sys_realm',true),set_config('adms.platform_scope','',true),
    api.set_audit_context(:'operator','proxy-operator-create',NULL,NULL);
SET LOCAL ROLE device_import_client;
SELECT pg_temp.expect_proxy_denied('default');
SELECT api.import_devices('asset-registration',current_setting('qa.proxy_row')::jsonb);
DO $$ BEGIN
    BEGIN
        PERFORM api.import_devices('asset-registration',jsonb_set(current_setting('qa.proxy_row')::jsonb,
            '{0,ownerId}',to_jsonb(current_setting('adms.actor_id'))));
        RAISE EXCEPTION '接受了平台账号作为租户设备负责人';
    EXCEPTION WHEN check_violation OR foreign_key_violation THEN NULL; END;
END $$;
RESET ROLE;
SELECT set_config('adms.tenant_id','',true),set_config('adms.platform_scope','true',true),
    api.set_audit_context('user-bootstrap-admin','proxy-operator-audit',NULL,NULL);
SELECT api.change_platform_jurisdiction(id,session_epoch,jurisdiction_version,:'operator','audit',true,'改为审计辖区')
    FROM data.tenants WHERE id=:'realm';
SELECT set_config('adms.tenant_id',:'sys_realm',true),set_config('adms.platform_scope','',true),
    api.set_audit_context(:'operator','proxy-operator-attempt',NULL,NULL);
SET LOCAL ROLE device_import_client;
SELECT pg_temp.expect_proxy_denied('asset-registration');
RESET ROLE;
SELECT set_config('adms.tenant_id','',true),set_config('adms.platform_scope','true',true),
    api.set_audit_context('user-bootstrap-admin','proxy-operator-revoke',NULL,NULL);
SELECT api.change_platform_jurisdiction(id,session_epoch,jurisdiction_version,:'operator','audit',false,'撤销辖区')
    FROM data.tenants WHERE id=:'realm';
SELECT set_config('adms.tenant_id',:'sys_realm',true),set_config('adms.platform_scope','',true),
    api.set_audit_context(:'operator','proxy-operator-revoked',NULL,NULL);
SET LOCAL ROLE device_import_client;
SELECT pg_temp.expect_proxy_denied('asset-registration');
RESET ROLE;
SELECT set_config('adms.tenant_id',:'realm',true),api.set_audit_context(:'creator','asset-transfer-fixture',NULL,NULL);
DO $$ BEGIN
    IF (SELECT count(*) FROM data.devices WHERE name='运营代建')<>1 OR NOT EXISTS (
        SELECT FROM data.devices d JOIN audit.audit_event a ON (a.tenant_id,a.aggregate_id)=(d.tenant_id,d.id)
        WHERE d.name='运营代建' AND d.owner_id='creation-member-1' AND a.action='platform.asset.created'
        AND a.actor_id=d.created_by AND a.request_id='proxy-operator-create') THEN
        RAISE EXCEPTION '运营代建记录或审计不完整'; END IF;
END $$;
-- 负责人转出再转回后，原表单仍须因版本过期而失败。
DO $$
DECLARE actor text:=current_setting('adms.actor_id'); initial bigint; moved bigint; restored bigint;
BEGIN
    SELECT ownership_version INTO STRICT initial FROM data.devices WHERE id='creation-default';
    moved:=api.transfer_device_owner('creation-default',initial,actor,'creation-member-1','同部门交接');
    restored:=api.transfer_device_owner('creation-default',moved,'creation-member-1',actor,'同部门交回');
    IF restored<=moved OR moved<=initial THEN RAISE EXCEPTION '归属变化未推进版本'; END IF;
    BEGIN
        PERFORM api.transfer_device_owner('creation-default',initial,actor,'creation-member-2','旧表单');
        RAISE EXCEPTION '旧归属版本仍可转移';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL;
    END;
    IF NOT EXISTS (SELECT FROM data.devices WHERE id='creation-default' AND owner_id=actor
        AND ownership_version=restored) THEN RAISE EXCEPTION '冲突导致归属被改写'; END IF;
END $$;
ROLLBACK;
