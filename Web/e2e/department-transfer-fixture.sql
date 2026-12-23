-- Chromium 专用临时集群。账号通过界面创建，夹具只准备职责和测试设备。
BEGIN;
DO $$ BEGIN
    IF current_database()<>'device_manage' OR current_setting('data_directory')<>'/tmp/db/data'
       OR current_user<>'adms-rdaemon' OR inet_client_addr() IS NOT NULL THEN
        RAISE EXCEPTION '需要独占的浏览器验收数据库';
    END IF;
END $$;
SELECT set_config('adms.tenant_id',id::text,true) FROM data.tenants WHERE code=:'tenant' \gset
SELECT set_config('adms.actor_id',id,true) FROM data.iam_users WHERE tenant_id=data.session_tenant() AND username=:'owner' \gset
SELECT id AS target FROM data.iam_user_groups WHERE tenant_id=data.session_tenant() AND code='ops-independent' \gset
SELECT id AS reviewer FROM data.iam_users WHERE tenant_id=data.session_tenant() AND username=:'reviewer_name' \gset
SELECT id AS manager FROM data.iam_roles WHERE tenant_id=data.session_tenant() AND tenant_role_key='dept.manager' \gset
INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at)
    VALUES(:'reviewer',:'manager',:'target',0);
INSERT INTO data.devices(id,name,type,status) VALUES(:'device',:'device','other','offline'),
    (:'device'||'-2',:'device'||'-2','other','offline');
COMMIT;
