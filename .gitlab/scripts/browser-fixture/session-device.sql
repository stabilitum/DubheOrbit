-- 此文件仅由作业私有浏览器 fixture 使用；没有目标凭据，也不发起网络连接。
BEGIN;
DO $$ BEGIN
 IF current_database()<>'device_manage' OR current_setting('data_directory')<>'/tmp/db/data'
    OR current_user<>'adms-rdaemon' OR inet_client_addr() IS NOT NULL THEN
   RAISE EXCEPTION '需要作业私有的本地验收数据库';
 END IF;
END $$;
SET LOCAL search_path=data,pg_catalog;
SELECT set_config('adms.tenant_id',id::text,true) FROM tenants WHERE code=:'tenant' \gset
SELECT id AS owner_id FROM iam_users WHERE tenant_id=data.session_tenant() AND username=:'username' \gset
SELECT set_config('adms.actor_id',:'owner_id',true) \gset
INSERT INTO devices(id,name,type,status,platform_name,protocol,ssh_port,ip)
VALUES(:'device',:'device_name','Linux','online','Linux','ssh',22,'192.0.2.1');
INSERT INTO device_methods(device_id,protocol,port,position) VALUES(:'device','ssh',22,1);
INSERT INTO user_resources(user_id,resource_id,device_id) VALUES(:'owner_id',:'device',:'device');
COMMIT;
