-- 测试两个真实开通租户的会话，审批与终止在同一测试事务，末尾回滚。
BEGIN;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT tenant_id AS local_id, principal_id AS owner_id FROM api.provision_tenant('supervise-a','本地',
    (SELECT id FROM data.tenant_packages WHERE code='default'),'supervise-a-owner') \gset
SELECT tenant_id AS other_id, principal_id AS other_owner FROM api.provision_tenant('supervise-b','外部',
    (SELECT id FROM data.tenant_packages WHERE code='default'),'supervise-b-owner') \gset
SELECT set_config('adms.tenant_id',:'other_id',true),set_config('adms.actor_id',:'other_owner',true);
SELECT api.register_device('supervise-other','外部设备','other','offline',NULL,2049,NULL,NULL,'none','nfs',true,NULL,NULL,NULL,'192.0.2.6',NULL,NULL,NULL,1000,false);
INSERT INTO data.remote_sessions(session_id,main_session_id,user_id,device_id,protocol,state,created_at,expires_at)
    VALUES('foreign-active','other-main',:'other_owner','supervise-other','ssh','ACTIVE',1000,4102444800000);
SELECT set_config('adms.tenant_id',:'local_id',true),set_config('adms.actor_id',:'owner_id',true);
SELECT api.register_device('supervise-local','本地设备','other','offline',NULL,2049,NULL,NULL,'none','nfs',true,NULL,NULL,NULL,'192.0.2.5',NULL,NULL,NULL,1000,false);
SELECT group_id AS dept FROM data.iam_user_group_members WHERE user_id=:'owner_id' AND primary_group \gset
SELECT api.enable_tenant_auditor(:'dept') AS audit_role \gset
INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES('supervise-auditor','supervise-auditor',0,0);
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES('supervise-auditor',:'dept',0);
INSERT INTO data.iam_user_role_bindings(user_id,group_id,role_id,created_at) VALUES('supervise-auditor',:'dept',:'audit_role',0);
INSERT INTO data.remote_sessions(session_id,main_session_id,user_id,device_id,protocol,state,created_at,expires_at)
    VALUES('local-active','local-main',:'owner_id','supervise-local','ssh','ACTIVE',1000,4102444800000);
DO $$ BEGIN
    BEGIN PERFORM api.terminate_supervised_session('local-active','普通 owner'); RAISE EXCEPTION 'owner 获得了审计员终止权';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id','supervise-auditor',true);
DO $$ BEGIN
    IF (SELECT array_agg(j->>'id') FROM api.supervised_sessions(NULL,25) j) IS DISTINCT FROM ARRAY['local-active']
        THEN RAISE EXCEPTION '会话列表未按租户隔离'; END IF;
    BEGIN PERFORM api.terminate_supervised_session('foreign-active','跨租户'); RAISE EXCEPTION '允许跨租户终止';
    EXCEPTION WHEN no_data_found THEN NULL; END;
    PERFORM api.terminate_supervised_session('local-active','审计复核');
    IF EXISTS (SELECT FROM api.supervised_sessions(NULL,25)) OR NOT EXISTS
        (SELECT FROM audit.audit_event WHERE actor_id='supervise-auditor' AND action='remote.session.terminated'
           AND aggregate_type='remote_session' AND aggregate_id='local-active'
           AND detail->>'reason'='审计复核') THEN RAISE EXCEPTION '终止或审计丢失'; END IF;
    BEGIN PERFORM api.terminate_supervised_session('local-active','重复终止'); RAISE EXCEPTION '重复终止成功';
    EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
ROLLBACK;
