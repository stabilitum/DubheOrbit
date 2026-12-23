-- 临时数据库中的多级部门与三个不同成员。整份夹具在回滚后消失。
BEGIN;
DO $$
DECLARE realm uuid; member text; initial_version bigint; claim_version bigint;
    claim_endpoint constant text:='POST:/api/v1/my-assets/devices/{id}/claim';
BEGIN
    INSERT INTO data.tenants(code,name,package_id)
        SELECT 'lifecycle-test','归属回退测试',package_id FROM data.tenants WHERE code='default'
        RETURNING id INTO STRICT realm;
    PERFORM set_config('adms.tenant_id',realm::text,true);
    PERFORM set_config('adms.actor_id','lc-owner',true);
    INSERT INTO data.iam_user_groups(id,parent_id,name,code,path,depth,created_at,updated_at)
        VALUES ('lc-root',NULL,'根','lc-root','/lc-root',0,0,0),
               ('lc-child','lc-root','子部门','lc-child','/lc-root/lc-child',1,0,0);
    FOREACH member IN ARRAY ARRAY['lc-owner','lc-first','lc-last'] LOOP
        INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES (member,member,0,0);
        INSERT INTO data.iam_user_group_members(user_id,group_id,primary_group,created_at)
            VALUES(member,'lc-child',true,0);
    END LOOP;
    UPDATE data.iam_user_groups SET owner_user_id='lc-last' WHERE id='lc-child';
    INSERT INTO data.devices(id,name,type,status) VALUES('lc-device','待继承设备','other','offline'),
        ('lc-claim','待认领设备','other','offline');
    SELECT ownership_version INTO STRICT initial_version FROM data.devices WHERE id='lc-device';
    INSERT INTO data.asset_co_owners(tenant_id,device_id,user_id,granted_at)
        VALUES(realm,'lc-device','lc-first',statement_timestamp()-interval '2 days'),
              (realm,'lc-device','lc-last',statement_timestamp()-interval '1 day');
    UPDATE data.iam_users SET status=false WHERE id='lc-owner';
    IF NOT EXISTS(SELECT FROM data.devices WHERE id='lc-device' AND ownership_state='OWNED'
            AND owner_id='lc-first' AND ownership_version>initial_version
            AND interim_until=statement_timestamp()+interval '7 days') THEN
        RAISE EXCEPTION '最早加入的有效协管未临时接替';
    END IF;
    PERFORM set_config('adms.actor_id','lc-first',true);
    UPDATE data.iam_user_groups SET status=false WHERE id='lc-root';
    IF NOT EXISTS(SELECT FROM data.devices WHERE id='lc-device' AND ownership_state='FROZEN') THEN
        RAISE EXCEPTION '祖先部门停用未冻结设备';
    END IF;
    BEGIN
        UPDATE data.devices SET name='冻结时改名' WHERE id='lc-device';
        RAISE EXCEPTION '冻结期间写入成功';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        INSERT INTO data.remote_sessions(session_id,main_session_id,user_id,device_id,protocol,state,created_at,expires_at)
            VALUES('lc-remote','lc-session','lc-first','lc-device','ssh','CREATED',0,1);
        RAISE EXCEPTION '冻结期间创建连接成功';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    UPDATE data.iam_user_groups SET status=false WHERE id='lc-child';
    UPDATE data.iam_user_groups SET status=true WHERE id='lc-root';
    IF EXISTS(SELECT FROM data.devices WHERE id='lc-device' AND ownership_state<>'FROZEN') THEN
        RAISE EXCEPTION '其他冻结原因仍有效时错误解冻';
    END IF;
    UPDATE data.iam_user_groups SET status=true WHERE id='lc-child';
    IF NOT EXISTS(SELECT FROM data.devices WHERE id='lc-device' AND ownership_state='OWNED' AND owner_id='lc-first') THEN
        RAISE EXCEPTION '部门恢复后丢失所有权';
    END IF;
    DELETE FROM data.asset_co_owners WHERE device_id='lc-device' AND user_id='lc-last';
    UPDATE data.iam_users SET status=false WHERE id='lc-first';
    IF NOT EXISTS(SELECT FROM data.devices WHERE id='lc-device' AND ownership_state='ORPHANED' AND owner_id IS NULL
        AND orphaned_at IS NOT NULL AND interim_until IS NULL AND NOT escalated) THEN RAISE EXCEPTION '未进入待认领'; END IF;
    PERFORM set_config('adms.actor_id','lc-last',true);
    BEGIN
        PERFORM api.claim_orphan_device('lc-device',initial_version);
        RAISE EXCEPTION '没有功能点可认领设备';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at)
        VALUES('lc-claim-role','设备认领','lc-claim-role','lc-child',0,0);
    INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at)
        VALUES('lc-last','lc-claim-role','lc-child',0);
    INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
        SELECT DISTINCT 'lc-claim-role',l.feature_key,0 FROM data.iam_feature_api_links l
        WHERE l.api_code=claim_endpoint;
    INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
        VALUES('lc-claim-role',claim_endpoint,0);
    SELECT ownership_version INTO STRICT claim_version FROM data.devices WHERE id='lc-claim';
    INSERT INTO data.device_access_rules(tenant_id,user_id,device_id,action,effect)
        VALUES(realm,'lc-last','lc-claim','manage','deny');
    BEGIN
        PERFORM api.claim_orphan_device('lc-claim',claim_version);
        RAISE EXCEPTION '显式拒绝未阻止同部门认领';
    EXCEPTION WHEN no_data_found THEN NULL; END;
    DELETE FROM data.device_access_rules
        WHERE tenant_id=realm AND user_id='lc-last' AND device_id='lc-claim' AND action='manage' AND effect='deny';
    SELECT ownership_version INTO STRICT claim_version FROM data.devices WHERE id='lc-claim';
    IF api.claim_orphan_device('lc-claim',claim_version)<=claim_version THEN RAISE EXCEPTION '合法认领未推进版本'; END IF;
    IF NOT EXISTS(SELECT FROM data.devices WHERE id='lc-claim' AND owner_id='lc-last' AND ownership_state='OWNED')
        THEN RAISE EXCEPTION '认领未建立所有权'; END IF;
    BEGIN
        PERFORM api.claim_orphan_device('lc-claim',claim_version);
        RAISE EXCEPTION '旧版本可以重复认领';
    EXCEPTION WHEN no_data_found THEN NULL; END;
    INSERT INTO data.remote_sessions(session_id,main_session_id,user_id,device_id,protocol,state,created_at,expires_at)
        VALUES('lc-open','lc-session','lc-last','lc-claim','ssh','CREATED',0,1);
    BEGIN
        PERFORM api.delete_device('lc-claim');
        RAISE EXCEPTION '存在会话时可归档';
    EXCEPTION WHEN check_violation THEN NULL; END;
    UPDATE data.remote_sessions SET state='CLOSED' WHERE session_id='lc-open';
    IF NOT api.delete_device('lc-claim') THEN RAISE EXCEPTION '归档失败'; END IF;
    IF NOT EXISTS(SELECT FROM data.devices WHERE id='lc-claim' AND ownership_state='ARCHIVED')
        OR NOT EXISTS(SELECT FROM data.remote_sessions WHERE session_id='lc-open') THEN
        RAISE EXCEPTION '归档破坏了历史记录';
    END IF;
    IF data.escalate_orphan_devices(realm,10)<>0 THEN RAISE EXCEPTION '提前升级了待认领资产'; END IF;
    UPDATE data.devices SET orphaned_at=statement_timestamp()-interval '31 days' WHERE id='lc-device';
    BEGIN
        PERFORM api.claim_orphan_device('lc-device',(SELECT ownership_version FROM data.devices WHERE id='lc-device'));
        RAISE EXCEPTION '超期尚未执行升级时仍可认领';
    EXCEPTION WHEN no_data_found THEN NULL; END;
    BEGIN
        PERFORM api.escalate_due_orphan_devices();
        RAISE EXCEPTION '普通成员可启动维护';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.actor_id','',true);
    IF api.escalate_due_orphan_devices()<>1 THEN RAISE EXCEPTION '超期未升级'; END IF;
    IF NOT EXISTS(SELECT FROM data.devices WHERE id='lc-device' AND escalated AND custodian_id='lc-last'
        AND owner_id IS NULL AND ownership_state='ORPHANED') THEN RAISE EXCEPTION '部门代管错乱'; END IF;
    IF data.escalate_orphan_devices(realm,10)<>0 THEN RAISE EXCEPTION '重复处理已升级资产'; END IF;
END $$;
\if :{?lifecycle_race}
-- 两个连接需要同一份已提交的夹具；仅在 CI 的一次性临时数据库最后使用。
DO $$
BEGIN
    PERFORM set_config('adms.actor_id','lc-last',true);
    UPDATE data.iam_users SET status=true WHERE id IN ('lc-owner','lc-first');
    INSERT INTO data.iam_user_role_bindings(user_id,role_id,group_id,created_at)
        VALUES('lc-first','lc-claim-role','lc-child',0);
    PERFORM set_config('adms.actor_id','lc-owner',true);
    INSERT INTO data.devices(id,name,type,status) VALUES('lc-race','并发认领','other','offline');
    UPDATE data.iam_users SET status=false WHERE id='lc-owner';
END $$;
COMMIT;
\else
ROLLBACK;
\endif
