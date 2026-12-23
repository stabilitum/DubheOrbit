-- 影子登录只在隔离数据库执行，覆盖固定目标、会话绑定、租户边界和双身份审计。
BEGIN;
CREATE ROLE shadow_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA api,data,audit TO shadow_client;
GRANT SELECT ON data.audit_logs,data.devices TO shadow_client;
GRANT EXECUTE ON FUNCTION api.set_audit_context(text,text,text,text),
    api.begin_shadow_login(text,text,bigint,text,text,bigint,bigint),
    api.shadow_binding(uuid),api.shadow_event(uuid,text,text,jsonb),
    api.end_shadow_login(uuid,text),api.assign_device_group(text,text),
    data.session_tenant(),api.audit_reader_is_admin(),api.can_audit_customer(uuid) TO shadow_client;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT id AS package FROM data.tenant_packages WHERE code='default' \gset
SELECT tenant_id AS realm_a,principal_id AS subject_a FROM api.provision_tenant(
    'shadow-a','影子甲',:'package','shadow-subject-a') \gset
SELECT tenant_id AS realm_b,principal_id AS subject_b FROM api.provision_tenant(
    'shadow-b','影子乙',:'package','shadow-subject-b') \gset
SELECT authz_version AS actor_version FROM data.iam_users WHERE id='user-bootstrap-admin' \gset
SELECT session_epoch AS epoch_a FROM data.tenants WHERE id=:'realm_a' \gset
SELECT set_config('qa.subject_a',:'subject_a',true),set_config('qa.version',:'actor_version',true);
SELECT set_config('adms.tenant_id',:'realm_a',true),set_config('adms.actor_id',:'subject_a',true);
INSERT INTO data.devices(id,name,type,status,protocol,group_name)
    VALUES('shadow-device','影子验收设备','server','offline','ssh','DEFAULT');
INSERT INTO data.device_groups(name) VALUES('修改分组'),('必须回滚');
SET LOCAL ROLE shadow_client;
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT api.set_audit_context('user-bootstrap-admin','shadow-fixture-parent',NULL,NULL);
DO $$
BEGIN
    BEGIN
        PERFORM api.begin_shadow_login(repeat('a',43),'shadow-a',1,'shadow-subject-b','验证目标绑定',
            (extract(epoch FROM clock_timestamp())*1000)::bigint+60000,current_setting('qa.version')::bigint);
        RAISE EXCEPTION '同名查询越过了目标租户';
    EXCEPTION WHEN no_data_found OR insufficient_privilege THEN NULL;
    END;
END $$;
SELECT api.begin_shadow_login(repeat('a',43),'shadow-a',:'epoch_a','shadow-subject-a','回归验收',
    (extract(epoch FROM clock_timestamp())*1000)::bigint+60000,:'actor_version') AS shadow_id \gset
SELECT set_config('qa.shadow_id',:'shadow_id',true);
SELECT set_config('adms.tenant_id',:'realm_a',true),set_config('adms.actor_id',:'subject_a',true),
    set_config('adms.shadow_id',:'shadow_id',true);
DO $$
DECLARE binding record;
BEGIN
    SELECT * INTO STRICT binding FROM api.shadow_binding(current_setting('qa.shadow_id')::uuid);
    IF binding.actor_id<>'user-bootstrap-admin' OR binding.subject_id<>current_setting('adms.actor_id')
       OR binding.tenant_id::text<>current_setting('adms.tenant_id') OR binding.parent_login<>repeat('a',43) THEN
        RAISE EXCEPTION '影子会话没有固定操作者、租户和目标用户';
    END IF;
    IF EXISTS(SELECT FROM api.shadow_binding(gen_random_uuid())) THEN RAISE EXCEPTION '随机 ID 解析出会话'; END IF;
    IF api.end_shadow_login(current_setting('qa.shadow_id')::uuid,repeat('b',43)) THEN
        RAISE EXCEPTION '不匹配父会话可以结束影子登录';
    END IF;
END $$;
SELECT api.shadow_event(current_setting('qa.shadow_id')::uuid,'shadow.page.visited','访问了用户管理页面',
    jsonb_build_object('page','/system/user'));
SELECT api.assign_device_group('shadow-device','修改分组');
SELECT set_config('adms.shadow_id','',true);
DO $$
BEGIN
    IF NOT EXISTS(SELECT FROM data.audit_logs WHERE event_type='shadow.page.visited'
       AND summary='访问了用户管理页面' AND detail::jsonb->>'shadowId'=current_setting('qa.shadow_id')) THEN
        RAISE EXCEPTION '影子页面访问事件缺失';
    END IF;
    IF NOT EXISTS(SELECT FROM data.audit_logs WHERE event_type='shadow.device.changed'
       AND username LIKE '%shadow-subject-a%' AND detail::jsonb->>'shadowId'=current_setting('qa.shadow_id')
       AND detail::jsonb->'changedFields' @> '["group_name"]'::jsonb) THEN
        RAISE EXCEPTION '资产变更审计未保留目标身份或实际字段';
    END IF;
    IF EXISTS(SELECT FROM data.audit_logs WHERE event_type='shadow.device.changed'
       AND detail::text LIKE '%修改分组%') THEN RAISE EXCEPTION '审计写入了资产属性值'; END IF;
END $$;
SAVEPOINT failed_change;
SELECT set_config('adms.shadow_id',current_setting('qa.shadow_id'),true);
SELECT api.assign_device_group('shadow-device','必须回滚');
ROLLBACK TO failed_change;
DO $$
BEGIN
    IF (SELECT group_name FROM data.devices WHERE id='shadow-device')<>'修改分组'
       OR (SELECT count(*) FROM data.audit_logs WHERE event_type='shadow.device.changed')<>1 THEN
        RAISE EXCEPTION '回滚留下设备变化或影子审计';
    END IF;
END $$;
SELECT set_config('adms.tenant_id',:'realm_b',true),set_config('adms.actor_id',:'subject_b',true),
    set_config('adms.shadow_id','',true);
DO $$
BEGIN
    IF EXISTS(SELECT FROM data.audit_logs WHERE detail::jsonb->>'shadowId'=current_setting('qa.shadow_id')) THEN
        RAISE EXCEPTION '另一租户读取了影子审计';
    END IF;
    BEGIN
        PERFORM api.begin_shadow_login(repeat('c',43),'shadow-a',1,'shadow-subject-a','租户越权尝试',
            (extract(epoch FROM clock_timestamp())*1000)::bigint+60000,current_setting('qa.version')::bigint);
        RAISE EXCEPTION '客户身份可签发影子登录';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END $$;
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','user-bootstrap-admin',true);
RESET ROLE;
UPDATE data.iam_users SET authz_version=authz_version+1 WHERE id='user-bootstrap-admin';
SET LOCAL ROLE shadow_client;
DO $$
BEGIN
    IF EXISTS(SELECT FROM api.shadow_binding(current_setting('qa.shadow_id')::uuid)) THEN
        RAISE EXCEPTION '操作者授权撤销后影子会话仍有效';
    END IF;
    IF NOT api.end_shadow_login(current_setting('qa.shadow_id')::uuid,repeat('a',43)) THEN
        RAISE EXCEPTION '撤权后不能结束影子会话';
    END IF;
    IF api.end_shadow_login(current_setting('qa.shadow_id')::uuid,repeat('a',43)) THEN
        RAISE EXCEPTION '结束事件可重复写入';
    END IF;
END $$;
RESET ROLE;
SELECT set_config('adms.tenant_id',:'realm_a',true),set_config('adms.actor_id',:'subject_a',true),
    set_config('adms.shadow_id','',true);
DO $$
BEGIN
    IF (SELECT count(*) FROM audit.audit_event WHERE detail->>'shadowId'=current_setting('qa.shadow_id')
        AND action IN ('shadow.started','shadow.page.visited','shadow.device.changed','shadow.ended'))<>4 THEN
        RAISE EXCEPTION '影子会话应恰有开始、访问、修改、结束事件';
    END IF;
    IF NOT EXISTS(SELECT FROM audit.audit_event WHERE action='shadow.device.changed'
        AND actor_id='user-bootstrap-admin' AND subject_id=current_setting('qa.subject_a')
        AND detail->>'shadowId'=current_setting('qa.shadow_id')) THEN
        RAISE EXCEPTION '事件未同时记录真实操作者与目标用户';
    END IF;
    IF EXISTS(SELECT FROM data.devices WHERE id='shadow-device' AND group_name<>'修改分组') THEN
        RAISE EXCEPTION '回滚后的资产属性不一致';
    END IF;
END $$;
ROLLBACK;
