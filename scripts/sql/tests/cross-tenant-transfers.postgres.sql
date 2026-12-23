-- 用真实开通的 owner 与设备登记入口验收双签、撤权和来源留档。
BEGIN;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT tenant_id AS src, principal_id AS src_owner FROM api.provision_tenant('move-source','来源',
    (SELECT id FROM data.tenant_packages WHERE code='default'),'move-source-owner') \gset
SELECT tenant_id AS dst, principal_id AS dst_owner FROM api.provision_tenant('move-destination','目标',
    (SELECT id FROM data.tenant_packages WHERE code='default'),'move-target-owner') \gset
SELECT group_id AS dept FROM data.iam_user_group_members WHERE user_id=:'dst_owner' AND primary_group \gset
SELECT set_config('adms.tenant_id',:'src',true),set_config('adms.actor_id',:'src_owner',true);
SELECT api.register_device('cross-device','跨租户交接测试','other','offline',NULL,2049,NULL,NULL,'none','nfs',
    true,NULL,NULL,NULL,'192.0.2.5',NULL,NULL,NULL,1000,false);
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','user-bootstrap-admin',true);
SELECT api.open_cross_transfer(:'src',:'dst','cross-device',:'dept',:'dst_owner','调配资产') AS ticket \gset
SELECT api.cancel_cross_transfer(:'ticket','更新接收信息');
SELECT api.open_cross_transfer(:'src',:'dst','cross-device',:'dept',:'dst_owner','更新后重新申请') AS ticket \gset
SELECT set_config('test.cross_order',:'ticket',true);
SELECT set_config('adms.tenant_id',:'src',true),set_config('adms.actor_id',:'src_owner',true);
SAVEPOINT denied_owner;
INSERT INTO data.device_access_rules(tenant_id,user_id,device_id,action,effect)
    VALUES(:'src',:'src_owner','cross-device','manage','deny');
DO $$ BEGIN
    BEGIN PERFORM api.review_cross_transfer(current_setting('test.cross_order')::uuid,true,'拒绝覆盖所有权');
        RAISE EXCEPTION '设备管理被拒绝的 owner 仍可批准交接';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK TO denied_owner;
SELECT api.review_cross_transfer(:'ticket',true,'同意转出');
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','user-bootstrap-admin',true);
DO $$ BEGIN
    BEGIN PERFORM api.execute_cross_transfer(current_setting('test.cross_order')::uuid); RAISE EXCEPTION '单方同意后执行';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
END $$;
SELECT set_config('adms.tenant_id',:'dst',true),set_config('adms.actor_id',:'dst_owner',true);
SELECT api.review_cross_transfer(:'ticket',true,'同意接收');
SELECT set_config('adms.tenant_id','',true),set_config('adms.actor_id','user-bootstrap-admin',true);
SAVEPOINT stale;
UPDATE data.iam_users SET authz_version=authz_version+1 WHERE id=:'src_owner';
DO $$ BEGIN
    BEGIN PERFORM api.execute_cross_transfer(current_setting('test.cross_order')::uuid); RAISE EXCEPTION '复用了过期审批';
    EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
END $$;
ROLLBACK TO stale;
SELECT api.execute_cross_transfer(:'ticket') AS target_device \gset
SELECT set_config('adms.tenant_id',:'dst',true),set_config('test.new_device',:'target_device',true);
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM data.devices WHERE tenant_id=data.session_tenant() AND id=current_setting('test.new_device')
        AND ownership_state='OWNED' AND credential_id IS NULL AND auth_type='pending' AND id<>'cross-device')
        THEN RAISE EXCEPTION '目标设备没有独立建立或未等待凭据重绑'; END IF;
    IF NOT EXISTS (SELECT FROM audit.audit_event WHERE action='asset.ownership.assigned'
        AND detail->>'ticketId'=current_setting('test.cross_order')) THEN RAISE EXCEPTION '目标审计丢失'; END IF;
END $$;
SELECT set_config('adms.tenant_id',:'src',true);
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM data.devices WHERE tenant_id=data.session_tenant() AND id='cross-device' AND ownership_state='ARCHIVED')
        OR NOT EXISTS (SELECT FROM data.asset_creator_grants WHERE tenant_id=data.session_tenant() AND device_id='cross-device')
        OR NOT EXISTS (SELECT FROM audit.audit_event WHERE action='asset.ownership.archived'
          AND detail->>'ticketId'=current_setting('test.cross_order')) THEN RAISE EXCEPTION '来源资产、授权或审计未保留'; END IF;
END $$;
ROLLBACK;
