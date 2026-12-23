-- 复用远程目录中的双租户、真实协议、凭据和无 RLS 旁路的调用角色。
SAVEPOINT test_asset_capabilities;
INSERT INTO iam_users(id,username,created_at,updated_at) VALUES('cap-executor','临时授权执行人',0,0);
INSERT INTO iam_user_group_members(user_id,group_id,created_at) VALUES('cap-executor','dir-default',0);
INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES('cap-executor','dir-default','dir-default',0);
INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at)
    SELECT 'dir-default',v,0 FROM unnest(ARRAY['asset.capability.request','asset.capability.approve',
        'feature.my-assets.device-management.view','feature.remote-connection.protocol.rdp']) v;
INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at)
    SELECT DISTINCT 'dir-default',api_code,0 FROM iam_feature_api_links WHERE feature_key IN
        ('asset.capability.request','asset.capability.approve','feature.my-assets.device-management.view')
    ON CONFLICT DO NOTHING;
SET LOCAL ROLE directory_reader;
SELECT set_config('adms.actor_id','cap-executor',true);
DO $$ BEGIN
    IF has_table_privilege(current_user,'data.device_scope_candidates','SELECT')
        OR has_table_privilege(current_user,'data.remote_role_candidates','SELECT')
        OR has_table_privilege(current_user,'data.asset_capabilities','SELECT') THEN RAISE EXCEPTION '可直接读取候选或原始票据'; END IF;
    IF EXISTS(SELECT FROM pg_temp.guacd_method('dir-default1','ssh')) OR EXISTS(SELECT FROM readable_device_ids)
      THEN RAISE EXCEPTION '临时授权夹具的执行人已有原生范围'; END IF;
    BEGIN PERFORM api.create_asset_capability('work_order','dir-default1','dir-default','connect','ssh',1441,'超时申请');
      RAISE EXCEPTION '工单超过一天'; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    BEGIN PERFORM api.create_asset_capability('delegation','dir-default1','dir-default','read','',10081,'超时委托');
      RAISE EXCEPTION '委托超过七天'; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    BEGIN PERFORM api.create_asset_capability('work_order','dir-default1','dir-qa-directory','connect','ssh',30,'跨租户审批');
      RAISE EXCEPTION '其他租户可审批'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('qa.cap_ticket',api.create_asset_capability('work_order','dir-default1','dir-default','connect','ssh',1440,'维修')::text,true);
DO $$ BEGIN
    IF EXISTS(SELECT FROM pg_temp.guacd_method('dir-default1','ssh')) THEN RAISE EXCEPTION '未审批即可连接'; END IF;
    BEGIN PERFORM api.change_asset_capability(current_setting('qa.cap_ticket')::uuid,true,'自己批准');
      RAISE EXCEPTION '可以自批工单'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT set_config('adms.actor_id','dir-default',true);
SELECT api.change_asset_capability(current_setting('qa.cap_ticket')::uuid,true,'批准仅 SSH');
SELECT set_config('adms.actor_id','cap-executor',true);
DO $$ BEGIN
    IF NOT EXISTS(SELECT FROM pg_temp.guacd_method('dir-default1','ssh') WHERE credential_id='dir-default-ssh' AND NOT embedded_files)
      OR NOT EXISTS(SELECT FROM api.connection_credential('dir-default1','ssh','dir-default-ssh','connect'))
      OR EXISTS(SELECT FROM pg_temp.guacd_method('dir-default1','rdp'))
      OR EXISTS(SELECT FROM api.connection_credential('dir-default1','rdp','dir-default-rdp','connect'))
      OR EXISTS(SELECT FROM pg_temp.guacd_method('dir-default2','ssh'))
      OR EXISTS(SELECT FROM readable_device_ids) OR pg_temp.file_access('dir-default1','ssh')
      OR EXISTS(SELECT FROM pg_temp.ftp_method('dir-default1','ssh'))
      THEN RAISE EXCEPTION '工单未绑定获批的设备、连接协议和动作'; END IF;
    BEGIN PERFORM api.create_asset_capability('delegation','dir-default1','dir-default','connect','ssh',60,'二次委托');
      RAISE EXCEPTION '可将工单能力转委托'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT api.change_asset_capability(current_setting('qa.cap_ticket')::uuid,false,'维修结束');
DO $$ BEGIN
    IF EXISTS(SELECT FROM pg_temp.guacd_method('dir-default1','ssh'))
      OR EXISTS(SELECT FROM api.connection_credential('dir-default1','ssh','dir-default-ssh','connect'))
      THEN RAISE EXCEPTION '关闭工单后仍可连接或使用凭据'; END IF;
END $$;
SELECT set_config('adms.actor_id','dir-default',true);
SELECT set_config('qa.cap_read',api.create_asset_capability('delegation','dir-default1','cap-executor','read','',10080,'委托查看')::text,true);
SELECT set_config('adms.actor_id','cap-executor',true);
DO $$ BEGIN
    IF (SELECT array_agg(device_id::text) FROM readable_device_ids) IS DISTINCT FROM ARRAY['dir-default1']
      OR EXISTS(SELECT FROM pg_temp.guacd_method('dir-default1','ssh'))
      OR EXISTS(SELECT FROM current_device_scope WHERE device_id='dir-default1')
      THEN RAISE EXCEPTION '查看委托未严格限定设备名册'; END IF;
END $$;
RESET ROLE;
SAVEPOINT active_capability;
UPDATE iam_users SET authz_version=authz_version+1 WHERE id='cap-executor';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS(SELECT FROM readable_device_ids) THEN RAISE EXCEPTION '执行人版本变更后票据仍有效'; END IF; END $$;
ROLLBACK TO active_capability;
UPDATE iam_users SET authz_version=authz_version+1 WHERE id='dir-default';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS(SELECT FROM readable_device_ids) THEN RAISE EXCEPTION '授权人版本变更后票据仍有效'; END IF; END $$;
ROLLBACK TO active_capability;
DELETE FROM iam_role_feature_grants WHERE role_id='dir-default' AND feature_key='feature.my-assets.device-management.view';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS(SELECT FROM api.active_asset_capabilities()) THEN RAISE EXCEPTION '撤销动作功能点后仍可消费'; END IF; END $$;
ROLLBACK TO active_capability;
UPDATE tenants SET session_epoch=session_epoch+1 WHERE id=data.session_tenant();
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS(SELECT FROM readable_device_ids) THEN RAISE EXCEPTION '租户代次变更后票据仍有效'; END IF; END $$;
ROLLBACK TO active_capability;
UPDATE asset_capabilities SET issued_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' WHERE id=current_setting('qa.cap_read')::uuid;
SET LOCAL ROLE directory_reader;
DO $$ BEGIN IF EXISTS(SELECT FROM readable_device_ids) THEN RAISE EXCEPTION '已过期委托仍可访问'; END IF; END $$;
ROLLBACK TO active_capability;
INSERT INTO device_access_rules(device_id,user_id,action,effect) VALUES('dir-default1','cap-executor','read','deny');
SET LOCAL ROLE directory_reader;
DO $$ BEGIN
    IF EXISTS(SELECT FROM readable_device_ids) THEN RAISE EXCEPTION 'DENY 未覆盖既有委托'; END IF;
    PERFORM set_config('adms.actor_id','dir-default',true);
    BEGIN PERFORM api.create_asset_capability('delegation','dir-default1','cap-executor','read','',10,'受到拒绝的设备');
      RAISE EXCEPTION 'DENY 可被新委托覆盖'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK TO active_capability;
UPDATE devices SET owner_id='dir-default' WHERE id='dir-default1';
UPDATE devices SET owner_id='dir-default-owner' WHERE id='dir-default1';
SET LOCAL ROLE directory_reader;
DO $$ BEGIN
    IF EXISTS(SELECT FROM readable_device_ids) OR NOT EXISTS (
        SELECT FROM jsonb_array_elements(api.my_asset_capabilities()) AS t(item)
        WHERE item->>'id'=current_setting('qa.cap_read') AND item->>'state'='invalid')
      THEN RAISE EXCEPTION '转移转回后旧票据重新生效'; END IF;
END $$;
ROLLBACK TO test_asset_capabilities;
