-- 记录由部门/租户造成的冻结。其他原因造成的 FROZEN 不会在目录重新启用时被清除。
ALTER TABLE data.devices ADD directory_frozen boolean NOT NULL DEFAULT false,
    ADD custodian_id varchar(64),
    ADD FOREIGN KEY (tenant_id,custodian_id) REFERENCES data.iam_users(tenant_id,id);
ALTER TABLE data.device_credentials ADD directory_frozen boolean NOT NULL DEFAULT false;
ALTER TABLE data.iam_user_groups ADD CONSTRAINT department_parent_in_tenant FOREIGN KEY (tenant_id,parent_id)
    REFERENCES data.iam_user_groups(tenant_id,id) ON DELETE RESTRICT;
CREATE INDEX device_owner_lookup ON data.devices(tenant_id,owner_id) WHERE owner_id IS NOT NULL;
CREATE INDEX credential_owner_lookup ON data.device_credentials(tenant_id,owner_id) WHERE owner_id IS NOT NULL;

CREATE FUNCTION data.asset_department_active(realm uuid, department text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    WITH RECURSIVE chain AS (
        SELECT g.id,g.parent_id,g.status,g.hidden FROM data.iam_user_groups g
        WHERE (g.tenant_id,g.id)=(realm,department)
        UNION SELECT g.id,g.parent_id,g.status,g.hidden FROM data.iam_user_groups g
        JOIN chain c ON c.parent_id=g.id WHERE g.tenant_id=realm
    )
    SELECT EXISTS (SELECT FROM data.tenants WHERE id=realm AND enabled AND NOT is_system)
        AND EXISTS (SELECT FROM chain WHERE parent_id IS NULL)
        AND NOT EXISTS (SELECT FROM chain WHERE NOT status OR hidden)
$$;

-- 所有归属创建/转移和连接与租户目录变更使用同一行锁；并发停用不能遗漏新资产。
CREATE FUNCTION data.guard_asset_lifecycle() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE active boolean;
BEGIN
    IF TG_OP='DELETE' THEN
        IF TG_TABLE_NAME='devices' OR OLD.ownership_state IN ('ARCHIVED','FROZEN') THEN
            RAISE EXCEPTION '请归档资产以保留历史' USING ERRCODE='23514';
        END IF;
        RETURN OLD;
    END IF;
    PERFORM FROM data.tenants WHERE id=NEW.tenant_id FOR SHARE;
    active:=data.asset_department_active(NEW.tenant_id,NEW.department_id);
    IF TG_OP='INSERT' THEN
        IF NOT active THEN RAISE EXCEPTION '归属部门已冻结' USING ERRCODE='23514'; END IF;
        RETURN NEW;
    END IF;
    IF OLD.ownership_state='ARCHIVED' AND NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION '已归档资产只读' USING ERRCODE='23514';
    END IF;
    IF OLD.ownership_state='FROZEN' OR NOT active THEN
        -- 冻结期间仅允许维护归属状态，不能修改连接配置、改部门或以写入方式解冻。
        IF (to_jsonb(NEW)-ARRAY['ownership_state','ownership_version','owner_id','orphaned_at',
                'interim_until','directory_frozen','escalated','custodian_id']) IS DISTINCT FROM
           (to_jsonb(OLD)-ARRAY['ownership_state','ownership_version','owner_id','orphaned_at',
                'interim_until','directory_frozen','escalated','custodian_id'])
            OR (NOT active AND NEW.ownership_state NOT IN ('FROZEN','ARCHIVED'))
            OR (OLD.ownership_state='FROZEN' AND NEW.owner_id IS DISTINCT FROM OLD.owner_id
                AND NEW.owner_id IS NOT NULL) THEN
            RAISE EXCEPTION '冻结资产只读' USING ERRCODE='23514';
        END IF;
    END IF;
    IF TG_TABLE_NAME='devices' AND NEW.ownership_state='ARCHIVED' AND OLD.ownership_state<>'ARCHIVED'
       AND EXISTS (SELECT FROM data.remote_sessions WHERE tenant_id=NEW.tenant_id AND device_id=NEW.id
                   AND state IN ('CREATED','CONNECTING','ACTIVE')) THEN
        RAISE EXCEPTION '存在在途会话' USING ERRCODE='23514', CONSTRAINT='device_has_open_session';
    END IF;
    RETURN NEW;
END $$;
-- 归属触发器先填充新资产的部门、负责人和默认组，再核验最终行。
CREATE TRIGGER zz_device_lifecycle BEFORE INSERT OR UPDATE OR DELETE ON data.devices
    FOR EACH ROW EXECUTE FUNCTION data.guard_asset_lifecycle();
CREATE TRIGGER zz_credential_lifecycle BEFORE INSERT OR UPDATE OR DELETE ON data.device_credentials
    FOR EACH ROW EXECUTE FUNCTION data.guard_asset_lifecycle();

-- 冻结与恢复不重开认领窗口，也不清除原有升级标记。
CREATE FUNCTION data.restore_orphan_deadline() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    NEW.orphaned_at:=OLD.orphaned_at;
    NEW.escalated:=OLD.escalated;
    RETURN NEW;
END $$;
CREATE TRIGGER preserve_orphan_deadline BEFORE UPDATE OF ownership_state ON data.devices
    FOR EACH ROW WHEN (OLD.ownership_state='FROZEN' AND NEW.ownership_state='ORPHANED' AND OLD.orphaned_at IS NOT NULL)
    EXECUTE FUNCTION data.restore_orphan_deadline();

CREATE FUNCTION data.check_remote_device_lifecycle() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.state IN ('CREATED','CONNECTING','ACTIVE') THEN
        PERFORM FROM data.devices WHERE (tenant_id,id)=(NEW.tenant_id,NEW.device_id)
            AND ownership_state='OWNED' FOR SHARE;
        IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER remote_device_lifecycle BEFORE INSERT OR UPDATE OF state ON data.remote_sessions
    FOR EACH ROW EXECUTE FUNCTION data.check_remote_device_lifecycle();

-- 该内部命令继续只由已逐目标鉴权的批量入口调用；归档不产生删除录像的清理作业。
CREATE OR REPLACE FUNCTION api.delete_device(p_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF NOT audit.is_safe_token(p_id,64) THEN RAISE invalid_parameter_value; END IF;
    UPDATE data.devices SET ownership_state='ARCHIVED'
    WHERE tenant_id=data.session_tenant() AND id=p_id AND ownership_state IN ('OWNED','ORPHANED');
    RETURN FOUND;
END $$;

CREATE FUNCTION data.check_device_binding_lifecycle() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP<>'INSERT' THEN
        PERFORM FROM data.devices WHERE (tenant_id,id)=(OLD.tenant_id,OLD.device_id)
            AND ownership_state='OWNED' FOR SHARE;
        IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    PERFORM FROM data.devices WHERE (tenant_id,id)=(NEW.tenant_id,NEW.device_id)
        AND ownership_state='OWNED' FOR SHARE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER device_method_lifecycle BEFORE INSERT OR UPDATE OR DELETE ON data.device_methods
    FOR EACH ROW EXECUTE FUNCTION data.check_device_binding_lifecycle();
CREATE TRIGGER device_account_lifecycle BEFORE INSERT OR UPDATE OR DELETE ON data.device_accounts
    FOR EACH ROW EXECUTE FUNCTION data.check_device_binding_lifecycle();

CREATE FUNCTION data.sync_directory_freeze() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid; department text; branch text[]; previous text:=current_setting('adms.tenant_id',true);
BEGIN
    IF TG_TABLE_NAME='tenants' THEN realm:=NEW.id;
    ELSE realm:=NEW.tenant_id; department:=NEW.id; END IF;
    PERFORM set_config('adms.tenant_id',realm::text,true);
    PERFORM FROM data.tenants WHERE id=realm FOR UPDATE;
    WITH RECURSIVE tree AS (
        SELECT id FROM data.iam_user_groups WHERE tenant_id=realm AND id=department
        UNION SELECT g.id FROM data.iam_user_groups g JOIN tree p ON p.id=g.parent_id WHERE g.tenant_id=realm
    ) SELECT array_agg(id) INTO branch FROM tree;
    UPDATE data.devices d SET directory_frozen=true,ownership_state='FROZEN'
    WHERE tenant_id=realm AND (department IS NULL OR department_id=ANY(branch))
      AND ownership_state IN ('OWNED','ORPHANED') AND NOT data.asset_department_active(realm,department_id);
    UPDATE data.device_credentials SET directory_frozen=true,ownership_state='FROZEN'
    WHERE tenant_id=realm AND (department IS NULL OR department_id=ANY(branch))
      AND ownership_state IN ('OWNED','ORPHANED') AND NOT data.asset_department_active(realm,department_id);
    UPDATE data.devices SET directory_frozen=false,ownership_state=CASE WHEN owner_id IS NULL THEN 'ORPHANED' ELSE 'OWNED' END
    WHERE tenant_id=realm AND (department IS NULL OR department_id=ANY(branch)) AND directory_frozen
      AND ownership_state='FROZEN' AND data.asset_department_active(realm,department_id);
    UPDATE data.device_credentials SET directory_frozen=false,ownership_state=CASE WHEN owner_id IS NULL THEN 'ORPHANED' ELSE 'OWNED' END
    WHERE tenant_id=realm AND (department IS NULL OR department_id=ANY(branch)) AND directory_frozen
      AND ownership_state='FROZEN' AND data.asset_department_active(realm,department_id);
    PERFORM set_config('adms.tenant_id',coalesce(previous,''),true);
    RETURN NULL;
END $$;
CREATE TRIGGER department_asset_freeze AFTER UPDATE OF status,hidden,parent_id ON data.iam_user_groups
    FOR EACH ROW WHEN ((NEW.status,NEW.hidden,NEW.parent_id) IS DISTINCT FROM (OLD.status,OLD.hidden,OLD.parent_id))
    EXECUTE FUNCTION data.sync_directory_freeze();
CREATE TRIGGER tenant_asset_freeze AFTER UPDATE OF enabled ON data.tenants
    FOR EACH ROW WHEN (OLD.enabled IS DISTINCT FROM NEW.enabled) EXECUTE FUNCTION data.sync_directory_freeze();

CREATE FUNCTION data.reassign_unavailable_owner(realm uuid, member_id text, removing boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE device data.devices%ROWTYPE; successor text; previous text:=current_setting('adms.tenant_id',true);
BEGIN
    PERFORM set_config('adms.tenant_id',realm::text,true);
    PERFORM FROM data.tenants WHERE id=realm FOR UPDATE;
    DELETE FROM data.asset_co_owners c USING data.devices d
    WHERE (d.tenant_id,d.id)=(c.tenant_id,c.device_id) AND (c.tenant_id,c.user_id)=(realm,member_id)
      AND (removing OR NOT data.asset_owner_eligible(realm,d.department_id,member_id));
    UPDATE data.devices SET custodian_id=NULL,escalated=false,ownership_version=ownership_version+1
    WHERE (tenant_id,custodian_id)=(realm,member_id) AND ownership_state<>'ARCHIVED'
      AND (removing OR data.asset_user_department(realm,member_id) IS NULL);
    FOR device IN SELECT * FROM data.devices WHERE (tenant_id,owner_id)=(realm,member_id)
        AND ownership_state<>'ARCHIVED' AND (removing OR NOT data.asset_owner_eligible(realm,department_id,member_id))
        ORDER BY id FOR UPDATE LOOP
        successor:=NULL;
        IF device.ownership_state='OWNED' THEN
            SELECT c.user_id INTO successor FROM data.asset_co_owners c
            WHERE (c.tenant_id,c.device_id)=(realm,device.id)
              AND data.asset_owner_eligible(realm,device.department_id,c.user_id)
            ORDER BY c.granted_at,c.slot,c.user_id LIMIT 1;
        END IF;
        DELETE FROM data.asset_co_owners c WHERE (c.tenant_id,c.device_id)=(realm,device.id)
          AND (c.user_id=successor OR NOT data.asset_owner_eligible(realm,device.department_id,c.user_id));
        UPDATE data.devices SET owner_id=successor,
            interim_until=CASE WHEN successor IS NOT NULL THEN statement_timestamp()+interval '7 days' END,
            ownership_state=CASE WHEN device.ownership_state='FROZEN' THEN 'FROZEN'
                WHEN successor IS NULL THEN 'ORPHANED' ELSE 'OWNED' END
        WHERE (tenant_id,id)=(realm,device.id);
        IF successor IS NOT NULL THEN
            PERFORM audit.append_command_audit('asset.ownership.fallback','device',device.id,
                jsonb_build_object('previousOwnerId',member_id,'ownerId',successor,'reason','主负责人失效'),
                (extract(epoch FROM statement_timestamp())*1000)::bigint);
        END IF;
    END LOOP;
    UPDATE data.device_credentials SET owner_id=NULL,ownership_state=CASE WHEN ownership_state='FROZEN' THEN 'FROZEN' ELSE 'ORPHANED' END
    WHERE (tenant_id,owner_id)=(realm,member_id) AND ownership_state<>'ARCHIVED'
      AND (removing OR NOT data.asset_owner_eligible(realm,department_id,member_id));
    PERFORM set_config('adms.tenant_id',coalesce(previous,''),true);
END $$;
CREATE FUNCTION data.on_asset_member_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF TG_TABLE_NAME='iam_users' THEN
        PERFORM data.reassign_unavailable_owner(OLD.tenant_id,OLD.id,TG_OP='DELETE');
    ELSE
        PERFORM data.reassign_unavailable_owner(OLD.tenant_id,OLD.user_id,false);
    END IF;
    RETURN OLD;
END $$;
CREATE TRIGGER disabled_asset_owner AFTER UPDATE OF status ON data.iam_users
    FOR EACH ROW WHEN (OLD.status AND NOT NEW.status) EXECUTE FUNCTION data.on_asset_member_change();
CREATE TRIGGER deleted_asset_owner BEFORE DELETE ON data.iam_users
    FOR EACH ROW EXECUTE FUNCTION data.on_asset_member_change();
-- 调岗可用先删后加实现，提交时才读取最终部门，避免同部门重绑误触发回退。
CREATE CONSTRAINT TRIGGER moved_asset_owner AFTER UPDATE OR DELETE ON data.iam_user_group_members
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.primary_group) EXECUTE FUNCTION data.on_asset_member_change();

CREATE FUNCTION api.claim_orphan_device(p_device text,p_version bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),''); revision bigint;
BEGIN
    IF realm IS NULL OR actor IS NULL OR NOT EXISTS (SELECT FROM data.principal_effective_apis
        WHERE user_id=actor AND api_code='POST:/api/v1/my-assets/devices/{id}/claim') THEN RAISE insufficient_privilege; END IF;
    PERFORM FROM data.tenants WHERE id=realm FOR SHARE;
    IF NOT data.lock_device_action(p_device,'POST:/api/v1/my-assets/devices/{id}/claim','claim') THEN
        RAISE no_data_found;
    END IF;
    PERFORM set_config('adms.ownership_reason','本部门成员在窗口内认领',true);
    UPDATE data.devices SET owner_id=actor,ownership_state='OWNED',custodian_id=NULL,interim_until=NULL
    WHERE (tenant_id,id,ownership_version)=(realm,p_device,p_version) AND ownership_state='ORPHANED' AND NOT escalated
      AND orphaned_at>clock_timestamp()-interval '30 days' AND department_id=data.asset_user_department(realm,actor)
      AND data.asset_department_active(realm,department_id)
    RETURNING ownership_version INTO revision;
    IF NOT FOUND THEN RAISE no_data_found; END IF;
    RETURN revision;
END $$;

-- 在当前租户按页推进，维护进程可同时处理多个租户；到期即禁止认领，无需等待任务。
CREATE FUNCTION data.escalate_orphan_devices(realm uuid,batch_limit integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE device data.devices%ROWTYPE; custodian text; changed integer:=0;
BEGIN
    IF realm IS DISTINCT FROM data.session_tenant() OR realm IS NULL OR batch_limit IS NULL
        OR batch_limit NOT BETWEEN 1 AND 500 THEN RAISE invalid_parameter_value; END IF;
    FOR device IN SELECT * FROM data.devices WHERE tenant_id=realm AND ownership_state='ORPHANED' AND NOT escalated
        AND orphaned_at<=clock_timestamp()-interval '30 days' ORDER BY orphaned_at,id LIMIT batch_limit
        FOR UPDATE SKIP LOCKED LOOP
        WITH RECURSIVE managers AS (
            SELECT id,parent_id,owner_user_id,0 AS distance FROM data.iam_user_groups
            WHERE (tenant_id,id)=(realm,device.department_id)
            UNION ALL SELECT g.id,g.parent_id,g.owner_user_id,m.distance+1 FROM managers m
            JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(realm,m.parent_id)
        ) SELECT owner_user_id INTO custodian FROM managers
            WHERE data.asset_owner_eligible(realm,id,owner_user_id) ORDER BY distance LIMIT 1;
        UPDATE data.devices SET custodian_id=custodian,escalated=true,ownership_version=ownership_version+1
        WHERE (tenant_id,id)=(realm,device.id);
        PERFORM audit.append_command_audit('asset.ownership.fallback','device',device.id,
            jsonb_build_object('departmentId',device.department_id,'custodianId',custodian,'reason','认领期限已满'),
            (extract(epoch FROM clock_timestamp())*1000)::bigint);
        changed:=changed+1;
    END LOOP;
    RETURN changed;
END $$;
REVOKE ALL ON FUNCTION data.escalate_orphan_devices(uuid,integer),data.reassign_unavailable_owner(uuid,text,boolean),
    data.asset_department_active(uuid,text),data.guard_asset_lifecycle(),data.check_remote_device_lifecycle(),
    data.check_device_binding_lifecycle(),data.restore_orphan_deadline(),
    data.on_asset_member_change(),data.sync_directory_freeze(),api.claim_orphan_device(text,bigint) FROM PUBLIC;

-- 后台作业仅能处理当前租户按时钟到期的前一批资产，不接受指定设备或负责人。
CREATE FUNCTION api.escalate_due_orphan_devices() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF nullif(current_setting('adms.actor_id',true),'') IS NOT NULL OR data.session_tenant() IS NULL
        THEN RAISE insufficient_privilege; END IF;
    PERFORM api.set_audit_context('asset-lifecycle-worker',gen_random_uuid()::text,NULL,NULL);
    RETURN data.escalate_orphan_devices(data.session_tenant(),100);
END $$;
REVOKE ALL ON FUNCTION api.escalate_due_orphan_devices() FROM PUBLIC;
