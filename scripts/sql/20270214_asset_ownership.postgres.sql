-- 新安装基线。所有设备入口（含导入）共用以下归属检查和创建者授权事务。
ALTER TABLE data.iam_user_groups ADD UNIQUE (tenant_id,id);
ALTER TABLE data.devices
    DROP CONSTRAINT devices_tenant_owner_fk,
    ADD FOREIGN KEY (tenant_id,owner_id) REFERENCES data.iam_users(tenant_id,id),
    ADD department_id varchar(64) NOT NULL,
    ADD created_by varchar(64) NOT NULL,
    ADD orphaned_at timestamptz,
    ADD interim_until timestamptz,
    ADD escalated boolean NOT NULL DEFAULT false,
    ADD FOREIGN KEY (tenant_id,department_id) REFERENCES data.iam_user_groups(tenant_id,id),
    ADD CHECK (ownership_state <> 'OWNED' OR owner_id IS NOT NULL),
    ADD CHECK (ownership_state <> 'ORPHANED' OR (owner_id IS NULL AND orphaned_at IS NOT NULL));
CREATE INDEX asset_department_ownership ON data.devices(tenant_id,department_id,ownership_state,id);
CREATE INDEX asset_orphan_deadline ON data.devices(orphaned_at) WHERE ownership_state='ORPHANED' AND NOT escalated;

ALTER TABLE data.device_credentials
    ADD department_id varchar(64) NOT NULL,
    ADD owner_id varchar(64),
    ADD created_by varchar(64) NOT NULL,
    ADD ownership_state text NOT NULL DEFAULT 'OWNED' CHECK (ownership_state IN ('OWNED','ORPHANED','FROZEN','ARCHIVED')),
    ADD ownership_version bigint NOT NULL DEFAULT 1 CHECK (ownership_version>0),
    ADD FOREIGN KEY (tenant_id,department_id) REFERENCES data.iam_user_groups(tenant_id,id),
    ADD FOREIGN KEY (tenant_id,owner_id) REFERENCES data.iam_users(tenant_id,id),
    ADD CHECK (ownership_state <> 'OWNED' OR owner_id IS NOT NULL),
    ADD CHECK (ownership_state <> 'ORPHANED' OR owner_id IS NULL);

CREATE TABLE data.asset_co_owners (
    tenant_id uuid NOT NULL,
    device_id varchar(64) NOT NULL,
    user_id varchar(64) NOT NULL,
    slot smallint NOT NULL CHECK (slot BETWEEN 1 AND 16),
    granted_by varchar(64) NOT NULL DEFAULT nullif(current_setting('adms.actor_id',true),''),
    granted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id,device_id,user_id),
    UNIQUE (tenant_id,device_id,slot),
    FOREIGN KEY (tenant_id,device_id) REFERENCES data.devices(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,user_id) REFERENCES data.iam_users(tenant_id,id)
);
CREATE INDEX asset_co_owner_user ON data.asset_co_owners(tenant_id,user_id,device_id);

CREATE TABLE data.asset_creator_grants (
    tenant_id uuid NOT NULL,
    device_id varchar(64) NOT NULL,
    user_id varchar(64) NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    revoked_at timestamptz CHECK (revoked_at >= granted_at),
    PRIMARY KEY (tenant_id,device_id),
    FOREIGN KEY (tenant_id,device_id) REFERENCES data.devices(tenant_id,id) ON DELETE CASCADE
);
-- 创建者身份保留为不可复用的历史 ID，删除账号不会删除其创建的设备或历史授权。
ALTER TABLE data.tenant_notices ADD ownership_device_id varchar(64),
    ADD FOREIGN KEY (tenant_id,ownership_device_id) REFERENCES data.devices(tenant_id,id),
    DROP CONSTRAINT notice_system_origin,
    ADD CHECK (num_nonnulls(author_id,diagnosis_id,ownership_device_id)=1),
    ADD CHECK (ownership_device_id IS NULL OR audience='user');
CREATE POLICY initial_owner_notice ON data.tenant_notices FOR INSERT TO CURRENT_USER WITH CHECK (
    tenant_id=data.session_tenant() AND ownership_device_id IS NOT NULL AND author_id IS NULL AND audience='user'
    AND EXISTS (SELECT FROM data.devices d WHERE (d.tenant_id,d.id,d.owner_id)=(tenant_notices.tenant_id,
        tenant_notices.ownership_device_id,tenant_notices.user_target) AND d.created_by=current_setting('adms.actor_id',true))
);
CREATE INDEX asset_creator_visible ON data.asset_creator_grants(tenant_id,user_id,device_id) WHERE revoked_at IS NULL;
ALTER TABLE data.asset_co_owners ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.asset_co_owners FORCE ROW LEVEL SECURITY;
CREATE POLICY co_owner_tenant ON data.asset_co_owners USING (tenant_id=data.session_tenant());
ALTER TABLE data.asset_creator_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.asset_creator_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY creator_grant_tenant ON data.asset_creator_grants USING (tenant_id=data.session_tenant());

CREATE FUNCTION data.asset_user_department(realm uuid, member_id text) RETURNS varchar
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT min(m.group_id)::varchar FROM data.iam_user_group_members m
    JOIN data.iam_users u ON (u.tenant_id,u.id)=(m.tenant_id,m.user_id)
    JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(m.tenant_id,m.group_id)
    JOIN data.tenants t ON t.id=m.tenant_id
    WHERE (m.tenant_id,m.user_id)=(realm,member_id) AND m.primary_group
      AND u.status AND g.status AND NOT g.hidden AND t.enabled AND NOT t.is_system
    HAVING count(*)=1
$$;

CREATE FUNCTION data.asset_owner_eligible(realm uuid, department text, member_id text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    WITH RECURSIVE ancestors(id,parent_id) AS (
        SELECT id,parent_id FROM data.iam_user_groups
        WHERE tenant_id=realm AND id=data.asset_user_department(realm,member_id) AND status AND NOT hidden
        UNION
        SELECT g.id,g.parent_id FROM data.iam_user_groups g JOIN ancestors a ON g.id=a.parent_id
        WHERE g.tenant_id=realm AND g.status AND NOT g.hidden
    )
    SELECT EXISTS (SELECT FROM ancestors WHERE id=department)
$$;

CREATE FUNCTION data.prepare_asset_ownership() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=nullif(current_setting('adms.actor_id',true),''); home text;
BEGIN
    IF TG_OP='INSERT' THEN
        IF actor IS NULL THEN RAISE insufficient_privilege; END IF;
        home:=data.asset_user_department(NEW.tenant_id,actor);
        IF home IS NULL AND NOT EXISTS (
            SELECT FROM data.platform_administrators WHERE id=actor
        ) AND NOT (TG_TABLE_NAME='devices' AND coalesce(current_setting('adms.platform_scope',true),'')='true'
                   AND data.has_jurisdiction(NEW.tenant_id,actor,'manage')) THEN RAISE insufficient_privilege; END IF;
        NEW.created_by:=actor;
        NEW.department_id:=coalesce(NEW.department_id,home);
        IF home IS NOT NULL AND NEW.department_id<>home AND NOT EXISTS (
            SELECT FROM data.asset_creation_departments d
            WHERE (d.tenant_id,d.id)=(NEW.tenant_id,NEW.department_id)
        ) THEN RAISE insufficient_privilege; END IF;
        IF NEW.owner_id IS NULL AND home IS NOT NULL THEN NEW.owner_id:=actor; END IF;
        IF NEW.ownership_state <> 'OWNED' OR NEW.department_id IS NULL OR NEW.owner_id IS NULL THEN
            RAISE EXCEPTION '请指定有效的归属部门及主负责人' USING ERRCODE='23514';
        END IF;
        NEW.ownership_version:=1;
    ELSE
        IF (NEW.tenant_id,NEW.id,NEW.created_by) IS DISTINCT FROM (OLD.tenant_id,OLD.id,OLD.created_by) THEN
            RAISE EXCEPTION '禁止修改资产标识、租户或创建者' USING ERRCODE='23514';
        END IF;
        IF (NEW.department_id,NEW.owner_id,NEW.ownership_state) IS DISTINCT FROM
           (OLD.department_id,OLD.owner_id,OLD.ownership_state) THEN
            NEW.ownership_version:=OLD.ownership_version+1;
        ELSIF NEW.ownership_version NOT IN (OLD.ownership_version,OLD.ownership_version+1) THEN
            RAISE EXCEPTION '归属版本无效' USING ERRCODE='23514';
        ELSE
            RETURN NEW;
        END IF;
        -- 冻结或归档可能发生在原部门已经停用后，不重新要求旧负责人仍具备资格。
        IF (NEW.department_id,NEW.owner_id) IS NOT DISTINCT FROM (OLD.department_id,OLD.owner_id)
           AND NEW.ownership_state IN ('FROZEN','ARCHIVED') THEN RETURN NEW; END IF;
    END IF;
    IF NEW.owner_id IS NOT NULL AND NOT data.asset_owner_eligible(NEW.tenant_id,NEW.department_id,NEW.owner_id) THEN
        RAISE EXCEPTION '负责人须为归属部门子树内的有效成员' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER device_ownership BEFORE INSERT OR UPDATE ON data.devices FOR EACH ROW
    EXECUTE FUNCTION data.prepare_asset_ownership();
CREATE TRIGGER credential_ownership BEFORE INSERT OR UPDATE ON data.device_credentials FOR EACH ROW
    EXECUTE FUNCTION data.prepare_asset_ownership();

CREATE FUNCTION data.check_device_assignees() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.ownership_state='ORPHANED' AND OLD.ownership_state<>'ORPHANED' THEN
        NEW.orphaned_at:=statement_timestamp();
        NEW.interim_until:=NULL;
        NEW.escalated:=false;
    ELSIF NEW.ownership_state='OWNED' THEN
        NEW.orphaned_at:=NULL;
        NEW.escalated:=false;
    END IF;
    IF (OLD.department_id,OLD.owner_id) IS DISTINCT FROM (NEW.department_id,NEW.owner_id)
       AND EXISTS (SELECT FROM data.asset_co_owners c WHERE (c.tenant_id,c.device_id)=(NEW.tenant_id,NEW.id)
                   AND (c.user_id=NEW.owner_id OR NOT data.asset_owner_eligible(NEW.tenant_id,NEW.department_id,c.user_id))) THEN
        RAISE EXCEPTION '转移前须先移出被提升的协管及不在新部门子树内的协管' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER check_device_assignees BEFORE UPDATE OF department_id,owner_id,ownership_state ON data.devices
    FOR EACH ROW EXECUTE FUNCTION data.check_device_assignees();

CREATE FUNCTION data.record_asset_ownership() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE event_name text; resource_type text:=CASE TG_TABLE_NAME WHEN 'devices' THEN 'device' ELSE 'credential' END;
BEGIN
    IF TG_OP='INSERT' THEN event_name:='assigned';
    ELSIF (OLD.department_id,OLD.owner_id,OLD.ownership_state) IS NOT DISTINCT FROM
          (NEW.department_id,NEW.owner_id,NEW.ownership_state) THEN RETURN NULL;
    ELSIF NEW.ownership_state='ARCHIVED' THEN event_name:='archived';
    ELSIF NEW.ownership_state='FROZEN' THEN event_name:='frozen';
    ELSIF OLD.ownership_state='FROZEN' THEN event_name:='unfrozen';
    ELSIF NEW.ownership_state='ORPHANED' THEN event_name:='fallback';
    ELSIF OLD.ownership_state='ORPHANED' THEN event_name:='claimed';
    ELSE event_name:='transferred'; END IF;
    PERFORM audit.append_command_audit('asset.ownership.'||event_name,resource_type,NEW.id,
        jsonb_build_object('tenantId',NEW.tenant_id,'previousDepartmentId',OLD.department_id,
            'previousOwnerId',OLD.owner_id,'departmentId',NEW.department_id,'ownerId',NEW.owner_id,
            'state',NEW.ownership_state,'ownershipVersion',NEW.ownership_version,
            'reason',nullif(current_setting('adms.ownership_reason',true),''),
            'ticketId',nullif(current_setting('adms.ownership_ticket',true),'')),
        (extract(epoch FROM statement_timestamp())*1000)::bigint);
    IF TG_OP='INSERT' AND resource_type='device' AND data.asset_user_department(NEW.tenant_id,NEW.created_by) IS NOT NULL THEN
        INSERT INTO data.asset_creator_grants(tenant_id,device_id,user_id) VALUES(NEW.tenant_id,NEW.id,NEW.created_by);
    END IF;
    IF TG_OP='INSERT' AND resource_type='device' AND NEW.owner_id<>NEW.created_by THEN
        INSERT INTO data.tenant_notices(tenant_id,ownership_device_id,audience,user_target,title,body)
        VALUES(NEW.tenant_id,NEW.id,'user',NEW.owner_id,'设备负责人指派','您已成为设备「'||NEW.name||'」的主负责人。');
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER record_device_ownership AFTER INSERT OR UPDATE ON data.devices FOR EACH ROW
    EXECUTE FUNCTION data.record_asset_ownership();
CREATE TRIGGER record_credential_ownership AFTER INSERT OR UPDATE ON data.device_credentials FOR EACH ROW
    EXECUTE FUNCTION data.record_asset_ownership();

CREATE FUNCTION data.prepare_co_owner() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE device data.devices%ROWTYPE;
BEGIN
    SELECT * INTO STRICT device FROM data.devices WHERE (tenant_id,id)=(NEW.tenant_id,NEW.device_id) FOR UPDATE;
    IF device.ownership_state<>'OWNED' OR NEW.user_id=device.owner_id OR
       NOT data.asset_owner_eligible(NEW.tenant_id,device.department_id,NEW.user_id) THEN
        RAISE EXCEPTION '协管必须属于资产所在部门子树且与主负责人不同' USING ERRCODE='23514';
    END IF;
    SELECT s INTO NEW.slot FROM generate_series(1,16) s WHERE NOT EXISTS (
        SELECT FROM data.asset_co_owners c WHERE (c.tenant_id,c.device_id,c.slot)=(NEW.tenant_id,NEW.device_id,s)
    ) ORDER BY s LIMIT 1;
    IF NEW.slot IS NULL THEN RAISE EXCEPTION '单台设备最多设置 16 名协管' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER co_owner_slot BEFORE INSERT ON data.asset_co_owners FOR EACH ROW EXECUTE FUNCTION data.prepare_co_owner();

CREATE FUNCTION data.record_asset_grant() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid; device text; member text; event_name text;
BEGIN
    IF TG_OP='DELETE' THEN realm:=OLD.tenant_id; device:=OLD.device_id; member:=OLD.user_id;
    ELSE realm:=NEW.tenant_id; device:=NEW.device_id; member:=NEW.user_id; END IF;
    IF TG_TABLE_NAME='asset_creator_grants' THEN
        IF TG_OP='UPDATE' AND NEW.revoked_at IS NOT DISTINCT FROM OLD.revoked_at THEN RETURN NULL; END IF;
        event_name:=CASE TG_OP WHEN 'INSERT' THEN 'creator_grant_granted' ELSE 'creator_grant_revoked' END;
    ELSE
        event_name:=CASE TG_OP WHEN 'INSERT' THEN 'co_owner_granted' ELSE 'co_owner_revoked' END;
    END IF;
    IF TG_TABLE_NAME<>'asset_creator_grants' OR TG_OP<>'INSERT' THEN
        UPDATE data.devices SET ownership_version=ownership_version+1 WHERE (tenant_id,id)=(realm,device);
    END IF;
    PERFORM audit.append_command_audit('asset.ownership.'||event_name,'device',device,
        jsonb_build_object('tenantId',realm,'userId',member,'reason',nullif(current_setting('adms.ownership_reason',true),''),
            'ticketId',nullif(current_setting('adms.ownership_ticket',true),'')),
        (extract(epoch FROM statement_timestamp())*1000)::bigint);
    RETURN NULL;
END $$;
CREATE TRIGGER record_creator_grant AFTER INSERT OR UPDATE OF revoked_at ON data.asset_creator_grants
    FOR EACH ROW EXECUTE FUNCTION data.record_asset_grant();
CREATE TRIGGER record_co_owner AFTER INSERT OR DELETE ON data.asset_co_owners
    FOR EACH ROW EXECUTE FUNCTION data.record_asset_grant();

-- DEFAULT 是创建表单上的保留值。每个部门使用独立的默认组，避免一组资产横跨部门。
DROP TRIGGER tenant_default_group ON data.tenants;
ALTER TABLE data.devices DROP CONSTRAINT devices_tenant_group_fk, DROP CONSTRAINT uk_devices_name;
CREATE UNIQUE INDEX uk_devices_name ON data.devices(tenant_id,name) WHERE ownership_state<>'ARCHIVED';
ALTER TABLE data.device_groups DROP CONSTRAINT device_groups_pkey,
    ADD group_id text NOT NULL DEFAULT gen_random_uuid()::text CHECK (group_id=group_id::uuid::text),
    ADD department_id varchar(64) NOT NULL,
    ADD parent_group_id text,
    ADD is_default boolean NOT NULL DEFAULT false,
    ADD PRIMARY KEY (tenant_id,group_id),
    ADD UNIQUE (tenant_id,department_id,name),
    ADD UNIQUE (tenant_id,department_id,group_id),
    ADD UNIQUE (tenant_id,department_id,group_id,name),
    ADD FOREIGN KEY (tenant_id,department_id) REFERENCES data.iam_user_groups(tenant_id,id) ON DELETE CASCADE,
    ADD FOREIGN KEY (tenant_id,department_id,parent_group_id) REFERENCES data.device_groups(tenant_id,department_id,group_id),
    ADD CHECK (group_id IS DISTINCT FROM parent_group_id),
    ADD CHECK (is_default=(name='默认分组') AND (NOT is_default OR parent_group_id IS NULL));
-- 名称是供列表读取的投影。复合外键保证改名同步，引用和继承始终使用 UUID。
ALTER TABLE data.devices ADD group_id text NOT NULL,
    ADD FOREIGN KEY (tenant_id,department_id,group_id,group_name)
    REFERENCES data.device_groups(tenant_id,department_id,group_id,name) ON UPDATE CASCADE ON DELETE RESTRICT;
CREATE INDEX devices_group_id_idx ON data.devices(tenant_id,group_id);

CREATE FUNCTION data.prepare_asset_group() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE cyclic boolean;
BEGIN
    IF TG_OP='INSERT' THEN
        NEW.department_id:=coalesce(NEW.department_id,
            data.asset_user_department(NEW.tenant_id,nullif(current_setting('adms.actor_id',true),'')));
    ELSIF (OLD.tenant_id,OLD.department_id,OLD.group_id,OLD.is_default) IS DISTINCT FROM
          (NEW.tenant_id,NEW.department_id,NEW.group_id,NEW.is_default) THEN
        RAISE EXCEPTION '分组身份不可修改' USING ERRCODE='23514';
    END IF;
    IF NEW.name='DEFAULT' OR NEW.name LIKE 'DEFAULT.%' OR NEW.name ~* '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$' THEN
        RAISE invalid_parameter_value;
    END IF;
    IF NEW.parent_group_id IS NULL THEN RETURN NEW; END IF;
    PERFORM FROM data.iam_user_groups WHERE (tenant_id,id)=(NEW.tenant_id,NEW.department_id) FOR UPDATE;
    WITH RECURSIVE ancestors(id,parent) AS (
        SELECT group_id,parent_group_id FROM data.device_groups
        WHERE (tenant_id,department_id,group_id)=(NEW.tenant_id,NEW.department_id,NEW.parent_group_id)
        UNION
        SELECT g.group_id,g.parent_group_id FROM data.device_groups g JOIN ancestors a ON a.parent=g.group_id
        WHERE (g.tenant_id,g.department_id)=(NEW.tenant_id,NEW.department_id)
    ) SELECT EXISTS (SELECT FROM ancestors WHERE id=NEW.group_id) INTO cyclic;
    IF cyclic THEN RAISE EXCEPTION '分组上级不能位于自身子树' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER check_group_parent BEFORE INSERT OR UPDATE ON data.device_groups
    FOR EACH ROW EXECUTE FUNCTION data.prepare_asset_group();

CREATE FUNCTION data.department_default_group() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE previous_realm text:=coalesce(current_setting('adms.tenant_id',true),'');
BEGIN
    -- 平台开通和批量建部门时，逐行在目标租户的 RLS 上下文内创建默认分组。
    PERFORM set_config('adms.tenant_id',NEW.tenant_id::text,true);
    INSERT INTO data.device_groups(tenant_id,department_id,name,is_default) VALUES(NEW.tenant_id,NEW.id,'默认分组',true);
    PERFORM set_config('adms.tenant_id',previous_realm,true);
    RETURN NEW;
END $$;
CREATE TRIGGER department_default_group AFTER INSERT ON data.iam_user_groups
    FOR EACH ROW EXECUTE FUNCTION data.department_default_group();

CREATE FUNCTION data.resolve_device_default_group() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE selector text:=NEW.group_name;
BEGIN
    IF TG_OP='UPDATE' AND NEW.group_id IS DISTINCT FROM OLD.group_id THEN selector:=NEW.group_id;
    ELSIF TG_OP='INSERT' AND NEW.group_id IS NOT NULL THEN selector:=NEW.group_id;
    ELSIF selector IN ('DEFAULT','DEFAULT.'||NEW.department_id) THEN selector:='默认分组'; END IF;
    SELECT g.group_id,g.name INTO NEW.group_id,NEW.group_name FROM data.device_groups g
        WHERE (g.tenant_id,g.department_id)=(NEW.tenant_id,NEW.department_id)
        AND (g.group_id=selector OR g.name=selector) FOR KEY SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION '分组不存在或与设备部门不匹配' USING ERRCODE='23503'; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER resolve_device_default_group BEFORE INSERT OR UPDATE OF group_id,group_name,department_id ON data.devices
    FOR EACH ROW EXECUTE FUNCTION data.resolve_device_default_group();

CREATE FUNCTION api.manage_device_group_v3(
  p_action text, p_name text, p_target text, p_cidrs text[], p_auto_assign boolean, p_description text,
  p_add text[], p_remove text[], p_department text, p_parent text
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); home text:=data.asset_user_department(realm,current_setting('adms.actor_id',true));
        selected data.device_groups%ROWTYPE;
BEGIN
    IF p_action='create' THEN
        IF p_name IN ('DEFAULT','默认分组') OR starts_with(p_name,'DEFAULT.') THEN RETURN false; END IF;
        IF p_department IS NOT NULL THEN
            IF NOT EXISTS (SELECT FROM data.asset_creation_departments
                           WHERE (tenant_id,id)=(realm,p_department)) THEN RETURN false; END IF;
            home:=p_department;
        END IF;
        INSERT INTO data.device_groups(tenant_id,department_id,parent_group_id,name,cidrs,auto_assign,description)
        VALUES(realm,home,p_parent,p_name,coalesce(p_cidrs,'{}'),coalesce(p_auto_assign,false),coalesce(p_description,''));
        RETURN true;
    END IF;
    IF p_department IS NOT NULL OR p_parent IS NOT NULL THEN RETURN false; END IF;
    SELECT g.* INTO selected FROM data.device_groups g WHERE g.tenant_id=realm AND
        ((g.department_id=home AND (g.name=p_name OR (g.is_default AND p_name IN ('DEFAULT','DEFAULT.'||home))))
         OR (g.group_id=p_name AND EXISTS (SELECT FROM data.asset_creation_departments d
             WHERE (d.tenant_id,d.id)=(realm,g.department_id)))) FOR UPDATE;
    IF NOT FOUND OR (selected.is_default AND (p_action<>'update' OR coalesce(p_target,selected.name)<>selected.name))
        OR p_target IN ('DEFAULT','默认分组') OR starts_with(p_target,'DEFAULT.') THEN RETURN false; END IF;
    IF p_action='delete' THEN
        DELETE FROM data.device_groups WHERE tenant_id=realm AND group_id=selected.group_id;
    ELSIF p_action IN ('update','rename') THEN
        UPDATE data.device_groups SET name=coalesce(p_target,name),
            cidrs=ARRAY(SELECT DISTINCT net FROM unnest(coalesce(p_cidrs,cidrs)||coalesce(p_add,'{}')) net
                        WHERE NOT (net=ANY(coalesce(p_remove,'{}'))) ORDER BY net),
            auto_assign=coalesce(p_auto_assign,auto_assign),description=coalesce(p_description,description)
        WHERE tenant_id=realm AND group_id=selected.group_id;
    ELSE RETURN false; END IF;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION api.manage_device_group_v3(text,text,text,text[],boolean,text,text[],text[],text,text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION api.manage_device_group_v2(
  p_action text, p_name text, p_target text, p_cidrs text[], p_auto_assign boolean, p_description text,
  p_add text[], p_remove text[]
) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT api.manage_device_group_v3(p_action,p_name,p_target,p_cidrs,p_auto_assign,p_description,p_add,p_remove,NULL,NULL)
$$;
CREATE OR REPLACE FUNCTION api.manage_device_group(p_action text,p_name text,p_target text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT api.manage_device_group_v2(p_action,p_name,p_target,NULL,NULL,NULL,NULL,NULL)
$$;
