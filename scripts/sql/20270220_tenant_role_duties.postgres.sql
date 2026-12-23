-- 系统角色是租户级的功能组合。挂靠部门取账号的主部门，不会因授予系统角色而变化。
CREATE FUNCTION data.provision_tenant_roles(realm uuid, root_department text, package uuid, ts bigint)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE item record; new_role text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('tenant.admin','租户管理'),('dept.manager','部门主管'),('tenant.member','普通成员')
    ) AS roles(code,name) LOOP
        new_role:=gen_random_uuid()::text;
        INSERT INTO data.iam_roles(tenant_id,id,name,code,group_id,status,system_builtin,editable,deletable,assignable,created_at,updated_at,data_scope)
        VALUES(realm,new_role,item.name,item.code,root_department,true,true,false,false,true,ts,ts,
            CASE item.code WHEN 'tenant.admin' THEN 1 WHEN 'dept.manager' THEN 2 ELSE 4 END)
        ON CONFLICT ON CONSTRAINT uk_iam_roles_code DO NOTHING;
        IF NOT FOUND THEN
            IF NOT EXISTS (SELECT FROM data.iam_roles r WHERE r.tenant_id=realm AND r.tenant_role_key=item.code) THEN
                RAISE EXCEPTION '系统角色代码已占用' USING ERRCODE='23505';
            END IF;
            CONTINUE;
        END IF;
        INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
        SELECT new_role,f.feature_key,ts FROM data.tenant_package_features f
        WHERE f.package_id=package AND (
            (item.code='tenant.admin' AND f.feature_key NOT LIKE 'feature.system.customer-operations.%'
                AND f.feature_key NOT IN ('tenant.session.supervise','asset.cross.review','feature.system.audit-log.view','feature.remote-connection.recording.audit',
                    'feature.remote-connection.recording.manage','feature.remote-connection.recording.playback'))
            OR f.feature_key IN ('feature.dashboard.view','feature.my-assets','feature.my-assets.device-management.view',
                'feature.my-assets.device-management.create','feature.my-assets.device-management.manage',
                'asset.ownership.claim','asset.credential.use','asset.capability.request','feature.remote-connection')
            OR f.feature_key LIKE 'feature.remote-connection.protocol.%'
            OR f.feature_key LIKE 'feature.remote-connection.device-type.%'
            OR (item.code='dept.manager' AND (f.feature_key IN ('asset.transfer.request','asset.transfer.review',
                'asset.grant.manage','asset.capability.approve','feature.usage-management',
                'feature.usage-management.department-management.view','feature.usage-management.role-management.view')
                OR f.feature_key LIKE 'feature.my-assets.credential-management.%'
                OR f.feature_key LIKE 'feature.my-assets.group-management.%'
                OR f.feature_key LIKE 'feature.usage-management.user-management.%'
                OR f.feature_key LIKE 'feature.usage-management.invitation-management.%'))
        );
        INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
        SELECT DISTINCT new_role,l.api_code,ts FROM data.iam_feature_api_links l
        JOIN data.iam_role_feature_grants f USING(feature_key) WHERE f.role_id=new_role;
    END LOOP;
    PERFORM data.provision_department_members(realm,g.id) FROM data.iam_user_groups g
      WHERE g.tenant_id=realm AND NOT g.hidden;
END $$;
REVOKE ALL ON FUNCTION data.provision_tenant_roles(uuid,text,uuid,bigint) FROM PUBLIC;

CREATE FUNCTION api.can_enable_tenant_auditor() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM data.iam_user_role_bindings b
        JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id) AND r.status
        JOIN data.tenants t ON t.id=b.tenant_id AND NOT t.is_system AND t.enabled WHERE b.tenant_id=data.session_tenant() AND b.user_id=current_setting('adms.actor_id',true) AND r.tenant_role_key='tenant.owner' AND data.asset_department_active(b.tenant_id,b.group_id)
        AND EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=b.user_id AND api_code='POST:/api/v1/usage/role-creation')
        AND EXISTS (SELECT FROM data.tenant_package_features WHERE package_id=t.package_id AND feature_key='feature.system.audit-log.view')
        AND NOT EXISTS (SELECT FROM data.iam_roles a WHERE a.tenant_id=t.id AND a.tenant_role_key='tenant.auditor'))
$$;
REVOKE ALL ON FUNCTION api.can_enable_tenant_auditor() FROM PUBLIC;

-- 审计角色由 owner 按需启用。只包含套餐内的只读功能，不接受调用方提供的功能集合。
CREATE FUNCTION api.enable_tenant_auditor(p_group text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); rid text:=gen_random_uuid()::text; package uuid;
    ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    SELECT package_id INTO STRICT package FROM data.tenants WHERE id=realm AND enabled AND NOT is_system FOR UPDATE;
    IF NOT api.can_enable_tenant_auditor() OR NOT EXISTS (SELECT FROM data.principal_role_features f JOIN data.iam_roles r ON r.id=f.role_id
        WHERE f.tenant_id=realm AND f.user_id=current_setting('adms.actor_id',true) AND r.tenant_role_key='tenant.owner')
      OR NOT EXISTS (SELECT FROM data.role_creation_targets WHERE tenant_id=realm AND id=p_group)
      OR NOT EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=current_setting('adms.actor_id',true)
        AND api_code='POST:/api/v1/usage/role-creation')
      OR NOT EXISTS (SELECT FROM data.tenant_package_features WHERE package_id=package AND feature_key='feature.system.audit-log.view')
      THEN RAISE insufficient_privilege; END IF;
    INSERT INTO data.iam_roles(id,tenant_id,group_id,code,name,system_builtin,editable,deletable,assignable,created_at,updated_at)
      VALUES(rid,realm,p_group,'tenant.auditor','租户审计',true,false,false,true,ts,ts);
    INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
      SELECT rid,feature_key,ts FROM data.tenant_package_features WHERE package_id=package AND feature_key IN
        ('tenant.session.supervise','feature.dashboard.view','feature.system.audit-log.view','feature.remote-connection.recording.audit',
         'feature.remote-connection.recording.playback','feature.my-assets','feature.my-assets.device-management.view',
         'feature.my-assets.credential-management.view','feature.usage-management','feature.usage-management.department-management.view',
         'feature.usage-management.role-management.view','feature.usage-management.user-management.view');
    INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
      SELECT DISTINCT rid,l.api_code,ts FROM data.iam_feature_api_links l JOIN data.iam_role_feature_grants f USING(feature_key)
      WHERE f.role_id=rid AND (l.api_code LIKE 'GET:%' OR f.feature_key IN
        ('tenant.session.supervise','feature.remote-connection.recording.audit','feature.remote-connection.recording.playback'));
    RETURN rid;
END $$;
REVOKE ALL ON FUNCTION api.enable_tenant_auditor(text) FROM PUBLIC;

-- 先锁租户再检查同一主体的完整功能集合，覆盖同时授权、启用已有角色和对已绑定角色加功能。
CREATE FUNCTION data.check_tenant_duties(realm uuid, member_id text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE conflict boolean;
BEGIN
    -- 实际写同一行，重复读隔离级别中的并发授权也必须串行或回滚。
    UPDATE data.tenant_owner_guards SET tenant_id=realm WHERE tenant_id=realm;
    IF NOT FOUND THEN
        IF NOT EXISTS (SELECT FROM data.tenants WHERE id=realm AND is_system) THEN RETURN; END IF;
        UPDATE data.platform_admin_guard SET singleton=true WHERE singleton;
    END IF;
    WITH roles AS (
        SELECT r.id,r.tenant_role_key,r.department_template FROM data.iam_user_role_bindings b JOIN data.iam_roles r
          ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id) AND r.status
        WHERE (b.tenant_id,b.user_id)=(realm,member_id)
    ), duties AS (
        SELECT bool_or(tenant_role_key='tenant.owner') AS owner,
            bool_or(tenant_role_key='tenant.auditor') AS auditor,
            bool_or(tenant_role_key IN ('tenant.admin','dept.manager','tenant.member') OR department_template) AS operator FROM roles
    ), features AS (
        SELECT f.role_id,f.feature_key FROM roles r JOIN data.iam_role_feature_grants f ON f.role_id=r.id
    )
    SELECT (coalesce(operator,false) AND EXISTS (SELECT FROM features WHERE feature_key IN
        ('feature.system.audit-log.view','feature.remote-connection.recording.audit')))
      OR (coalesce(auditor,false) AND (coalesce(operator,false) OR coalesce(owner,false)))
      OR (NOT coalesce(owner,false) AND NOT EXISTS (SELECT FROM roles WHERE id='role-super-admin')
        AND (coalesce(auditor,false) OR EXISTS (SELECT FROM features WHERE feature_key IN
          ('feature.system.audit-log.view','feature.remote-connection.recording.audit')))
        AND EXISTS (SELECT FROM features f JOIN data.iam_feature_api_links l USING(feature_key)
          JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(f.role_id,l.api_code)
          WHERE l.api_code NOT LIKE 'GET:%' AND l.api_code NOT LIKE 'HEAD:%'
            AND f.feature_key NOT IN ('feature.remote-connection.recording.audit',
              'feature.remote-connection.recording.playback')
            AND NOT (f.feature_key='tenant.session.supervise' AND l.api_code='POST:/api/v1/remote/supervised-sessions/{id}/terminate')))
      INTO conflict FROM duties;
    IF conflict THEN RAISE EXCEPTION '审计与管理职责冲突' USING ERRCODE='23514'; END IF;
END $$;
CREATE FUNCTION data.validate_tenant_duties() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE member record; target text;
BEGIN
    IF TG_TABLE_NAME='iam_user_role_bindings' THEN
        PERFORM data.check_tenant_duties(NEW.tenant_id,NEW.user_id);
    ELSE
        IF TG_TABLE_NAME='iam_roles' THEN target:=NEW.id; ELSE target:=NEW.role_id; END IF;
        FOR member IN SELECT DISTINCT tenant_id,user_id FROM data.iam_user_role_bindings WHERE role_id=target
            ORDER BY tenant_id,user_id LOOP
            PERFORM data.check_tenant_duties(member.tenant_id,member.user_id);
        END LOOP;
    END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER member_duty_check AFTER INSERT OR UPDATE ON data.iam_user_role_bindings
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data.validate_tenant_duties();
CREATE CONSTRAINT TRIGGER feature_duty_check AFTER INSERT OR UPDATE ON data.iam_role_feature_grants
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data.validate_tenant_duties();
CREATE CONSTRAINT TRIGGER effective_api_duty_check AFTER INSERT OR UPDATE ON data.iam_role_effective_api_grants
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data.validate_tenant_duties();
CREATE CONSTRAINT TRIGGER role_duty_check AFTER UPDATE OF status,system_builtin,code ON data.iam_roles
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data.validate_tenant_duties();
REVOKE ALL ON FUNCTION data.validate_tenant_duties(),data.check_tenant_duties(uuid,text) FROM PUBLIC;

-- 共享普通成员的功能集合，作用部门和数据层级由每个模板独立持有。
CREATE FUNCTION data.provision_department_members(realm uuid, department text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE base text; tier integer; created text; ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
    SELECT id INTO base FROM data.iam_roles WHERE tenant_id=realm AND tenant_role_key='tenant.member';
    IF NOT FOUND THEN RETURN; END IF;
    FOREACH tier IN ARRAY ARRAY[2,3] LOOP
        created:=gen_random_uuid()::text;
        INSERT INTO data.iam_roles(tenant_id,id,name,code,group_id,status,system_builtin,editable,deletable,
          assignable,created_at,updated_at,data_scope,department_template)
        VALUES(realm,created,CASE tier WHEN 3 THEN '本部门成员' ELSE '部门及下级成员' END,
          'dept.member.'||created,department,true,true,false,false,true,ts,ts,tier,true)
        ON CONFLICT (tenant_id,group_id,data_scope) WHERE department_template DO NOTHING;
        IF FOUND THEN
            INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
              SELECT created,feature_key,ts FROM data.iam_role_feature_grants WHERE role_id=base;
            INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
              SELECT created,api_code,ts FROM data.iam_role_effective_api_grants WHERE role_id=base;
        END IF;
    END LOOP;
END $$;
CREATE FUNCTION data.department_member_templates() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE target text;
BEGIN
    IF TG_OP='DELETE' THEN
        FOR target IN SELECT id FROM data.iam_roles WHERE tenant_id=OLD.tenant_id AND group_id=OLD.id AND department_template LOOP
            DELETE FROM data.iam_role_feature_grants WHERE role_id=target;
            DELETE FROM data.iam_role_effective_api_grants WHERE role_id=target;
            DELETE FROM data.iam_roles WHERE id=target;
        END LOOP;
        RETURN OLD;
    END IF;
    IF NOT NEW.hidden THEN PERFORM data.provision_department_members(NEW.tenant_id,NEW.id); END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER create_department_members AFTER INSERT ON data.iam_user_groups
    FOR EACH ROW EXECUTE FUNCTION data.department_member_templates();
CREATE TRIGGER remove_department_members BEFORE DELETE ON data.iam_user_groups
    FOR EACH ROW EXECUTE FUNCTION data.department_member_templates();
REVOKE ALL ON FUNCTION data.provision_department_members(uuid,text),data.department_member_templates() FROM PUBLIC;
