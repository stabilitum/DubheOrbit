-- 授权规则只在当前租户内生效。显式允许仅补充单项读或连接范围。
CREATE TABLE data.device_access_rules (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL DEFAULT data.session_tenant(),
    user_id varchar(64) NOT NULL,
    device_id varchar(64),
    department_id varchar(64),
    group_id varchar(128),
    action text NOT NULL CHECK (action IN ('read','connect','manage')),
    effect text NOT NULL CHECK (effect IN ('allow','deny')),
    CHECK (num_nonnulls(device_id,department_id,group_id)=1),
    CHECK (effect='deny' OR (department_id IS NULL AND action<>'manage')),
    FOREIGN KEY (tenant_id,user_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,device_id) REFERENCES data.devices(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,department_id) REFERENCES data.iam_user_groups(tenant_id,id),
    FOREIGN KEY (tenant_id,group_id) REFERENCES data.device_groups(tenant_id,group_id),
    UNIQUE NULLS NOT DISTINCT (tenant_id,user_id,device_id,department_id,group_id,action,effect)
);
ALTER TABLE data.device_access_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.device_access_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY device_access_tenant ON data.device_access_rules USING (tenant_id=data.session_tenant());

-- 在产生授权变更的同一事务推进受影响设备版本。归档记录仍按本次请求重新核验读权限。
CREATE FUNCTION data.bump_asset_access_versions(realm uuid,device text,department text,asset_group text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    WITH RECURSIVE groups(name) AS (
        SELECT asset_group WHERE asset_group IS NOT NULL
        UNION SELECT g.group_id FROM data.device_groups g JOIN groups p ON p.name=g.parent_group_id WHERE g.tenant_id=realm
    ), targets AS MATERIALIZED (
        SELECT id FROM data.devices d WHERE d.tenant_id=realm AND d.ownership_state<>'ARCHIVED'
          AND (d.id=device OR d.department_id=department OR d.group_id IN (SELECT name FROM groups))
        ORDER BY d.id FOR UPDATE
    )
    UPDATE data.devices d SET ownership_version=ownership_version+1 FROM targets t WHERE d.tenant_id=realm AND d.id=t.id
$$;

CREATE FUNCTION data.on_access_rule_change() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE rule data.device_access_rules; attachment text;
BEGIN
    IF TG_OP='DELETE' THEN rule:=OLD; ELSE rule:=NEW; END IF;
    IF TG_OP='UPDATE' AND (OLD.tenant_id,OLD.device_id,OLD.department_id,OLD.group_id)
        IS DISTINCT FROM (NEW.tenant_id,NEW.device_id,NEW.department_id,NEW.group_id) THEN
        PERFORM data.bump_asset_access_versions(OLD.tenant_id,OLD.device_id,OLD.department_id,OLD.group_id);
    END IF;
    PERFORM data.bump_asset_access_versions(rule.tenant_id,rule.device_id,rule.department_id,rule.group_id);
    attachment:=CASE WHEN rule.device_id IS NOT NULL THEN 'device' WHEN rule.group_id IS NOT NULL THEN 'group' ELSE 'department' END;
    PERFORM audit.append_command_audit('asset.access.changed','asset_rule',rule.id::text,
        jsonb_build_object('tenantId',rule.tenant_id,'operation',TG_OP,'userId',rule.user_id,'targetType',attachment,
            'target',coalesce(rule.device_id,rule.department_id,rule.group_id),'action',rule.action,'effect',rule.effect,
            'reason',nullif(current_setting('adms.ownership_reason',true),'')),
        (extract(epoch FROM statement_timestamp())*1000)::bigint);
    RETURN NULL;
END $$;
CREATE TRIGGER record_access_rule AFTER INSERT OR UPDATE OR DELETE ON data.device_access_rules
    FOR EACH ROW EXECUTE FUNCTION data.on_access_rule_change();

CREATE FUNCTION data.on_direct_device_grant() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP<>'INSERT' AND OLD.device_id IS NOT NULL THEN
        PERFORM data.bump_asset_access_versions(OLD.tenant_id,OLD.device_id,NULL,NULL);
    END IF;
    IF TG_OP<>'DELETE' AND NEW.device_id IS NOT NULL AND (TG_OP='INSERT'
       OR (OLD.tenant_id,OLD.device_id) IS DISTINCT FROM (NEW.tenant_id,NEW.device_id)) THEN
        PERFORM data.bump_asset_access_versions(NEW.tenant_id,NEW.device_id,NULL,NULL);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER direct_grant_version AFTER INSERT OR UPDATE OR DELETE ON data.user_resources
    FOR EACH ROW EXECUTE FUNCTION data.on_direct_device_grant();

CREATE FUNCTION data.on_asset_group_move() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM data.bump_asset_access_versions(NEW.tenant_id,NULL,NULL,NEW.group_id);
    RETURN NULL;
END $$;
CREATE TRIGGER group_subtree_version AFTER UPDATE OF parent_group_id ON data.device_groups
    FOR EACH ROW WHEN (OLD.parent_group_id IS DISTINCT FROM NEW.parent_group_id) EXECUTE FUNCTION data.on_asset_group_move();

CREATE FUNCTION data.bump_device_group_version() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    NEW.ownership_version:=OLD.ownership_version+1;
    RETURN NEW;
END $$;
CREATE TRIGGER replace_device_group_version BEFORE UPDATE OF group_name ON data.devices
    FOR EACH ROW WHEN (OLD.group_name IS DISTINCT FROM NEW.group_name) EXECUTE FUNCTION data.bump_device_group_version();
REVOKE ALL ON FUNCTION data.bump_asset_access_versions(uuid,text,text,text),data.on_access_rule_change(),
    data.on_direct_device_grant(),data.on_asset_group_move(),data.bump_device_group_version() FROM PUBLIC;

-- 仅计算当前会话主体的对象范围。消费视图仍须同时检查该业务动作的功能点。
CREATE VIEW data.device_scope_candidates WITH (security_barrier=true) AS
WITH RECURSIVE actor AS MATERIALIZED (
    SELECT s.*,t.self_grants_enabled FROM data.member_effective_scopes s JOIN data.tenants t ON t.id=s.tenant_id
), departments AS (
    SELECT g.tenant_id,g.id,g.status AS active,g.id=a.group_id AS in_subtree
    FROM actor a JOIN data.iam_user_groups g USING (tenant_id)
    WHERE g.parent_id IS NULL AND NOT g.hidden
    UNION ALL
    SELECT g.tenant_id,g.id,p.active AND g.status,p.in_subtree OR g.id=a.group_id
    FROM departments p JOIN data.iam_user_groups g ON (g.tenant_id,g.parent_id)=(p.tenant_id,p.id)
    JOIN actor a ON a.tenant_id=g.tenant_id WHERE NOT g.hidden
), rules AS MATERIALIZED (
    SELECT r.* FROM data.device_access_rules r JOIN actor a USING (tenant_id,user_id)
), group_rules(tenant_id,group_id,action,effect) AS (
    SELECT tenant_id,group_id::text,action,effect FROM rules WHERE group_id IS NOT NULL
    UNION
    SELECT g.tenant_id,g.group_id,r.action,r.effect FROM group_rules r JOIN data.device_groups g
      ON (g.tenant_id,g.parent_group_id)=(r.tenant_id,r.group_id)
), scoped_actions AS MATERIALIZED (
    SELECT DISTINCT d.id,CASE f.feature_key WHEN 'feature.my-assets.device-management.view' THEN 'read'
      WHEN 'feature.my-assets.device-management.manage' THEN 'manage' ELSE 'connect' END AS action
    FROM data.scoped_role_departments d JOIN data.principal_role_features f USING(tenant_id,user_id,role_id)
    WHERE f.feature_key IN ('feature.my-assets.device-management.view','feature.my-assets.device-management.manage','feature.remote-connection')
), eligible AS (
    SELECT d.tenant_id,d.id,d.department_id,d.group_id,d.ownership_state,d.auth_type,a.user_id,dep.id=a.group_id AS home_department,
        a.effective_scope,a.self_grants_enabled,dep.active,dep.in_subtree,
        EXISTS (SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON r.id=b.role_id AND r.status
            WHERE (b.tenant_id,b.user_id)=(a.tenant_id,a.user_id) AND r.tenant_role_key='tenant.member')
        AND NOT EXISTS (SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON r.id=b.role_id AND r.status
            WHERE (b.tenant_id,b.user_id)=(a.tenant_id,a.user_id)
              AND r.tenant_role_key IN ('tenant.owner','tenant.admin','dept.manager')) AS own_writes_only,
        coalesce(d.owner_id=a.user_id,false) OR EXISTS (
            SELECT FROM data.asset_co_owners c WHERE (c.tenant_id,c.device_id,c.user_id)=(d.tenant_id,d.id,a.user_id)
        ) AS responsible,
        (a.effective_scope='ALL' OR a.effective_scope='DEPT' AND dep.id=a.group_id
            OR a.effective_scope='DEPT_SUBTREE' AND dep.in_subtree) AS in_scope,
        EXISTS (SELECT FROM data.asset_creator_grants c WHERE (c.tenant_id,c.device_id,c.user_id)=(d.tenant_id,d.id,a.user_id)
            AND c.revoked_at IS NULL) AS creator,
        EXISTS (SELECT FROM data.user_resources g WHERE (g.tenant_id,g.device_id,g.user_id)=(d.tenant_id,d.id,a.user_id)) AS assigned
    FROM actor a JOIN departments home ON (home.tenant_id,home.id)=(a.tenant_id,a.group_id) AND home.active
    JOIN data.devices d ON d.tenant_id=a.tenant_id
    JOIN departments dep ON (dep.tenant_id,dep.id)=(d.tenant_id,d.department_id)
)
SELECT e.tenant_id,e.id AS device_id,op.action,
    CASE WHEN op.action='claim' THEN e.home_department AND e.ownership_state='ORPHANED'
      ELSE (scope.id IS NOT NULL OR e.responsible OR (op.action IN ('read','connect') AND
          (e.creator OR ((e.effective_scope<>'SELF' OR e.self_grants_enabled) AND (e.assigned OR rule.allowed))))) END AS native,
    (e.responsible OR e.creator OR ((e.effective_scope<>'SELF' OR e.self_grants_enabled) AND (e.assigned OR coalesce(rule.allowed,false)))) AS direct
FROM eligible e CROSS JOIN (VALUES ('read'),('connect'),('manage'),('claim')) op(action)
LEFT JOIN scoped_actions scope ON scope.id=e.department_id AND scope.action=op.action
LEFT JOIN LATERAL (
    SELECT bool_or(effect='deny') AS denied,bool_or(effect='allow') AS allowed FROM (
        SELECT r.effect FROM rules r WHERE r.tenant_id=e.tenant_id AND r.action=CASE WHEN op.action='claim' THEN 'manage' ELSE op.action END AND
            (r.device_id=e.id OR r.department_id=e.department_id)
        UNION ALL
        SELECT r.effect FROM group_rules r WHERE (r.tenant_id,r.group_id,r.action)=
             (e.tenant_id,e.group_id,CASE WHEN op.action='claim' THEN 'manage' ELSE op.action END)
    ) applicable
) rule ON true
WHERE NOT coalesce(rule.denied,false)
  AND (op.action<>'connect' OR e.auth_type IS DISTINCT FROM 'pending')
  AND (e.active OR (op.action='read' AND scope.id IS NOT NULL))
  AND (op.action<>'manage' OR NOT e.own_writes_only OR e.responsible OR scope.id IS NOT NULL)
  AND (op.action IN ('read','claim') OR e.ownership_state='OWNED');
CREATE VIEW data.current_device_scope WITH (security_barrier=true) AS
SELECT tenant_id,device_id,action FROM data.device_scope_candidates WHERE native;

CREATE OR REPLACE VIEW data.readable_device_ids WITH (security_invoker=true,security_barrier=true) AS
SELECT s.tenant_id,s.device_id FROM data.current_device_scope s
WHERE s.action='read' AND EXISTS (SELECT FROM data.principal_effective_apis p
    WHERE p.user_id=nullif(current_setting('adms.actor_id',true),'') AND p.api_code='GET:/api/v1/my-assets/devices');

CREATE VIEW data.remote_role_candidates WITH (security_barrier=true) AS
WITH actor_features AS MATERIALIZED (
  SELECT DISTINCT f.role_id,f.feature_key FROM data.principal_role_features f
  WHERE f.tenant_id=data.session_tenant() AND f.user_id=nullif(current_setting('adms.actor_id',true),'')
), role_apis AS MATERIALIZED (
  SELECT DISTINCT f.role_id,l.api_code FROM actor_features f JOIN data.iam_feature_api_links l USING(feature_key)
  JOIN data.iam_role_effective_api_grants a ON (a.role_id,a.api_code)=(f.role_id,l.api_code)
  JOIN data.principal_effective_apis enabled ON enabled.api_code=l.api_code
    AND enabled.user_id=nullif(current_setting('adms.actor_id',true),'')
  WHERE l.api_code LIKE '%:/api/v1/remote/%'
), assigned AS (
  SELECT d.tenant_id,d.id,d.name,d.group_name,d.protocol,d.department_id,g.native,g.direct, CASE
    WHEN d.platform_name IS NULL AND d.type IN ('server','router','switch','camera','sensor','gateway','terminal','other') THEN d.type
    WHEN p.name='Gateway' AND p.defaults->>'systemType'='linux' THEN 'gateway'
    WHEN p.defaults->>'systemType' IN ('windows','linux','unix') THEN 'server'
    WHEN p.defaults->>'systemType'='other' THEN 'other'
  END AS asset_class, p.defaults->>'systemType' AS system_type
  FROM data.device_scope_candidates g JOIN data.devices d ON (d.tenant_id,d.id)=(g.tenant_id,g.device_id)
  LEFT JOIN data.device_platforms p ON (p.tenant_id,p.name)=(d.tenant_id,d.platform_name)
  WHERE g.tenant_id=data.session_tenant() AND g.action='connect'
)
SELECT d.tenant_id,d.id,d.name,d.group_name,m.protocol,m.position,category.role_id,
  EXISTS (SELECT FROM role_apis a WHERE a.role_id=category.role_id AND a.api_code='POST:/api/v1/remote/sessions') AS can_connect,
  EXISTS (SELECT FROM role_apis a WHERE a.role_id=category.role_id AND a.api_code='POST:/api/v1/remote/sessions/{sessionId}/files') AS can_files,
  NOT EXISTS (SELECT FROM (VALUES ('POST:/api/v1/remote/database-tabs'),('POST:/api/v1/remote/database-tabs/{tab}')) req(code)
    WHERE NOT EXISTS (SELECT FROM role_apis a WHERE a.role_id=category.role_id AND a.api_code=req.code)) AS can_database,(d.native AND (d.direct OR EXISTS (SELECT FROM data.scoped_role_departments s
        WHERE s.role_id=category.role_id AND s.id=d.department_id AND s.active))) AS native
FROM assigned d
JOIN LATERAL (
  SELECT dm.protocol,dm.position FROM data.device_methods dm WHERE (dm.tenant_id,dm.device_id)=(d.tenant_id,d.id)
  UNION ALL SELECT d.protocol,0 WHERE NOT EXISTS (
    SELECT FROM data.device_methods dm WHERE (dm.tenant_id,dm.device_id)=(d.tenant_id,d.id))
) m ON true
JOIN actor_features category ON category.feature_key='feature.remote-connection.device-type.'||
    CASE WHEN d.system_type LIKE 'db:%' AND m.protocol LIKE 'db:%' THEN 'server' ELSE d.asset_class END
JOIN actor_features proto ON proto.role_id=category.role_id AND proto.feature_key='feature.remote-connection.protocol.'||
    CASE WHEN m.protocol LIKE 'db:%' THEN 'database' ELSE m.protocol END
JOIN role_apis directory ON directory.role_id=category.role_id AND directory.api_code='GET:/api/v1/remote/directory'
WHERE EXISTS (SELECT FROM actor_features f WHERE f.feature_key='asset.credential.use')
  OR (NOT EXISTS (SELECT FROM data.devices primary_device WHERE (primary_device.tenant_id,primary_device.id)=(d.tenant_id,d.id)
        AND primary_device.credential_id IS NOT NULL)
      AND NOT EXISTS (SELECT FROM data.device_accounts a WHERE (a.tenant_id,a.device_id)=(d.tenant_id,d.id)));

CREATE OR REPLACE VIEW data.remote_role_methods WITH (security_invoker=true,security_barrier=true) AS
SELECT tenant_id,id,name,group_name,protocol,position,role_id,can_connect,can_files,can_database
FROM data.remote_role_candidates WHERE native;

-- 同一行锁协调监控、设备编辑和批量归档；锁定目标后再次读取当前授权快照。
CREATE FUNCTION data.lock_device_action(p_device text,p_api text,p_action text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('assets:device:'||p_device,0));
    PERFORM FROM data.devices WHERE tenant_id=data.session_tenant() AND id=p_device FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    RETURN EXISTS (SELECT FROM data.current_device_scope s
        WHERE s.tenant_id=data.session_tenant() AND s.device_id=p_device AND s.action=p_action)
      AND EXISTS (SELECT FROM data.principal_effective_apis p
        WHERE p.user_id=nullif(current_setting('adms.actor_id',true),'') AND p.api_code=p_api);
END $$;
REVOKE ALL ON FUNCTION data.lock_device_action(text,text,text) FROM PUBLIC;

-- 只允许发布者在有效部门范围内修改租户规则，拒绝规则的撤销权仅属于本租户 owner。
CREATE FUNCTION api.change_asset_access_rule(p_kind text,p_target text,p_user text,p_action text,p_effect text,p_remove boolean,p_reason text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),'');
    department text; recipient_department text; allowed boolean; endpoint text;
BEGIN
    IF num_nonnulls(p_kind,p_target,p_user,p_action,p_effect,p_remove,p_reason)<>7
       OR p_kind NOT IN ('device','group','department') OR length(p_target) NOT BETWEEN 1 AND 128
       OR length(p_user) NOT BETWEEN 1 AND 64 OR p_action NOT IN ('read','connect','manage')
       OR p_effect NOT IN ('allow','deny') OR (p_effect='allow' AND (p_kind='department' OR p_action='manage'))
       OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    endpoint:='PUT:/api/v1/my-assets/'||CASE p_effect WHEN 'allow' THEN 'grants' ELSE 'denials' END;
    PERFORM FROM data.tenants WHERE id=realm AND enabled AND NOT is_system FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS(SELECT FROM data.principal_effective_apis WHERE user_id=actor AND api_code=endpoint) THEN
        RAISE insufficient_privilege; END IF;
    SELECT m.group_id INTO recipient_department FROM data.iam_user_group_members m
      JOIN data.iam_users u ON (u.tenant_id,u.id)=(m.tenant_id,m.user_id)
      WHERE (m.tenant_id,m.user_id)=(realm,p_user) AND m.primary_group AND (p_remove OR u.status);
    IF recipient_department IS NULL THEN RAISE no_data_found; END IF;
    CASE p_kind
      WHEN 'device' THEN SELECT d.department_id INTO department FROM data.devices d
          WHERE (d.tenant_id,d.id)=(realm,p_target) AND d.ownership_state='OWNED' FOR UPDATE;
      WHEN 'group' THEN SELECT g.department_id INTO department FROM data.device_groups g
          WHERE (g.tenant_id,g.group_id)=(realm,p_target) FOR UPDATE;
      ELSE department:=p_target;
    END CASE;
    PERFORM data.check_member_scope_assignment(department,'SELF');
    PERFORM data.check_member_scope_assignment(recipient_department,'SELF');
    SELECT EXISTS (SELECT FROM data.principal_role_features f JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
         JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,endpoint)
         JOIN data.iam_role_effective_api_grants a ON (a.role_id,a.api_code)=(r.id,endpoint)
         WHERE f.user_id=actor AND f.tenant_id=realm AND
            (r.tenant_role_key='tenant.owner' OR (NOT(p_remove AND p_effect='deny') AND
             r.tenant_role_key IN ('tenant.admin','dept.manager')))) INTO allowed;
    IF NOT allowed THEN RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.ownership_reason',btrim(p_reason),true);
    IF p_remove THEN
        DELETE FROM data.device_access_rules r WHERE (r.tenant_id,r.user_id,r.action,r.effect)=(realm,p_user,p_action,p_effect)
          AND CASE p_kind WHEN 'device' THEN r.device_id=p_target WHEN 'group' THEN r.group_id=p_target ELSE r.department_id=p_target END;
    ELSE
        INSERT INTO data.device_access_rules(tenant_id,user_id,device_id,group_id,department_id,action,effect)
        VALUES(realm,p_user,CASE WHEN p_kind='device' THEN p_target END,CASE WHEN p_kind='group' THEN p_target END,
               CASE WHEN p_kind='department' THEN p_target END,p_action,p_effect) ON CONFLICT DO NOTHING;
    END IF;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION api.change_asset_access_rule(text,text,text,text,text,boolean,text) FROM PUBLIC;

-- 仅从已认证请求上下文取租户和操作者。读写均要求同一个有效系统角色提供功能点和接口。
CREATE FUNCTION data.require_self_grant_policy_access(endpoint text) RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),'');
BEGIN
    IF current_setting('adms.platform_scope',true)='true' OR NOT EXISTS (
        SELECT FROM data.principal_role_features f
        JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
        JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id,b.role_id)=(realm,actor,r.id)
        JOIN data.iam_role_effective_api_grants a ON (a.role_id,a.api_code)=(r.id,endpoint)
        JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,endpoint)
        WHERE (f.tenant_id,f.user_id,f.feature_key)=(realm,actor,'asset.self-grants.configure')
          AND r.tenant_role_key IN ('tenant.owner','tenant.admin')
          AND data.asset_department_active(realm,b.group_id)
          AND data.asset_department_active(realm,data.asset_user_department(realm,actor))
          AND EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=actor AND api_code=endpoint)
    ) THEN RAISE insufficient_privilege; END IF;
END $$;
REVOKE ALL ON FUNCTION data.require_self_grant_policy_access(text) FROM PUBLIC;

CREATE FUNCTION api.read_self_grant_policy() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM data.require_self_grant_policy_access('GET:/api/v1/my-assets/self-grant-policy');
    RETURN (SELECT self_grants_enabled FROM data.tenants WHERE id=data.session_tenant());
END $$;

CREATE FUNCTION api.set_self_grant_policy(p_expected boolean,p_enabled boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); previous boolean;
BEGIN
    IF p_expected IS NULL OR p_enabled IS NULL THEN RAISE invalid_parameter_value; END IF;
    SELECT t.self_grants_enabled INTO previous FROM data.tenants t WHERE t.id=realm AND t.enabled AND NOT t.is_system FOR UPDATE;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
    PERFORM data.require_self_grant_policy_access('PUT:/api/v1/my-assets/self-grant-policy');
    IF previous<>p_expected THEN RAISE serialization_failure; END IF;
    IF previous=p_enabled THEN RETURN previous; END IF;
    UPDATE data.tenants SET self_grants_enabled=p_enabled WHERE id=realm;
    PERFORM audit.append_command_audit('asset.self_grants.changed','tenant',realm::text,
        jsonb_build_object('previous',previous,'enabled',p_enabled),(extract(epoch FROM statement_timestamp())*1000)::bigint);
    RETURN p_enabled;
END $$;
REVOKE ALL ON FUNCTION api.read_self_grant_policy(),api.set_self_grant_policy(boolean,boolean) FROM PUBLIC;

CREATE FUNCTION api.revoke_device_creator_grant(p_device text,p_reason text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),'');
    endpoint constant text:='POST:/api/v1/my-assets/devices/{id}/creator-grant/revoke';
BEGIN
    IF p_device IS NULL OR length(p_device) NOT BETWEEN 1 AND 64 OR p_reason IS NULL
       OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
    IF NOT data.lock_device_action(p_device,endpoint,'manage') THEN RAISE insufficient_privilege; END IF;
    IF NOT EXISTS (SELECT FROM data.devices WHERE (tenant_id,id,owner_id)=(realm,p_device,actor))
       AND NOT EXISTS (SELECT FROM data.principal_role_features f JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
           WHERE f.user_id=actor AND f.tenant_id=realm AND r.tenant_role_key IN ('tenant.owner','tenant.admin')) THEN
        RAISE insufficient_privilege; END IF;
    PERFORM set_config('adms.ownership_reason',btrim(p_reason),true);
    UPDATE data.asset_creator_grants SET revoked_at=clock_timestamp()
    WHERE (tenant_id,device_id)=(realm,p_device) AND revoked_at IS NULL;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION api.revoke_device_creator_grant(text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.lock_assigned_device_edit(p_id text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT data.lock_device_action(p_id,'PUT:/api/v1/my-assets/devices/{id}','manage')
$$;
CREATE OR REPLACE FUNCTION api.lock_assigned_device_monitoring(p_id text,p_write boolean) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT data.lock_device_action(p_id,
        (CASE WHEN p_write THEN 'PUT' ELSE 'GET' END)||':/api/v1/my-assets/devices/{id}/monitoring',
        CASE WHEN p_write THEN 'manage' ELSE 'read' END)
$$;

CREATE OR REPLACE VIEW data.device_batch_authority WITH (security_barrier=true,security_invoker=true) AS
 SELECT r.tenant_role_key IN ('tenant.owner','tenant.admin','dept.manager','tenant.member') AS may_delete
 FROM data.principal_role_features f
 JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
 JOIN data.iam_role_effective_api_grants a ON a.role_id=f.role_id
 JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,a.api_code)
 WHERE f.tenant_id=data.session_tenant() AND f.user_id=nullif(current_setting('adms.actor_id',true),'')
   AND f.feature_key='feature.my-assets.device-management.manage' AND a.api_code='POST:/api/v1/my-assets/devices/batch';

CREATE OR REPLACE FUNCTION api.batch_assigned_devices(p_ids text[],p_action text,p_group text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE target text; realm uuid:=data.session_tenant();
BEGIN
 IF p_ids IS NULL OR cardinality(p_ids) NOT BETWEEN 1 AND 500 OR array_ndims(p_ids)<>1
    OR (SELECT count(DISTINCT id) FROM unnest(p_ids) id)<>cardinality(p_ids)
    OR p_action IS NULL OR p_action NOT IN ('group','delete')
    OR (p_action='delete' AND p_group IS NOT NULL) OR (p_action='group' AND coalesce(length(btrim(p_group)),0) NOT BETWEEN 1 AND 128)
 THEN RAISE EXCEPTION 'invalid batch' USING ERRCODE='22023'; END IF;
 IF NOT EXISTS(SELECT FROM data.device_batch_authority WHERE p_action='group' OR may_delete) THEN
    RAISE EXCEPTION 'batch forbidden' USING ERRCODE='42501'; END IF;
 IF p_action='group' AND p_group<>'DEFAULT' AND NOT EXISTS(SELECT FROM data.device_groups WHERE tenant_id=realm AND (name=p_group OR group_id=p_group) FOR KEY SHARE) THEN
    RAISE EXCEPTION 'group unavailable' USING ERRCODE='23503'; END IF;
 FOR target IN SELECT id FROM unnest(p_ids) id ORDER BY id LOOP
    IF NOT data.lock_device_action(target,'POST:/api/v1/my-assets/devices/batch','manage') THEN
       RAISE EXCEPTION 'device unavailable' USING ERRCODE='P0002'; END IF;
    IF p_action='group' THEN UPDATE data.devices SET group_name=p_group WHERE tenant_id=realm AND id=target;
    ELSE UPDATE data.devices SET ownership_state='ARCHIVED' WHERE tenant_id=realm AND id=target; END IF;
 END LOOP;
 RETURN cardinality(p_ids);
END; $$;

ALTER POLICY alert_device_reader ON data.alerts USING (
  (nullif(current_setting('adms.actor_id',true),'') IS NULL AND current_user=(
    SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='data.alerts'::regclass))
  OR (EXISTS (SELECT FROM data.current_device_scope s
              WHERE (s.tenant_id,s.device_id)=(alerts.tenant_id,alerts.device_id) AND s.action='read')
      AND EXISTS (SELECT FROM data.principal_effective_apis a WHERE a.user_id=nullif(current_setting('adms.actor_id',true),'')
         AND a.api_code IN ('GET:/api/v1/alerts/records','GET:/api/v1/alerts/live/bootstrap','GET:/api/v1/alerts/{id}')))
);

CREATE OR REPLACE VIEW data.actor_recordings WITH (security_invoker=true,security_barrier=true) AS
SELECT r.tenant_id,r.recording_id,r.user_id,r.session_id,r.device_id,r.protocol,r.state,
       r.created_at,r.started_at,r.finished_at,r.failure_reason
FROM data.remote_recordings r
JOIN data.current_device_scope s ON (s.tenant_id,s.device_id)=(r.tenant_id,r.device_id) AND s.action='read'
WHERE r.user_id=nullif(current_setting('adms.actor_id',true),'')
  AND NOT EXISTS (SELECT FROM data.recording_tombstones t WHERE (t.tenant_id,t.recording_id)=(r.tenant_id,r.recording_id));

CREATE OR REPLACE FUNCTION api.lock_owned_recording_management(p_recording text,p_owner text,p_hold boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE device text;
BEGIN
    IF p_owner IS DISTINCT FROM nullif(current_setting('adms.actor_id',true),'') THEN RETURN false; END IF;
    SELECT r.device_id INTO device FROM data.remote_recordings r
      WHERE (r.tenant_id,r.recording_id,r.user_id)=(data.session_tenant(),p_recording,p_owner) FOR SHARE;
    RETURN FOUND AND data.lock_device_action(device,CASE WHEN p_hold THEN 'POST:/api/v1/remote/recordings/{recordingId}/hold'
             ELSE 'DELETE:/api/v1/remote/recordings/{recordingId}' END,'manage');
END $$;

-- 播放票据的签发和使用均重新检查来源租户、原录像所有者及其当前读权限。
CREATE OR REPLACE FUNCTION api.create_recording_playback_token(
  p_token_id text,p_token_hash text,p_main_session_id text,p_user_id text,p_recording_id text,p_expires_at bigint,p_created_at bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  IF NOT audit.is_safe_token(p_token_id,128) OR p_token_hash IS NULL OR octet_length(p_token_hash) NOT BETWEEN 1 AND 255
     OR NOT data.is_main_session_hash(p_main_session_id) OR NOT audit.is_safe_token(p_user_id,64)
     OR NOT audit.is_safe_token(p_recording_id,128) OR p_created_at IS NULL OR p_created_at<0
     OR p_expires_at IS NULL OR p_expires_at<=p_created_at THEN RAISE invalid_parameter_value; END IF;
  IF NOT EXISTS (SELECT FROM data.actor_recordings r JOIN data.principal_effective_apis a ON a.user_id=r.user_id
       WHERE r.recording_id=p_recording_id AND r.user_id=p_user_id
         AND a.api_code='POST:/api/v1/remote/recordings/{recordingId}/playback') THEN RAISE insufficient_privilege; END IF;
  INSERT INTO data.recording_playback_tokens(token_id,token_hash,main_session_id,user_id,recording_id,expires_at,created_at)
    VALUES(p_token_id,p_token_hash,p_main_session_id,p_user_id,p_recording_id,p_expires_at,p_created_at);
END $$;

CREATE OR REPLACE FUNCTION api.recordings_v2_authorize_playback(
  p_recording text,p_hash text,p_session text,p_user text,p_now bigint,p_max bigint,p_idle bigint
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  IF p_now IS NULL OR p_now<0 OR p_max IS NULL OR p_max NOT BETWEEN 60000 AND 86400000
    OR p_idle IS NULL OR p_idle NOT BETWEEN 1000 AND 3600000 THEN RETURN false; END IF;
  UPDATE data.recording_playback_tokens token SET expires_at=least(token.created_at+p_max,greatest(token.expires_at,p_now+p_idle))
    FROM data.actor_recordings r JOIN data.principal_effective_apis a ON a.user_id=r.user_id
    WHERE (token.tenant_id,token.recording_id,token.user_id)=(r.tenant_id,r.recording_id,r.user_id)
      AND (token.recording_id,token.user_id,token.token_hash,token.main_session_id)=(p_recording,p_user,p_hash,p_session)
      AND token.expires_at>p_now AND token.created_at+p_max>p_now
      AND a.api_code='POST:/api/v1/remote/recordings/{recordingId}/playback';
  RETURN FOUND;
END $$;

CREATE OR REPLACE FUNCTION data.has_diagnosis_grant(p_endpoint text,p_device text) RETURNS boolean LANGUAGE sql SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
        JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id)=(u.tenant_id,u.id)
        JOIN data.iam_roles r ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id) AND r.status
        JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id) AND g.status
        JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
        JOIN data.iam_role_feature_grants f ON f.role_id=r.id AND f.feature_key=CASE p_endpoint
            WHEN 'POST:/api/v1/user-center/device-diagnoses' THEN 'feature.system.diagnostics.approve'
            WHEN 'GET:/api/v1/user-center/device-diagnoses/{id}/status' THEN 'feature.system.diagnostics.read' END
        JOIN data.tenant_package_features pf ON (pf.package_id,pf.feature_key)=(t.package_id,f.feature_key)
        JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,p_endpoint)
        JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(r.id,l.api_code)
        WHERE u.tenant_id=data.session_tenant() AND u.id=current_setting('adms.actor_id',true) AND u.status AND NOT u.bootstrap_admin
        AND EXISTS (SELECT FROM data.principal_effective_apis p WHERE p.user_id=u.id AND p.api_code=p_endpoint)
        AND CASE WHEN f.feature_key='feature.system.diagnostics.read' THEN p_device IS NULL ELSE EXISTS (
            SELECT FROM data.devices d JOIN data.current_device_scope s ON (s.tenant_id,s.device_id)=(d.tenant_id,d.id) AND s.action='manage'
            JOIN data.iam_role_feature_grants gf ON gf.role_id=r.id AND gf.feature_key='feature.my-assets.device-management.manage'
            JOIN data.tenant_package_features mf ON (mf.package_id,mf.feature_key)=(t.package_id,gf.feature_key)
            JOIN data.iam_feature_api_links ml ON ml.feature_key=gf.feature_key AND ml.api_code='GET:/api/v1/my-assets/devices/{id}/monitoring'
            JOIN data.iam_role_effective_api_grants me ON (me.role_id,me.api_code)=(r.id,ml.api_code)
            WHERE d.id=p_device AND d.tenant_id=u.tenant_id AND EXISTS (SELECT FROM data.principal_effective_apis p WHERE p.user_id=u.id AND p.api_code=ml.api_code) FOR SHARE OF d,gf,mf,ml,me
        ) END FOR SHARE OF u,t,b,r,g,m,f,pf,l,e);
$$;
