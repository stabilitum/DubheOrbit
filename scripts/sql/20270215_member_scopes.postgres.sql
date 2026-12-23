-- 普通租户成员的范围独立于角色的功能点，邀请未指定范围时只授本人范围。
ALTER TABLE data.tenants ADD self_grants_enabled boolean NOT NULL DEFAULT false;

-- 旧租户开通流程的内置 admin 就是首任 owner，其余预置角色使用完整代码。
CREATE UNIQUE INDEX tenant_builtin_role_kind ON data.iam_roles(tenant_id,tenant_role_key)
    WHERE tenant_role_key IS NOT NULL;

-- 开通首个 owner 后，保护记录与租户同寿，不随角色删除。并发降级争用同一行。
CREATE TABLE data.tenant_owner_guards (
    tenant_id uuid PRIMARY KEY REFERENCES data.tenants(id) ON DELETE CASCADE
);
ALTER TABLE data.tenant_owner_guards ENABLE ROW LEVEL SECURITY;
CREATE FUNCTION data.register_tenant_owner_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path=pg_catalog AS $$
BEGIN
    INSERT INTO data.tenant_owner_guards(tenant_id) SELECT id FROM data.tenants
    WHERE id=NEW.tenant_id AND NOT is_system ON CONFLICT DO NOTHING;
    RETURN NULL;
END $$;
CREATE TRIGGER register_tenant_owner AFTER INSERT OR UPDATE ON data.iam_roles FOR EACH ROW
    WHEN (NEW.tenant_role_key='tenant.owner') EXECUTE FUNCTION data.register_tenant_owner_guard();

CREATE FUNCTION data.keep_tenant_owner() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path=pg_catalog AS $$
DECLARE realm uuid;
BEGIN
    IF TG_OP='INSERT' THEN realm:=NEW.tenant_id; ELSE realm:=OLD.tenant_id; END IF;
    UPDATE data.tenant_owner_guards SET tenant_id=realm WHERE tenant_id=realm;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF NOT EXISTS (
        WITH RECURSIVE active(id) AS (
            SELECT id FROM data.iam_user_groups WHERE tenant_id=realm AND parent_id IS NULL AND status AND NOT hidden
            UNION ALL SELECT g.id FROM data.iam_user_groups g JOIN active p ON p.id=g.parent_id
            WHERE g.tenant_id=realm AND g.status AND NOT g.hidden
        )
        SELECT FROM data.iam_roles r JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.role_id)=(r.tenant_id,r.id)
        JOIN data.iam_users u ON (u.tenant_id,u.id)=(b.tenant_id,b.user_id) AND u.status
        JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id)=(u.tenant_id,u.id) AND m.primary_group
        WHERE r.tenant_id=realm AND r.tenant_role_key='tenant.owner' AND r.status
          AND m.group_id IN (SELECT id FROM active) AND b.group_id IN (SELECT id FROM active)
    ) THEN RAISE EXCEPTION '租户须保留一名有效的所有者' USING ERRCODE='23514'; END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.register_tenant_owner_guard(),data.keep_tenant_owner() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER tenant_owner_provision AFTER INSERT ON data.tenant_owner_guards
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data.keep_tenant_owner();
CREATE CONSTRAINT TRIGGER tenant_owner_role AFTER UPDATE OR DELETE ON data.iam_roles
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.tenant_role_key='tenant.owner') EXECUTE FUNCTION data.keep_tenant_owner();
CREATE CONSTRAINT TRIGGER tenant_owner_user AFTER UPDATE OF status OR DELETE ON data.iam_users
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.status) EXECUTE FUNCTION data.keep_tenant_owner();
CREATE CONSTRAINT TRIGGER tenant_owner_department AFTER UPDATE OF status,hidden,parent_id OR DELETE ON data.iam_user_groups
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data.keep_tenant_owner();
CREATE CONSTRAINT TRIGGER tenant_owner_binding AFTER UPDATE OR DELETE ON data.iam_user_role_bindings
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data.keep_tenant_owner();
CREATE CONSTRAINT TRIGGER tenant_owner_membership AFTER UPDATE OR DELETE ON data.iam_user_group_members
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data.keep_tenant_owner();

-- 部门移动、停用及重新启用都使整个子树的旧授权快照失效。
CREATE FUNCTION data.advance_department_version() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    WITH RECURSIVE affected(id) AS (
        SELECT NEW.id
        UNION
        SELECT g.id FROM data.iam_user_groups g JOIN affected a ON g.parent_id=a.id
        WHERE g.tenant_id=NEW.tenant_id
    )
    UPDATE data.iam_user_groups SET dept_version=dept_version+1
    WHERE tenant_id=NEW.tenant_id AND id IN (SELECT id FROM affected);
    RETURN NULL;
END $$;
CREATE TRIGGER advance_department_version AFTER UPDATE OF parent_id,status,hidden,allow_member_bind ON data.iam_user_groups
    FOR EACH ROW WHEN ((OLD.parent_id,OLD.status,OLD.hidden,OLD.allow_member_bind) IS DISTINCT FROM
                        (NEW.parent_id,NEW.status,NEW.hidden,NEW.allow_member_bind))
    EXECUTE FUNCTION data.advance_department_version();
REVOKE ALL ON FUNCTION data.advance_department_version() FROM PUBLIC;

CREATE FUNCTION data.snapshot_invitation_issuer() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    SELECT u.authz_version,g.dept_version,t.session_epoch
      INTO STRICT NEW.issuer_authz_version,NEW.department_version,NEW.tenant_epoch
    FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
    JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(u.tenant_id,NEW.target_group_id)
    WHERE (u.tenant_id,u.id)=(NEW.tenant_id,NEW.created_by_user_id) AND u.status AND g.status AND NOT g.hidden
    FOR SHARE OF t,u,g;
    RETURN NEW;
END $$;
CREATE TRIGGER snapshot_invitation_issuer BEFORE INSERT ON data.iam_invitation_codes
    FOR EACH ROW EXECUTE FUNCTION data.snapshot_invitation_issuer();
REVOKE ALL ON FUNCTION data.snapshot_invitation_issuer() FROM PUBLIC;

-- 角色候选与发行端共用委派规则。正常返回前恢复操作者，异常由子事务回滚临时身份。
CREATE FUNCTION data.invitation_still_delegable(invitation text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE code data.iam_invitation_codes%ROWTYPE;
    previous_actor text:=current_setting('adms.actor_id',true); delegable boolean;
BEGIN
    SELECT i.* INTO code FROM data.iam_invitation_codes i
    JOIN data.iam_users u ON (u.tenant_id,u.id)=(i.tenant_id,i.created_by_user_id)
    JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(i.tenant_id,i.target_group_id)
    JOIN data.tenants t ON t.id=i.tenant_id
    WHERE i.id=invitation AND i.tenant_id=data.session_tenant() AND t.enabled AND u.status
      AND g.status AND NOT g.hidden AND g.allow_member_bind AND i.issuer_authz_version=u.authz_version
      AND i.department_version=g.dept_version AND i.tenant_epoch=t.session_epoch
    FOR SHARE OF t,u,g;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM set_config('adms.actor_id',code.created_by_user_id,true);
    PERFORM data.check_member_scope_assignment(code.target_group_id,code.default_scope);
    -- 核销已签发的邀请码仍须具备邀请功能和当前的账号创建权。
    delegable:=EXISTS (SELECT FROM data.principal_role_features
        WHERE (tenant_id,user_id,feature_key)=(code.tenant_id,code.created_by_user_id,'feature.usage-management.invitation-management.create'))
      AND EXISTS (SELECT FROM data.principal_effective_apis WHERE user_id=code.created_by_user_id
        AND api_code='POST:/api/v1/usage/user-creation')
      AND NOT EXISTS (SELECT FROM data.principal_denied_apis
        WHERE (tenant_id,user_id,api_code)=(code.tenant_id,code.created_by_user_id,'POST:/api/v1/usage/invitations'))
      AND NOT EXISTS (SELECT FROM data.iam_invitation_code_roles ir
        WHERE (ir.tenant_id,ir.invitation_code_id)=(code.tenant_id,code.id)
          AND NOT EXISTS (SELECT FROM data.user_creation_roles r
            WHERE (r.tenant_id,r.group_id,r.id)=(code.tenant_id,code.target_group_id,ir.role_id)));
    PERFORM set_config('adms.actor_id',coalesce(previous_actor,''),true);
    RETURN delegable;
EXCEPTION WHEN insufficient_privilege THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION data.invitation_still_delegable(text) FROM PUBLIC;

CREATE FUNCTION data.inherit_invited_member_scope() RETURNS trigger LANGUAGE plpgsql
    SET search_path=pg_catalog AS $$
BEGIN
    SELECT i.default_scope INTO STRICT NEW.default_scope FROM data.iam_invitation_codes i
    WHERE (i.tenant_id,i.id)=(NEW.tenant_id,NEW.invitation_code_id);
    RETURN NEW;
END $$;
CREATE TRIGGER invited_member_scope BEFORE INSERT ON data.iam_users FOR EACH ROW
    WHEN (NEW.invitation_code_id IS NOT NULL) EXECUTE FUNCTION data.inherit_invited_member_scope();

-- 系统租户保留平台目录关系。普通租户的每条挂靠都必须是主部门，唯一索引仲裁并发插入。
ALTER TABLE data.iam_user_group_members ALTER primary_group SET DEFAULT true;
CREATE UNIQUE INDEX one_primary_department_per_member ON data.iam_user_group_members(tenant_id,user_id)
    WHERE primary_group;
CREATE FUNCTION data.check_member_department_kind() RETURNS trigger LANGUAGE plpgsql
    SET search_path=pg_catalog AS $$
BEGIN
    IF NOT NEW.primary_group AND NOT EXISTS (SELECT FROM data.tenants WHERE id=NEW.tenant_id AND is_system) THEN
        RAISE EXCEPTION '租户成员只能挂靠一个主部门' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER member_department_kind BEFORE INSERT OR UPDATE ON data.iam_user_group_members
    FOR EACH ROW EXECUTE FUNCTION data.check_member_department_kind();

-- 用户可先创建再挂靠或在事务中调岗；提交时仍存在的普通租户账号必须有主部门。
CREATE FUNCTION data.require_member_department() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path=pg_catalog AS $$
DECLARE realm uuid; member_id text;
BEGIN
    IF TG_TABLE_NAME='iam_users' THEN realm:=NEW.tenant_id; member_id:=NEW.id;
    ELSE realm:=OLD.tenant_id; member_id:=OLD.user_id; END IF;
    IF EXISTS (SELECT FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id
               WHERE (u.tenant_id,u.id)=(realm,member_id) AND NOT t.is_system)
       AND NOT EXISTS (SELECT FROM data.iam_user_group_members m
                       WHERE (m.tenant_id,m.user_id)=(realm,member_id) AND m.primary_group) THEN
        RAISE EXCEPTION '租户成员缺少主部门' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.require_member_department() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER member_requires_department AFTER INSERT ON data.iam_users
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data.require_member_department();
CREATE CONSTRAINT TRIGGER removed_member_department AFTER UPDATE OR DELETE ON data.iam_user_group_members
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data.require_member_department();

CREATE VIEW data.member_effective_scopes WITH (security_invoker=true,security_barrier=true) AS
SELECT u.tenant_id,u.id AS user_id,m.group_id,CASE WHEN EXISTS (
    SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
    JOIN data.iam_user_groups d ON (d.tenant_id,d.id)=(b.tenant_id,b.group_id) AND d.status AND NOT d.hidden
    WHERE (b.tenant_id,b.user_id)=(u.tenant_id,u.id) AND r.status
      AND r.tenant_role_key IN ('tenant.owner','tenant.admin','tenant.auditor')
) THEN 'ALL' WHEN EXISTS(SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
    WHERE (b.tenant_id,b.user_id,b.group_id)=(u.tenant_id,u.id,m.group_id) AND r.status AND r.tenant_role_key='dept.manager')
    THEN 'DEPT_SUBTREE' ELSE 'SELF' END AS effective_scope
FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled AND NOT t.is_system
JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id)=(u.tenant_id,u.id) AND m.primary_group
WHERE u.tenant_id=data.session_tenant() AND u.id=nullif(current_setting('adms.actor_id',true),'') AND u.status;

-- 创建账号及邀请共用此上限。目标部门与授权人一并限定在当前租户的有效部门树。
CREATE VIEW data.asset_creation_departments WITH (security_invoker=true,security_barrier=true) AS
WITH RECURSIVE tree AS (
    SELECT g.tenant_id,g.id,g.name,ARRAY[g.id::text] AS path FROM data.iam_user_groups g
    WHERE g.tenant_id=data.session_tenant() AND g.parent_id IS NULL AND g.status AND NOT g.hidden
    UNION ALL
    SELECT g.tenant_id,g.id,g.name,p.path||g.id::text FROM tree p JOIN data.iam_user_groups g
      ON (g.tenant_id,g.parent_id)=(p.tenant_id,p.id) WHERE g.status AND NOT g.hidden
)
SELECT t.tenant_id,t.id,t.name,t.id=a.group_id AS home,t.path FROM tree t
JOIN data.member_effective_scopes a USING(tenant_id)
WHERE EXISTS (SELECT FROM tree WHERE id=a.group_id)
  AND (a.effective_scope='ALL' OR t.id=a.group_id OR a.effective_scope='DEPT_SUBTREE' AND a.group_id=ANY(t.path));

CREATE VIEW data.asset_owner_options WITH (security_invoker=true,security_barrier=true) AS
WITH RECURSIVE eligible(tenant_id,department_id,id) AS (
    SELECT tenant_id,id,id FROM data.asset_creation_departments
    UNION ALL
    SELECT g.tenant_id,p.department_id,g.id FROM eligible p JOIN data.iam_user_groups g
      ON (g.tenant_id,g.parent_id)=(p.tenant_id,p.id) WHERE g.status AND NOT g.hidden
)
SELECT u.id,u.username,array_agg(e.department_id::text ORDER BY e.department_id) AS departments
FROM eligible e JOIN data.iam_user_group_members m ON (m.tenant_id,m.group_id)=(e.tenant_id,e.id) AND m.primary_group
JOIN data.iam_users u ON (u.tenant_id,u.id)=(m.tenant_id,m.user_id) AND u.status GROUP BY u.id,u.username;

CREATE FUNCTION data.check_member_scope_assignment(target text, requested text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF requested IS NULL OR requested NOT IN ('SELF','DEPT','DEPT_SUBTREE') THEN
        RAISE invalid_parameter_value;
    END IF;
    IF NOT EXISTS (
        WITH RECURSIVE active(id,below_home) AS (
            SELECT g.id,g.id=a.group_id FROM data.iam_user_groups g JOIN data.member_effective_scopes a USING(tenant_id)
            WHERE g.parent_id IS NULL AND g.status AND NOT g.hidden
            UNION ALL
            SELECT g.id,p.below_home OR g.id=a.group_id FROM active p
            JOIN data.iam_user_groups g ON g.parent_id=p.id
            JOIN data.member_effective_scopes a USING(tenant_id)
            WHERE g.status AND NOT g.hidden
        )
        SELECT FROM data.member_effective_scopes a JOIN active home ON home.id=a.group_id
        JOIN active dest ON dest.id=target
        WHERE (requested='SELF' AND EXISTS (SELECT FROM data.user_creation_groups g WHERE g.id=target)) OR a.effective_scope='ALL' OR (a.effective_scope='DEPT_SUBTREE' AND dest.below_home)
           OR (a.effective_scope='DEPT' AND dest.id=home.id AND requested IN ('SELF','DEPT'))
    ) THEN RAISE insufficient_privilege; END IF;
END $$;
REVOKE ALL ON FUNCTION data.check_member_scope_assignment(text,text) FROM PUBLIC;

CREATE OR REPLACE VIEW data.principal_role_features WITH (security_invoker=true) AS
SELECT b.user_id,b.role_id,u.tenant_id,g.feature_key
FROM data.iam_user_role_bindings b
JOIN data.iam_users u ON u.id=b.user_id AND u.identity_scope=b.identity_scope AND u.status
JOIN data.iam_roles r ON r.id=b.role_id AND r.identity_scope=b.identity_scope AND r.status
JOIN data.iam_user_groups d ON d.id=b.group_id AND d.identity_scope=b.identity_scope AND d.status
JOIN data.iam_role_feature_grants g ON g.role_id=r.id
JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
LEFT JOIN data.tenant_package_features pf ON pf.package_id=t.package_id AND pf.feature_key=g.feature_key
WHERE ((b.role_id='role-super-admin' AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=u.id))
       OR pf.feature_key IS NOT NULL)
  AND (g.feature_key<>'tenant.session.supervise' OR (NOT t.is_system AND r.tenant_role_key='tenant.auditor'))
  AND (g.feature_key<>'asset.cross.review' OR (NOT t.is_system AND r.tenant_role_key='tenant.owner'))
  AND (g.feature_key<>'asset.self-grants.configure' OR (NOT t.is_system AND r.tenant_role_key IN ('tenant.owner','tenant.admin')))
  AND (g.feature_key<>'asset.device.import' OR (NOT t.is_system AND r.tenant_role_key IN ('tenant.owner','tenant.admin')))
  AND (g.feature_key NOT LIKE 'feature.my-assets.credential-management.%' OR EXISTS (
      SELECT FROM data.iam_user_role_bindings cb JOIN data.iam_roles cr
        ON (cr.tenant_id,cr.id)=(cb.tenant_id,cb.role_id) AND cr.status
      JOIN data.iam_user_groups cg ON (cg.tenant_id,cg.id)=(cb.tenant_id,cb.group_id) AND cg.status AND NOT cg.hidden
      WHERE (cb.tenant_id,cb.user_id)=(u.tenant_id,u.id) AND NOT t.is_system AND
        (cr.tenant_role_key IN ('tenant.owner','tenant.admin','dept.manager') OR
         (cr.tenant_role_key='tenant.auditor' AND g.feature_key='feature.my-assets.credential-management.view'))))
  AND (g.feature_key NOT IN ('feature.system.customer-operations.view','feature.system.customer-operations.followup',
      'feature.system.customer-operations.transfer','feature.system.customer-operations.propose-code',
      'feature.system.customer-operations.package','feature.system.customer-operations.emergency','feature.system.customer-operations.device-create') OR t.is_system)
  AND (g.feature_key NOT IN ('feature.system.audit-log.view','feature.remote-connection.recording.audit')
       OR NOT EXISTS (
           SELECT FROM data.iam_user_role_bindings op JOIN data.iam_roles manager
             ON (manager.tenant_id,manager.id)=(op.tenant_id,op.role_id) AND manager.status
           WHERE (op.tenant_id,op.user_id)=(u.tenant_id,u.id)
             AND (manager.tenant_role_key IN ('tenant.admin','dept.manager','tenant.member')
                  OR (t.is_system AND manager.id<>'role-super-admin' AND EXISTS (
                      SELECT FROM data.iam_role_feature_grants operator_feature
                      WHERE operator_feature.role_id=manager.id AND operator_feature.feature_key LIKE 'feature.system.customer-operations.%'
                  )))
       ));

-- 任一有效绑定的显式接口拒绝覆盖其他角色提供的功能。失效角色的拒绝随绑定失效。
CREATE VIEW data.principal_denied_apis WITH (security_invoker=true,security_barrier=true) AS
SELECT DISTINCT b.tenant_id,b.user_id,o.api_code
FROM data.iam_user_role_bindings b
JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id) AND r.status
JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id) AND g.status
JOIN data.iam_role_api_overrides o ON o.role_id=r.id AND o.override_mode='deny';

CREATE OR REPLACE VIEW data.principal_effective_apis WITH (security_invoker=true) AS
SELECT DISTINCT f.user_id,e.api_code FROM data.principal_role_features f
JOIN data.iam_role_effective_api_grants e ON e.role_id=f.role_id
WHERE ((f.role_id='role-super-admin' AND EXISTS (SELECT FROM data.platform_administrators pa WHERE pa.id=f.user_id))
       OR EXISTS (SELECT FROM data.iam_feature_api_links l WHERE (l.feature_key,l.api_code)=(f.feature_key,e.api_code)))
  AND NOT EXISTS (SELECT FROM data.principal_denied_apis deny
                  WHERE (deny.tenant_id,deny.user_id,deny.api_code)=(f.tenant_id,f.user_id,e.api_code));

-- 权限计算全程携带来源角色，防止把一个角色的功能套到另一个角色的范围上。
CREATE VIEW data.scoped_role_departments WITH (security_barrier=true,security_invoker=true) AS
WITH RECURSIVE tree AS (
    SELECT g.tenant_id,g.id,g.status AS active,ARRAY[g.id::text] AS ancestors
    FROM data.iam_user_groups g WHERE g.tenant_id=data.session_tenant() AND g.parent_id IS NULL AND NOT g.hidden
    UNION ALL
    SELECT g.tenant_id,g.id,p.active AND g.status,p.ancestors||g.id::text
    FROM tree p JOIN data.iam_user_groups g ON (g.tenant_id,g.parent_id)=(p.tenant_id,p.id) WHERE NOT g.hidden
), sources AS MATERIALIZED (
    SELECT DISTINCT b.tenant_id,b.user_id,b.role_id,
        CASE WHEN r.tenant_role_key='dept.manager' THEN b.group_id ELSE r.group_id END AS anchor,
        CASE WHEN r.tenant_role_key IN ('tenant.owner','tenant.admin','tenant.auditor') THEN 1
             WHEN r.tenant_role_key='dept.manager' THEN 2 WHEN r.tenant_role_key='tenant.member' THEN 4 ELSE r.data_scope END AS tier
    FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id) AND r.status
    JOIN data.member_effective_scopes m ON (m.tenant_id,m.user_id)=(b.tenant_id,b.user_id)
    JOIN tree home ON home.id=m.group_id AND home.active JOIN tree binding ON binding.id=b.group_id AND binding.active
)
SELECT s.tenant_id,s.user_id,s.role_id,s.tier,t.id,t.active FROM sources s JOIN tree root ON root.id=s.anchor AND root.active
JOIN tree t ON t.tenant_id=s.tenant_id AND (s.tier=1 OR s.tier=2 AND s.anchor=ANY(t.ancestors) OR s.tier=3 AND t.id=s.anchor);

CREATE OR REPLACE VIEW data.role_department_scopes WITH (security_invoker=true,security_barrier=true) AS
WITH actor AS MATERIALIZED (SELECT * FROM data.member_effective_scopes), actions AS MATERIALIZED (
    SELECT DISTINCT f.tenant_id,f.role_id,e.api_code FROM actor a JOIN data.principal_role_features f
        ON (f.tenant_id,f.user_id)=(a.tenant_id,a.user_id)
    JOIN data.iam_feature_api_links l USING (feature_key)
    JOIN data.iam_role_effective_api_grants e ON (e.role_id,e.api_code)=(f.role_id,l.api_code)
    WHERE l.api_code IN ('PATCH:/api/v1/usage/roles/{id}/features','DELETE:/api/v1/usage/roles/{id}',
        'POST:/api/v1/usage/role-creation','POST:/api/v1/usage/user-creation',
        'PATCH:/api/v1/usage/users/{id}/properties','PATCH:/api/v1/usage/users/{id}/status',
        'POST:/api/v1/usage/users/{id}/reset-password','DELETE:/api/v1/usage/users/{id}',
        'PATCH:/api/v1/usage/roles/{id}/properties','DELETE:/api/v1/usage/user-groups/{id}',
        'PATCH:/api/v1/usage/user-groups/{id}/properties','POST:/api/v1/usage/user-groups/{id}/children',
        'POST:/api/v1/usage/user-groups/{id}/move','GET:/api/v1/usage/user-groups/tree',
        'GET:/api/v1/usage/user-groups/{id}','GET:/api/v1/usage/users','GET:/api/v1/usage/users/{id}',
        'GET:/api/v1/usage/user-groups/{id}/members','GET:/api/v1/usage/roles','GET:/api/v1/usage/roles/{id}')
      AND NOT EXISTS (SELECT FROM data.principal_denied_apis deny
                      WHERE (deny.tenant_id,deny.user_id,deny.api_code)=(a.tenant_id,a.user_id,e.api_code))
)
SELECT t.tenant_id,t.id,p.api_code,p.role_id AS source_id,t.tier AS data_scope
FROM data.scoped_role_departments t JOIN actions p USING(tenant_id,role_id)
WHERE (t.active OR p.api_code LIKE 'GET:%')
  AND (t.tier<>3 OR p.api_code NOT IN ('POST:/api/v1/usage/user-groups/{id}/children','POST:/api/v1/usage/user-groups/{id}/move'));

-- 在同一授权快照中检查目标范围、功能及显式拒绝，候选列表与写入共用。
CREATE VIEW data.covered_roles WITH (security_invoker=true,security_barrier=true) AS
WITH held AS MATERIALIZED (
    SELECT d.tenant_id,d.id,d.tier,d.role_id,f.feature_key FROM data.scoped_role_departments d
    JOIN data.principal_role_features f USING(tenant_id,user_id,role_id) WHERE d.active
), rights AS MATERIALIZED (
    SELECT role_id,tenant_id,id,min(tier) AS tier FROM held GROUP BY role_id,tenant_id,id
), targets AS MATERIALIZED (
    SELECT r.*,CASE WHEN r.tenant_role_key IN ('tenant.owner','tenant.admin','tenant.auditor') THEN 1
        WHEN r.tenant_role_key='dept.manager' THEN 2 WHEN r.tenant_role_key='tenant.member' THEN 4 ELSE r.data_scope END AS tier
    FROM data.iam_roles r WHERE r.tenant_id=data.session_tenant()
)
SELECT r.tenant_id,r.id FROM targets r
WHERE EXISTS(SELECT FROM rights h WHERE h.id=r.group_id AND h.tier<=r.tier)
  AND NOT EXISTS(SELECT FROM data.iam_role_feature_grants need WHERE need.role_id=r.id AND NOT EXISTS (
      SELECT FROM held h WHERE h.id=r.group_id AND h.tier<=r.tier AND h.feature_key=need.feature_key))
  AND NOT EXISTS(SELECT FROM data.iam_role_effective_api_grants need WHERE need.role_id=r.id AND NOT EXISTS (
      SELECT FROM data.principal_effective_apis a WHERE a.user_id=current_setting('adms.actor_id',true) AND a.api_code=need.api_code));

CREATE OR REPLACE VIEW data.user_creation_roles WITH (security_invoker=true,security_barrier=true) AS
WITH RECURSIVE descendants(tenant_id,anchor,id) AS (
    SELECT tenant_id,id,id FROM data.iam_user_groups WHERE tenant_id=data.session_tenant() AND status AND NOT hidden
    UNION ALL SELECT g.tenant_id,p.anchor,g.id FROM descendants p JOIN data.iam_user_groups g
        ON (g.tenant_id,g.parent_id)=(p.tenant_id,p.id) WHERE g.status AND NOT g.hidden
), targets AS MATERIALIZED (SELECT * FROM data.user_creation_groups),
covered AS MATERIALIZED (SELECT * FROM data.covered_roles)
SELECT r.tenant_id,g.id AS group_id,r.id,r.name FROM targets g JOIN descendants d USING(tenant_id,id)
JOIN data.iam_roles r ON (r.tenant_id,r.group_id)=(d.tenant_id,d.anchor) AND r.status AND r.assignable
JOIN covered c ON (c.tenant_id,c.id)=(r.tenant_id,r.id)
WHERE r.tenant_role_key IS NULL AND (NOT r.system_builtin OR r.department_template)
  AND NOT EXISTS (SELECT FROM data.iam_role_api_overrides o WHERE o.role_id=r.id)
  AND EXISTS (
      SELECT FROM data.role_department_scopes creator
      WHERE creator.id=g.id AND creator.api_code='POST:/api/v1/usage/user-creation'
        AND creator.data_scope<=r.data_scope
        AND NOT EXISTS (SELECT FROM data.iam_role_feature_grants need WHERE need.role_id=r.id
          AND NOT EXISTS (SELECT FROM data.principal_role_features held
            WHERE held.role_id=creator.source_id AND held.user_id=current_setting('adms.actor_id',true)
              AND held.feature_key=need.feature_key))
        AND NOT EXISTS (SELECT FROM data.iam_role_effective_api_grants need WHERE need.role_id=r.id
          AND NOT EXISTS (SELECT FROM data.iam_role_effective_api_grants held
            WHERE held.role_id=creator.source_id AND held.api_code=need.api_code)))
UNION
SELECT r.tenant_id,g.id,r.id,r.name FROM targets g JOIN data.iam_roles r ON r.tenant_id=g.tenant_id AND r.assignable AND r.status
WHERE r.tenant_role_key IN ('tenant.admin','dept.manager','tenant.member','tenant.auditor')
  AND EXISTS(SELECT FROM data.role_department_scopes s JOIN data.iam_roles a ON a.id=s.source_id
    WHERE s.id=g.id AND s.api_code='POST:/api/v1/usage/user-creation' AND
      (a.tenant_role_key='tenant.owner' OR a.tenant_role_key='tenant.admin' AND r.tenant_role_key<>'tenant.auditor'
      OR a.tenant_role_key='dept.manager' AND r.tenant_role_key='tenant.member'))
  AND NOT EXISTS(SELECT FROM data.iam_role_feature_grants need WHERE need.role_id=r.id AND NOT EXISTS(
    SELECT FROM data.principal_role_features f WHERE f.user_id=current_setting('adms.actor_id',true) AND f.feature_key=need.feature_key))
  AND NOT EXISTS(SELECT FROM data.iam_role_effective_api_grants need WHERE need.role_id=r.id AND NOT EXISTS(
    SELECT FROM data.principal_effective_apis a WHERE a.user_id=current_setting('adms.actor_id',true) AND a.api_code=need.api_code));

CREATE OR REPLACE VIEW data.role_delegation_sources WITH (security_invoker=true,security_barrier=true) AS
SELECT DISTINCT s.tenant_id,r.id AS role_id,s.source_id FROM data.role_department_scopes s
JOIN data.iam_roles r ON (r.tenant_id,r.group_id)=(s.tenant_id,s.id)
JOIN data.visible_role_directory v ON v.id=r.id AND v.can_read_detail
WHERE s.api_code='PATCH:/api/v1/usage/roles/{id}/features' AND s.data_scope<=r.data_scope AND r.editable AND NOT r.system_builtin
  AND NOT EXISTS (SELECT FROM data.iam_role_api_overrides o WHERE o.role_id=r.id)
  AND NOT EXISTS (SELECT FROM data.iam_user_role_bindings b WHERE b.role_id=r.id AND
      (b.user_id=current_setting('adms.actor_id',true) OR NOT EXISTS (
          SELECT FROM data.iam_user_group_members m JOIN data.role_department_scopes covered
          ON (covered.tenant_id,covered.id)=(m.tenant_id,m.group_id)
          WHERE (m.tenant_id,m.user_id)=(b.tenant_id,b.user_id) AND m.primary_group
            AND (covered.source_id,covered.api_code)=(s.source_id,s.api_code))))
  AND NOT EXISTS (SELECT FROM data.iam_invitation_code_roles b JOIN data.iam_invitation_codes i
      ON (i.tenant_id,i.id)=(b.tenant_id,b.invitation_code_id) WHERE b.role_id=r.id
        AND NOT EXISTS (SELECT FROM data.role_department_scopes covered
                        WHERE (covered.tenant_id,covered.id,covered.source_id,covered.api_code)=
                              (i.tenant_id,i.target_group_id,s.source_id,s.api_code)));

CREATE VIEW data.scope_editable_users WITH (security_invoker=true,security_barrier=true) AS
SELECT e.tenant_id,e.id FROM data.editable_user_contacts e
WHERE EXISTS (SELECT FROM data.principal_role_features f JOIN data.iam_roles r ON r.id=f.role_id
    WHERE f.user_id=current_setting('adms.actor_id',true) AND f.tenant_id=e.tenant_id
      AND r.tenant_role_key IN ('tenant.owner','tenant.admin'))
  AND NOT EXISTS (SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON r.id=b.role_id
    WHERE (b.tenant_id,b.user_id)=(e.tenant_id,e.id)
      AND r.tenant_role_key IN ('tenant.owner','tenant.admin','tenant.auditor'));

CREATE FUNCTION api.set_member_default_scope(member_id text, previous text, requested text)
RETURNS TABLE(username text, enabled boolean, current_version bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE account data.iam_users%ROWTYPE; department text; realm uuid:=data.session_tenant();
BEGIN
    PERFORM FROM data.tenants WHERE id=realm AND data.tenants.enabled FOR UPDATE;
    SELECT u.* INTO STRICT account FROM data.iam_users u JOIN data.scope_editable_users e USING (tenant_id,id)
        WHERE u.tenant_id=realm AND u.id=member_id AND NOT u.bootstrap_admin FOR UPDATE OF u;
    IF member_id=current_setting('adms.actor_id',true) OR EXISTS (
        SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (b.tenant_id,b.role_id)=(r.tenant_id,r.id)
        WHERE (b.tenant_id,b.user_id)=(realm,member_id) AND r.tenant_role_key IN ('tenant.owner','tenant.admin','tenant.auditor')
    ) THEN RAISE insufficient_privilege; END IF;
    SELECT group_id INTO STRICT department FROM data.iam_user_group_members
        WHERE tenant_id=realm AND user_id=member_id AND primary_group FOR SHARE;
    PERFORM data.check_member_scope_assignment(department,requested);
    IF account.default_scope IS DISTINCT FROM previous THEN
        RAISE EXCEPTION '成员数据范围已变更' USING ERRCODE='AD409';
    END IF;
    IF requested=previous THEN RETURN; END IF;
    UPDATE data.iam_users SET default_scope=requested WHERE tenant_id=realm AND id=member_id;
    PERFORM api.touch_iam_user_authz(member_id,(extract(epoch FROM clock_timestamp())*1000)::bigint);
    RETURN QUERY SELECT account.username::text,account.status,account.authz_version;
END $$;
REVOKE ALL ON FUNCTION api.set_member_default_scope(text,text,text) FROM PUBLIC;

-- 预览只返回可用性。事务结束后恢复原租户上下文，不消耗名额。
CREATE FUNCTION api.preview_registration_invitation(p_hash text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE invitation record; previous text:=current_setting('adms.tenant_id',true); valid boolean;
BEGIN
    SELECT * INTO invitation FROM api.lock_registration_invitation(p_hash);
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM set_config('adms.tenant_id',invitation.tenant_id::text,true);
    valid:=invitation.status='active' AND invitation.usage_count<invitation.usage_limit
      AND invitation.expires_at>extract(epoch FROM clock_timestamp())*1000
      AND data.invitation_still_delegable(invitation.id);
    PERFORM set_config('adms.tenant_id',coalesce(previous,''),true);
    RETURN coalesce(valid,false);
END $$;
REVOKE ALL ON FUNCTION api.preview_registration_invitation(text) FROM PUBLIC;

CREATE OR REPLACE VIEW data.visible_role_directory WITH (security_invoker = true, security_barrier = true) AS
WITH roots AS MATERIALIZED (
    SELECT tenant_id,id,bool_or(api_code='GET:/api/v1/usage/roles/{id}') AS can_read_detail,
        bool_or(api_code='PATCH:/api/v1/usage/roles/{id}/properties') AS can_edit,
        bool_or(api_code='DELETE:/api/v1/usage/roles/{id}') AS can_delete
    FROM data.department_read_scopes WHERE api_code IN ('DELETE:/api/v1/usage/roles/{id}','GET:/api/v1/usage/roles','GET:/api/v1/usage/roles/{id}','PATCH:/api/v1/usage/roles/{id}/properties')
    GROUP BY tenant_id,id HAVING bool_or(api_code='GET:/api/v1/usage/roles')
)
SELECT r.id,r.name,r.code,coalesce(r.description,'') AS description,r.group_id,g.name AS group_name,
       r.status,(r.editable AND NOT r.system_builtin AND s.can_read_detail AND s.can_edit) AS editable,
       (r.deletable AND NOT r.system_builtin AND s.can_read_detail AND s.can_delete) AS deletable,r.assignable,r.system_builtin,s.can_read_detail,
       (SELECT count(*) FROM data.iam_role_feature_grants f WHERE f.role_id=r.id) AS feature_count,
       (SELECT count(*) FROM data.iam_role_effective_api_grants e WHERE e.role_id=r.id AND EXISTS (
           SELECT FROM data.iam_role_feature_grants f JOIN data.tenant_package_features pf USING(feature_key)
           JOIN data.iam_feature_api_links l USING(feature_key)
           WHERE f.role_id=r.id AND pf.package_id=t.package_id AND l.api_code=e.api_code)) AS api_count,
       (SELECT count(DISTINCT b.user_id) FROM data.iam_user_role_bindings b
        JOIN roots v ON (v.tenant_id,v.id)=(b.tenant_id,b.group_id)
        WHERE (b.tenant_id,b.role_id)=(r.tenant_id,r.id)) AS user_count,
       t.package_id,r.data_scope
FROM roots s JOIN data.iam_roles r ON (r.tenant_id,r.group_id)=(s.tenant_id,s.id)
JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(s.tenant_id,s.id)
JOIN data.tenants t ON t.id=s.tenant_id AND t.enabled
-- 降级后所有者保留本人内置角色的只读详情，套餐外功能仍在详情中标为不可用。
WHERE EXISTS (SELECT FROM data.covered_roles c WHERE (c.tenant_id,c.id)=(r.tenant_id,r.id))
   OR (r.system_builtin AND r.tenant_role_key='tenant.owner' AND EXISTS (
       SELECT FROM data.scoped_role_departments own
       WHERE (own.tenant_id,own.role_id,own.id)=(r.tenant_id,r.id,r.group_id) AND own.active));

CREATE OR REPLACE VIEW data.asset_creation_departments WITH (security_invoker=true,security_barrier=true) AS
WITH RECURSIVE tree AS (
    SELECT g.tenant_id,g.id,g.name,ARRAY[g.id::text] AS path FROM data.iam_user_groups g
    WHERE g.tenant_id=data.session_tenant() AND g.parent_id IS NULL AND g.status AND NOT g.hidden
    UNION ALL
    SELECT g.tenant_id,g.id,g.name,p.path||g.id::text FROM tree p JOIN data.iam_user_groups g
      ON (g.tenant_id,g.parent_id)=(p.tenant_id,p.id) WHERE g.status AND NOT g.hidden
)
SELECT t.tenant_id,t.id,t.name,t.id=a.group_id AS home,t.path FROM tree t
JOIN data.member_effective_scopes a USING(tenant_id)
WHERE EXISTS (SELECT FROM tree WHERE id=a.group_id)
  AND (a.effective_scope='ALL' OR t.id=a.group_id OR a.effective_scope='DEPT_SUBTREE' AND a.group_id=ANY(t.path)
    OR EXISTS(SELECT FROM data.scoped_role_departments d JOIN data.principal_role_features f USING(tenant_id,user_id,role_id)
      WHERE d.active AND d.id=t.id AND f.feature_key='feature.my-assets.device-management.manage'));
