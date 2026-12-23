-- 保留已有的同部门角色转授；开通时的内置管理员也可分配其完整可委派的部门角色。
CREATE OR REPLACE VIEW data.user_creation_roles WITH (security_invoker=true,security_barrier=true) AS
WITH creators AS MATERIALIZED (
 SELECT DISTINCT f.role_id FROM data.principal_role_features f JOIN data.iam_role_effective_api_grants a USING(role_id)
 JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,a.api_code)
 WHERE f.tenant_id=data.session_tenant() AND f.user_id=current_setting('adms.actor_id',true)
 AND a.api_code='POST:/api/v1/usage/user-creation'
)
SELECT r.tenant_id,r.group_id,r.id,r.name FROM data.user_creation_groups g JOIN data.iam_roles r
 ON (r.tenant_id,r.group_id)=(g.tenant_id,g.id) JOIN data.iam_user_role_bindings b
 ON (b.tenant_id,b.role_id,b.group_id)=(r.tenant_id,r.id,g.id)
 WHERE EXISTS (SELECT FROM creators WHERE role_id=b.role_id) AND b.user_id=current_setting('adms.actor_id',true) AND r.status AND r.assignable AND NOT r.system_builtin
 UNION
 SELECT r.tenant_id,r.group_id,r.id,r.name FROM data.user_creation_groups g JOIN data.iam_roles r
 ON (r.tenant_id,r.group_id)=(g.tenant_id,g.id)
 WHERE r.status AND r.assignable AND NOT r.system_builtin AND EXISTS (
   SELECT FROM data.role_delegation_sources s JOIN data.iam_roles a ON (a.tenant_id,a.id)=(s.tenant_id,s.source_id)
   WHERE s.role_id=r.id AND a.system_builtin AND a.code='admin' AND EXISTS (SELECT FROM creators WHERE role_id=a.id)
 AND NOT EXISTS (SELECT FROM data.iam_role_feature_grants f WHERE f.role_id=r.id AND NOT EXISTS (
   SELECT FROM data.delegable_role_feature_sources d WHERE d.role_id=r.id AND d.source_id=a.id AND d.feature_key=f.feature_key)))
 AND NOT EXISTS (SELECT FROM data.iam_role_effective_api_grants e WHERE e.role_id=r.id AND NOT EXISTS (
   SELECT FROM data.iam_role_feature_grants f JOIN data.iam_feature_api_links l USING(feature_key)
   WHERE f.role_id=r.id AND l.api_code=e.api_code))
 UNION
 SELECT g.tenant_id,g.id,r.id,r.name FROM data.user_creation_groups g
 JOIN data.iam_roles r ON r.tenant_id=g.tenant_id AND r.status AND r.assignable
 WHERE r.tenant_role_key IN ('tenant.admin','dept.manager','tenant.member','tenant.auditor')
   AND EXISTS (SELECT FROM creators c JOIN data.iam_roles actor ON actor.id=c.role_id
       WHERE (actor.tenant_role_key='tenant.owner' OR actor.tenant_role_key='tenant.admin' AND r.tenant_role_key<>'tenant.auditor')
          OR (actor.tenant_role_key='dept.manager' AND r.tenant_role_key='tenant.member'))
   AND NOT EXISTS (SELECT FROM data.iam_role_feature_grants need WHERE need.role_id=r.id
       AND NOT EXISTS (SELECT FROM data.principal_role_features held
         WHERE held.tenant_id=g.tenant_id AND held.user_id=current_setting('adms.actor_id',true)
           AND held.feature_key=need.feature_key))
   AND NOT EXISTS (SELECT FROM data.iam_role_effective_api_grants need WHERE need.role_id=r.id
       AND NOT EXISTS (SELECT FROM data.principal_effective_apis held
         WHERE held.user_id=current_setting('adms.actor_id',true) AND held.api_code=need.api_code));

CREATE OR REPLACE FUNCTION api.create_department_user(p_group text,p_username text,p_email text,p_phone text,p_enabled boolean,p_roles text[],p_resources text[])
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),'');
 uid text:='user-'||gen_random_uuid(); ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint; cnt integer;
BEGIN
 IF realm IS NULL OR actor IS NULL THEN RAISE insufficient_privilege; END IF;
 IF p_username IS NULL OR octet_length(btrim(p_username)) NOT BETWEEN 1 AND 128 OR p_username ~ '[[:cntrl:]]'
    OR octet_length(p_email)>255 OR p_email ~ '[[:cntrl:]]' OR octet_length(p_phone)>64 OR p_phone ~ '[[:cntrl:]]'
    OR p_enabled IS NULL OR p_roles IS NULL OR p_resources IS NULL OR cardinality(p_roles)>64 OR cardinality(p_resources)>2000 THEN
    RAISE EXCEPTION '用户属性无效' USING ERRCODE='22023'; END IF;
 -- 与套餐更新及角色功能变更串行，候选项在锁内按最新权限重新判断。
 PERFORM FROM data.tenants WHERE id=realm AND enabled FOR UPDATE;
 IF NOT FOUND THEN RAISE no_data_found; END IF;
 PERFORM FROM data.iam_users WHERE tenant_id=realm AND id=actor AND status FOR SHARE;
 IF NOT FOUND THEN RAISE no_data_found; END IF;
 PERFORM FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
   JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id)
   WHERE b.tenant_id=realm AND b.user_id=actor ORDER BY r.id,b.id FOR SHARE OF r,b,g;
 PERFORM FROM data.iam_roles WHERE tenant_id=realm AND id=ANY(p_roles) ORDER BY id FOR SHARE;
 PERFORM FROM data.iam_user_groups g JOIN data.user_creation_groups t ON (t.tenant_id,t.id)=(g.tenant_id,g.id)
  WHERE g.tenant_id=realm AND g.id=p_group FOR SHARE OF g;
 IF NOT FOUND THEN RAISE no_data_found; END IF;
 IF cardinality(p_roles)=0 AND EXISTS (SELECT FROM data.iam_roles WHERE tenant_id=realm AND tenant_role_key='tenant.member') THEN
   SELECT ARRAY[r.id::text] INTO STRICT p_roles FROM data.user_creation_roles c JOIN data.iam_roles r ON r.id=c.id
     WHERE c.tenant_id=realm AND c.group_id=p_group AND r.tenant_role_key='tenant.member';
 END IF;
 INSERT INTO data.iam_users(tenant_id,id,username,email,phone,status,created_at,updated_at)
 VALUES(realm,uid,btrim(p_username),nullif(p_email,''),nullif(p_phone,''),p_enabled,ts,ts);
 INSERT INTO data.iam_user_group_members(tenant_id,user_id,group_id,primary_group,created_at) VALUES(realm,uid,p_group,true,ts);
 INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at)
 SELECT realm,uid,r.id,p_group,ts FROM data.user_creation_roles r
 WHERE r.tenant_id=realm AND r.group_id=p_group AND r.id=ANY(p_roles);
 GET DIAGNOSTICS cnt=ROW_COUNT; IF cnt<>cardinality(p_roles) THEN RAISE no_data_found; END IF;
 INSERT INTO data.user_resources(tenant_id,user_id,resource_id,device_id,node_id)
 SELECT realm,uid,a.resource_id,a.device_id,a.node_id FROM data.user_resources a WHERE a.user_id=actor AND a.tenant_id=realm
 AND a.resource_id=ANY(p_resources) ORDER BY a.resource_id FOR SHARE OF a;
 GET DIAGNOSTICS cnt=ROW_COUNT; IF cnt<>cardinality(p_resources) THEN RAISE no_data_found; END IF;
 RETURN uid;
END $$;
REVOKE ALL ON FUNCTION api.create_department_user(text,text,text,text,boolean,text[],text[]) FROM PUBLIC;
