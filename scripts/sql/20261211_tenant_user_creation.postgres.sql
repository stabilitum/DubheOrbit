-- 部门、角色、资源候选项均从服务端会话定位；列表和写入共用范围。
CREATE VIEW data.user_creation_groups WITH (security_invoker=true,security_barrier=true) AS
SELECT g.tenant_id,g.id,g.name FROM data.department_read_scopes s JOIN data.iam_user_groups g
 ON (g.tenant_id,g.id)=(s.tenant_id,s.id) WHERE s.api_code='POST:/api/v1/usage/user-creation'
 AND g.status AND NOT g.hidden AND g.allow_member_bind;
CREATE VIEW data.user_creation_roles WITH (security_invoker=true,security_barrier=true) AS
SELECT r.tenant_id,r.group_id,r.id,r.name FROM data.user_creation_groups g JOIN data.iam_roles r
 ON (r.tenant_id,r.group_id)=(g.tenant_id,g.id) JOIN data.iam_user_role_bindings b
 ON (b.tenant_id,b.role_id,b.group_id)=(r.tenant_id,r.id,g.id)
 WHERE b.user_id=current_setting('adms.actor_id',true) AND r.status AND r.assignable AND NOT r.system_builtin;
CREATE VIEW data.user_creation_resources WITH (security_invoker=true,security_barrier=true) AS
SELECT a.tenant_id,a.resource_id AS id,coalesce(d.name,n.name) AS name,
 CASE WHEN a.device_id IS NULL THEN 'node' ELSE 'device' END AS kind
 FROM data.user_resources a LEFT JOIN data.devices d ON (d.tenant_id,d.id)=(a.tenant_id,a.device_id)
 LEFT JOIN data.nodes n ON n.id=a.node_id WHERE a.user_id=current_setting('adms.actor_id',true)
 AND a.tenant_id=data.session_tenant() AND EXISTS (SELECT FROM data.user_creation_groups);
CREATE FUNCTION api.create_department_user(p_group text,p_username text,p_email text,p_phone text,p_enabled boolean,p_roles text[],p_resources text[])
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),'');
 uid text:='user-'||gen_random_uuid(); ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint; cnt integer;
BEGIN
 IF realm IS NULL OR actor IS NULL THEN RAISE insufficient_privilege; END IF;
 IF p_username IS NULL OR octet_length(btrim(p_username)) NOT BETWEEN 1 AND 128 OR p_username ~ '[[:cntrl:]]'
    OR octet_length(p_email)>255 OR p_email ~ '[[:cntrl:]]' OR octet_length(p_phone)>64 OR p_phone ~ '[[:cntrl:]]'
    OR p_enabled IS NULL OR p_roles IS NULL OR p_resources IS NULL OR cardinality(p_roles)>64 OR cardinality(p_resources)>2000 THEN
    RAISE EXCEPTION '用户属性无效' USING ERRCODE='22023'; END IF;
 PERFORM FROM data.iam_user_groups g JOIN data.user_creation_groups t ON (t.tenant_id,t.id)=(g.tenant_id,g.id)
  WHERE g.tenant_id=realm AND g.id=p_group FOR SHARE OF g;
 IF NOT FOUND THEN RAISE no_data_found; END IF;
 INSERT INTO data.iam_users(tenant_id,id,username,email,phone,status,created_at,updated_at)
 VALUES(realm,uid,btrim(p_username),nullif(p_email,''),nullif(p_phone,''),p_enabled,ts,ts);
 INSERT INTO data.iam_user_group_members(tenant_id,user_id,group_id,primary_group,created_at) VALUES(realm,uid,p_group,true,ts);
 INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at)
 SELECT realm,uid,r.id,p_group,ts FROM data.iam_roles r JOIN data.iam_user_role_bindings b
 ON (r.tenant_id,r.id,r.group_id)=(b.tenant_id,b.role_id,b.group_id)
 WHERE b.user_id=actor AND r.tenant_id=realm AND r.group_id=p_group AND r.status AND r.assignable AND NOT r.system_builtin
 AND r.id=ANY(p_roles) ORDER BY r.id FOR SHARE OF r,b;
 GET DIAGNOSTICS cnt=ROW_COUNT; IF cnt<>cardinality(p_roles) THEN RAISE no_data_found; END IF;
 INSERT INTO data.user_resources(tenant_id,user_id,resource_id,device_id,node_id)
 SELECT realm,uid,a.resource_id,a.device_id,a.node_id FROM data.user_resources a WHERE a.user_id=actor AND a.tenant_id=realm
 AND a.resource_id=ANY(p_resources) ORDER BY a.resource_id FOR SHARE OF a;
 GET DIAGNOSTICS cnt=ROW_COUNT; IF cnt<>cardinality(p_resources) THEN RAISE no_data_found; END IF;
 RETURN uid;
END $$;
REVOKE ALL ON FUNCTION api.create_department_user(text,text,text,text,boolean,text[],text[]) FROM PUBLIC;
