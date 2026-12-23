-- 目录和更新都按同一个客户标识、类型和真实平台操作者定位。
CREATE OR REPLACE FUNCTION api.platform_iam_directory(p_tenant uuid,p_kind text,p_search text,p_enabled boolean,p_limit bigint,p_offset bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE result jsonb;
BEGIN
    IF data.session_tenant() IS NOT NULL OR NOT EXISTS
      (SELECT FROM data.platform_administrators WHERE id=nullif(current_setting('adms.actor_id',true),''))
      THEN RAISE insufficient_privilege; END IF;
    IF NOT EXISTS (SELECT FROM data.tenants WHERE id=p_tenant AND NOT is_system AND enabled)
      THEN RAISE no_data_found; END IF;
    IF p_kind NOT IN ('users','roles','features') OR p_limit NOT BETWEEN 1 AND 100 OR p_offset<0 OR length(p_search)>128
      THEN RAISE invalid_parameter_value; END IF;
    WITH entries AS (
      SELECT u.id,u.username AS code,coalesce(u.nickname,'') AS name,u.status,true AS editable, u.updated_at AS revision, u.default_scope AS "defaultScope", u.email,u.phone,NULL::text AS description,
          m.group_id AS "groupId",ARRAY(SELECT b.role_id::text FROM data.iam_user_role_bindings b WHERE
          (b.tenant_id,b.user_id,b.group_id)=(u.tenant_id,u.id,m.group_id) ORDER BY b.role_id) AS keys,
          EXISTS(SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
          WHERE b.tenant_id=u.tenant_id AND b.user_id=u.id AND r.system_builtin AND NOT r.assignable) AS protected, false AS assignable,NULL::text AS scope,NULL::text AS "groupName"
        FROM data.iam_users u LEFT JOIN data.iam_user_group_members m ON m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.primary_group WHERE p_kind='users' AND u.tenant_id=p_tenant AND NOT u.bootstrap_admin
      UNION ALL
      SELECT r.id,r.code,r.name,r.status,(r.editable AND NOT r.system_builtin),r.updated_at,NULL,NULL,NULL,r.description,CASE WHEN r.tenant_role_key IS NOT NULL THEN NULL ELSE r.group_id END,
          ARRAY(SELECT f.feature_key::text FROM data.iam_role_feature_grants f WHERE f.role_id=r.id ORDER BY f.feature_key),r.system_builtin,r.assignable,
          CASE WHEN r.tenant_role_key IN ('tenant.owner','tenant.admin','tenant.auditor') THEN 'TENANT'
            WHEN r.tenant_role_key='dept.manager' THEN 'DEPT_SUBTREE' WHEN r.tenant_role_key='tenant.member' THEN 'SELF'
            WHEN r.data_scope=1 THEN 'TENANT' WHEN r.data_scope=2 THEN 'DEPT_SUBTREE' ELSE 'DEPT' END,
          (SELECT d.name FROM data.iam_user_groups d WHERE (d.tenant_id,d.id)=(r.tenant_id,r.group_id) AND r.tenant_role_key IS NULL)
        FROM data.iam_roles r WHERE p_kind='roles' AND r.tenant_id=p_tenant
      UNION ALL
      SELECT f.feature_key,f.feature_key,f.name,true,false,0,NULL,NULL,NULL,f.module_code,NULL,ARRAY[]::text[],false,false,NULL,NULL
        FROM data.tenants t JOIN data.tenant_package_features g ON g.package_id=t.package_id
        JOIN data.assignable_package_features f USING(feature_key) WHERE p_kind='features' AND t.id=p_tenant
    ), filtered AS (
      SELECT * FROM entries WHERE (p_enabled IS NULL OR status=p_enabled)
        AND (strpos(lower(name),lower(p_search))>0 OR strpos(lower(code),lower(p_search))>0)
    ), page AS (SELECT * FROM filtered ORDER BY code,id LIMIT p_limit OFFSET p_offset)
    SELECT jsonb_build_object('list',coalesce(jsonb_agg(to_jsonb(page) ORDER BY code,id),'[]'::jsonb),
      'total',(SELECT count(*) FROM filtered)) INTO result FROM page;
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.platform_iam_directory(uuid,text,text,boolean,bigint,bigint) FROM PUBLIC;

-- 真实平台操作者留在平台域。每个命令先锁客户，再按客户及对象复合键持锁到凭据提交。
-- 部门角色可分配给有效下级，沿父链检查直到根节点，避免停用祖先失效。
CREATE FUNCTION data.role_in_department(realm uuid, anchor text, target text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    WITH RECURSIVE path AS (
        SELECT id,parent_id FROM data.iam_user_groups WHERE tenant_id=realm AND id=target AND status AND NOT hidden
        UNION
        SELECT g.id,g.parent_id FROM data.iam_user_groups g JOIN path p ON g.id=p.parent_id
        WHERE g.tenant_id=realm AND g.status AND NOT g.hidden
    ) SELECT EXISTS(SELECT FROM path WHERE parent_id IS NULL) AND EXISTS(SELECT FROM path WHERE id=anchor)
$$;
REVOKE ALL ON FUNCTION data.role_in_department(uuid,text,text) FROM PUBLIC;

CREATE FUNCTION api.change_customer_iam(
 p_tenant uuid,p_epoch bigint,p_kind text,p_id text,p_action text,p_revision bigint,p_fields jsonb,p_reason text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t data.tenants%ROWTYPE; u data.iam_users%ROWTYPE; r data.iam_roles%ROWTYPE;
 ts bigint := (extract(epoch FROM clock_timestamp())*1000)::bigint;
 g text:=p_fields->>'groupId'; n text:=btrim(p_fields->>'name'); c text:=p_fields->>'code';
 active boolean:=(p_fields->>'enabled')::boolean; ids text[]; apis text[];
 affected jsonb:='[]'; target text:=p_id; bound_count bigint;
 tier integer:=CASE p_fields->>'scope' WHEN 'TENANT' THEN 1 WHEN 'DEPT_SUBTREE' THEN 2 WHEN 'DEPT' THEN 3 END;
 scope_changed boolean:=false;
BEGIN
 IF data.session_tenant() IS NOT NULL OR NOT EXISTS (SELECT FROM data.platform_administrators
   WHERE id=nullif(current_setting('adms.actor_id',true),'')) THEN RAISE insufficient_privilege; END IF;
 SELECT * INTO STRICT t FROM data.tenants WHERE id=p_tenant AND enabled AND NOT is_system FOR UPDATE;
 IF t.session_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION '客户状态已更新'; END IF;
 IF p_kind NOT IN ('users','roles') OR p_action NOT IN ('create','properties','status','password','roles','features','delete')
   OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 OR p_reason ~ '[[:cntrl:]]'
   OR p_id IS NULL OR p_id !~ '^[a-zA-Z0-9_.:-]{1,64}$' THEN RAISE invalid_parameter_value; END IF;

 IF p_action='create' THEN
   IF p_id<>'new' OR p_revision IS NOT NULL OR active IS NULL OR c IS NULL OR octet_length(c) NOT BETWEEN 1 AND 128
     OR c<>btrim(c) OR c ~ '[[:cntrl:]]' THEN RAISE invalid_parameter_value; END IF;
   PERFORM FROM data.iam_user_groups WHERE tenant_id=t.id AND id=g AND status AND allow_member_bind AND NOT hidden FOR SHARE;
   IF NOT FOUND OR NOT data.role_in_department(t.id,g,g) THEN RAISE no_data_found; END IF;
   IF p_kind='users' THEN
     target:='user-'||gen_random_uuid();
     INSERT INTO data.iam_users(tenant_id,id,username,nickname,email,phone,status,created_at,updated_at,default_scope)
       VALUES(t.id,target,c,nullif(n,''),p_fields->>'email',p_fields->>'phone',active,ts,ts,'SELF');
     INSERT INTO data.iam_user_group_members(tenant_id,user_id,group_id,primary_group,created_at) VALUES(t.id,target,g,true,ts);
   ELSE
     IF n IS NULL OR length(n) NOT BETWEEN 1 AND 128 OR c IN ('admin','tenant.owner','tenant.admin','tenant.auditor','dept.manager','tenant.member') OR c !~ '^[a-zA-Z0-9_.:-]{1,128}$' THEN RAISE invalid_parameter_value; END IF;
     IF coalesce(p_fields->>'scope','DEPT') NOT IN ('TENANT','DEPT','DEPT_SUBTREE') THEN RAISE invalid_parameter_value; END IF;
     target:='role-'||gen_random_uuid();
     INSERT INTO data.iam_roles(tenant_id,id,name,code,description,group_id,status,created_at,updated_at,data_scope)
       VALUES(t.id,target,n,c,p_fields->>'description',g,active,ts,ts,CASE p_fields->>'scope' WHEN 'TENANT' THEN 1 WHEN 'DEPT_SUBTREE' THEN 2 ELSE 3 END);
   END IF;
 ELSIF p_kind='users' THEN
   SELECT * INTO STRICT u FROM data.iam_users WHERE tenant_id=t.id AND id=p_id AND NOT bootstrap_admin FOR UPDATE;
   IF u.updated_at IS DISTINCT FROM p_revision THEN RAISE EXCEPTION '账号已更新'; END IF;
   ts:=greatest(ts,u.updated_at+1);
   IF p_action IN ('roles','status','delete') AND EXISTS (SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles a
     ON (a.tenant_id,a.id)=(b.tenant_id,b.role_id) WHERE b.tenant_id=t.id AND b.user_id=p_id AND a.system_builtin AND NOT a.assignable)
     THEN RAISE insufficient_privilege; END IF;
   IF p_action='properties' THEN
     UPDATE data.iam_users SET nickname=nullif(n,''),email=p_fields->>'email',phone=p_fields->>'phone',updated_at=ts
       WHERE tenant_id=t.id AND id=p_id;
   ELSIF p_action IN ('status','password','roles','delete') THEN
     IF p_action='status' AND active IS NULL THEN RAISE invalid_parameter_value; END IF;
     affected:=jsonb_build_array(jsonb_build_object('id',u.id,'username',u.username,'version',u.authz_version,
       'enabled',CASE WHEN p_action='status' THEN active ELSE u.status END));
     IF p_action='delete' THEN
       PERFORM api.delete_iam_user(u.id);
     ELSE
       IF p_action='roles' THEN
         SELECT group_id INTO STRICT g FROM data.iam_user_group_members WHERE tenant_id=t.id AND user_id=u.id AND primary_group FOR SHARE;
         ids:=ARRAY(SELECT jsonb_array_elements_text(p_fields->'keys'));
         IF cardinality(ids)>64 OR cardinality(ids)<>(SELECT count(*) FROM data.iam_roles WHERE tenant_id=t.id AND id=ANY(ids)
           AND (data.role_in_department(t.id,group_id,g) OR tenant_role_key IN ('tenant.admin','dept.manager','tenant.member','tenant.auditor')) AND status AND assignable) THEN RAISE invalid_parameter_value; END IF;
         DELETE FROM data.iam_user_role_bindings WHERE tenant_id=t.id AND user_id=u.id AND group_id=g;
         INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at) SELECT t.id,u.id,k,g,ts FROM unnest(ids) k;
       END IF;
       UPDATE data.iam_users SET status=CASE WHEN p_action='status' THEN active ELSE status END,
         authz_version=authz_version+1,updated_at=ts WHERE tenant_id=t.id AND id=p_id;
     END IF;
   ELSE RAISE invalid_parameter_value; END IF;
 ELSE
   SELECT * INTO STRICT r FROM data.iam_roles WHERE tenant_id=t.id AND id=p_id AND editable AND NOT system_builtin FOR UPDATE;
   IF r.updated_at IS DISTINCT FROM p_revision THEN RAISE EXCEPTION '角色已更新'; END IF;
   ts:=greatest(ts,r.updated_at+1);
   IF p_action='properties' THEN
     IF n IS NULL OR length(n) NOT BETWEEN 1 AND 128 THEN RAISE invalid_parameter_value; END IF;
     IF p_fields ? 'groupId' OR p_fields ? 'scope' THEN
       IF tier IS NULL OR g IS NULL THEN RAISE invalid_parameter_value; END IF;
       scope_changed:=(r.group_id,r.data_scope) IS DISTINCT FROM (g,tier);
       IF scope_changed THEN
         PERFORM FROM data.iam_user_groups WHERE tenant_id=t.id AND id=g AND allow_member_bind FOR SHARE;
         IF NOT FOUND OR NOT data.role_in_department(t.id,g,g)
           OR EXISTS(SELECT FROM data.iam_user_role_bindings b WHERE b.tenant_id=t.id AND b.role_id=r.id
             AND NOT data.role_in_department(t.id,g,b.group_id))
           OR EXISTS(SELECT FROM data.iam_invitation_code_roles b JOIN data.iam_invitation_codes i
             ON (i.tenant_id,i.id)=(b.tenant_id,b.invitation_code_id) WHERE b.role_id=r.id AND i.status='active' AND i.expires_at>ts)
           THEN RAISE insufficient_privilege; END IF;
       END IF;
     END IF;
     UPDATE data.iam_roles SET name=n,description=p_fields->>'description',updated_at=ts,
       group_id=coalesce(g,r.group_id),data_scope=coalesce(tier,r.data_scope) WHERE tenant_id=t.id AND id=p_id;
   ELSIF p_action='delete' THEN
     IF NOT r.deletable OR EXISTS (SELECT FROM data.iam_user_role_bindings WHERE tenant_id=t.id AND role_id=r.id)
       OR EXISTS (SELECT FROM data.iam_invitation_code_roles WHERE tenant_id=t.id AND role_id=r.id)
       THEN RAISE foreign_key_violation; END IF;
     DELETE FROM data.iam_role_feature_grants WHERE role_id=r.id;
     DELETE FROM data.iam_role_api_overrides WHERE role_id=r.id;
     DELETE FROM data.iam_role_effective_api_grants WHERE role_id=r.id;
     DELETE FROM data.iam_roles WHERE tenant_id=t.id AND id=r.id;
   ELSIF p_action IN ('features','status') THEN
     IF p_action='features' THEN
       ids:=ARRAY(SELECT jsonb_array_elements_text(p_fields->'keys'));
       IF cardinality(ids)>512 OR cardinality(ids)<>(SELECT count(*) FROM data.tenant_package_features f JOIN data.assignable_package_features a USING(feature_key)
         WHERE f.package_id=t.package_id AND f.feature_key=ANY(ids)) THEN RAISE insufficient_privilege; END IF;
       IF EXISTS (SELECT FROM data.iam_feature_dependencies WHERE feature_key=ANY(ids) AND NOT depends_on_key=ANY(ids))
         OR EXISTS (SELECT FROM data.iam_feature_catalog WHERE feature_key=ANY(ids) AND NOT parent_key=ANY(ids))
         OR EXISTS (SELECT FROM data.iam_role_api_overrides WHERE role_id=r.id) THEN RAISE invalid_parameter_value; END IF;
       apis:=ARRAY(SELECT DISTINCT api_code FROM data.iam_feature_api_links WHERE feature_key=ANY(ids));
       PERFORM api.replace_iam_role_feature_grants(r.id,ids,ts);
       PERFORM api.replace_iam_role_effective_api_grants(r.id,apis,ts);
     ELSIF active IS NULL THEN RAISE invalid_parameter_value; END IF;
   ELSE RAISE invalid_parameter_value; END IF;
   IF scope_changed OR p_action IN ('features','status') THEN
     UPDATE data.iam_roles SET status=CASE WHEN p_action='status' THEN active ELSE status END,grant_revision=grant_revision+1,
       updated_at=ts WHERE tenant_id=t.id AND id=p_id;
     SELECT coalesce(jsonb_agg(jsonb_build_object('id',s.id,'username',s.username,'enabled',s.status,'version',s.authz_version) ORDER BY s.id),'[]')
       INTO affected FROM (SELECT v.* FROM data.iam_users v WHERE v.tenant_id=t.id AND EXISTS
       (SELECT FROM data.iam_user_role_bindings b WHERE b.tenant_id=t.id AND b.user_id=v.id AND b.role_id=r.id)
       ORDER BY v.id FOR UPDATE) s;
     SELECT api.touch_iam_users_bound_to_role(r.id,ts) INTO bound_count;
     IF bound_count<>jsonb_array_length(affected) THEN RAISE serialization_failure; END IF;
   END IF;
 END IF;
 PERFORM audit.append_command_audit('platform.iam.'||p_action,p_kind,target,jsonb_build_object('targetTenantId',t.id,'targetTenantCode',t.code,'reason',p_reason),ts);
 RETURN jsonb_build_object('id',target,'affected',affected);
END $$;
REVOKE ALL ON FUNCTION api.change_customer_iam(uuid,bigint,text,text,text,bigint,jsonb,text) FROM PUBLIC;
