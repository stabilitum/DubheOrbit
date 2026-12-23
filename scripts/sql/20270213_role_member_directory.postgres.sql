-- 角色成员与候选共用分页；仅可修改完整主部门绑定的账号才返回用于乐观更新的角色集合。
CREATE FUNCTION api.role_member_directory(p_customer uuid,p_role text,p_candidates boolean,p_search text,p_group text,p_limit bigint,p_offset bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=coalesce(p_customer,data.session_tenant()); result jsonb;
BEGIN
 IF p_customer IS NOT NULL THEN
   IF data.session_tenant() IS NOT NULL OR NOT EXISTS(SELECT FROM data.platform_administrators WHERE id=current_setting('adms.actor_id',true))
     OR NOT EXISTS(SELECT FROM data.tenants WHERE id=p_customer AND enabled AND NOT is_system) THEN RAISE insufficient_privilege; END IF;
 ELSIF NOT EXISTS(SELECT FROM data.visible_role_directory WHERE id=p_role AND can_read_detail) THEN RAISE no_data_found; END IF;
 IF p_limit NOT BETWEEN 1 AND 100 OR p_offset NOT BETWEEN 0 AND 100000000 OR length(p_search)>128 THEN RAISE invalid_parameter_value; END IF;
 WITH role AS (SELECT * FROM data.iam_roles WHERE tenant_id=realm AND id=p_role),
 directory AS (
   SELECT u.id,u.username,coalesce(u.nickname,'') AS nickname,CASE WHEN u.status THEN 1 ELSE 2 END AS status,
     g.id AS "groupId",g.name AS "deptName",u.updated_at AS revision,m.primary_group,
     EXISTS(SELECT FROM data.iam_user_role_bindings b WHERE (b.tenant_id,b.user_id,b.group_id,b.role_id)=(realm,u.id,g.id,r.id)) AS assigned,
     ARRAY(SELECT b.role_id::text FROM data.iam_user_role_bindings b WHERE (b.tenant_id,b.user_id,b.group_id)=(realm,u.id,g.id) ORDER BY b.role_id) AS keys,
     (m.primary_group AND (data.role_in_department(realm,r.group_id,g.id) OR r.tenant_role_key IN ('tenant.admin','dept.manager','tenant.member','tenant.auditor')) AND r.status AND r.assignable AND CASE WHEN p_customer IS NOT NULL THEN
       NOT EXISTS(SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles x ON (x.tenant_id,x.id)=(b.tenant_id,b.role_id)
         WHERE b.tenant_id=realm AND b.user_id=u.id AND ((x.system_builtin AND NOT x.assignable) OR (b.group_id=g.id AND (NOT x.status OR NOT x.assignable OR (x.tenant_role_key IS NULL AND NOT data.role_in_department(realm,x.group_id,g.id))))))
       ELSE EXISTS(SELECT FROM data.editable_user_contacts WHERE tenant_id=realm AND id=u.id)
         AND EXISTS(SELECT FROM data.user_creation_roles WHERE tenant_id=realm AND group_id=g.id AND id=r.id)
         AND NOT EXISTS(SELECT FROM data.iam_user_role_bindings b WHERE (b.tenant_id,b.user_id,b.group_id)=(realm,u.id,g.id)
           AND NOT EXISTS(SELECT FROM data.user_creation_roles a WHERE (a.tenant_id,a.id,a.group_id)=(realm,b.role_id,g.id))) END) AS editable
   FROM role r JOIN data.iam_users u ON u.tenant_id=r.tenant_id AND NOT u.bootstrap_admin
   JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id)=(realm,u.id)
   JOIN data.iam_user_groups g ON (g.tenant_id,g.id)=(realm,m.group_id)
   WHERE (p_group IS NULL OR g.id=p_group) AND (strpos(lower(u.username),lower(p_search))>0 OR strpos(lower(u.nickname),lower(p_search))>0)
     AND (p_customer IS NOT NULL OR EXISTS(SELECT FROM data.visible_user_memberships v WHERE
       (v.tenant_id,v.id,v.group_id)=(realm,u.id,g.id) AND v.can_read_detail))
 ), eligible AS MATERIALIZED (
   SELECT DISTINCT ON(id) * FROM directory WHERE assigned OR (p_candidates AND editable) ORDER BY id,assigned DESC,primary_group DESC,"groupId"
 ), page AS (SELECT * FROM eligible ORDER BY username,id LIMIT p_limit OFFSET p_offset)
 SELECT jsonb_build_object('total',(SELECT count(*) FROM eligible),'list',coalesce(jsonb_agg(
   (to_jsonb(page)-'primary_group'-'keys')||jsonb_build_object('keys',CASE WHEN editable THEN keys ELSE ARRAY[]::text[] END)
   ORDER BY username,id),'[]'::jsonb)) INTO result FROM page;
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.role_member_directory(uuid,text,boolean,text,text,bigint,bigint) FROM PUBLIC;

-- 新建权限仅作用于同一事务中新建的用户；已有用户仍须经过完整部门的编辑授权。
CREATE FUNCTION api.create_named_department_user(p_group text,p_username text,p_email text,p_phone text,p_enabled boolean,p_roles text[],p_resources text[],p_nickname text,p_scope text DEFAULT 'SELF')
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE uid text;
BEGIN
 PERFORM data.check_member_scope_assignment(p_group,p_scope);
 uid:=api.create_department_user(p_group,p_username,p_email,p_phone,p_enabled,p_roles,p_resources);
 UPDATE data.iam_users SET nickname=nullif(btrim(p_nickname),''),default_scope=p_scope WHERE tenant_id=data.session_tenant() AND id=uid;
 RETURN uid;
END $$;

CREATE FUNCTION api.edit_department_account(p_id text,p_email text,p_phone text,p_old_email text,p_old_phone text,p_nickname text,p_old_nickname text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM api.edit_user_contacts(p_id,p_email,p_phone,p_old_email,p_old_phone);
 IF p_nickname IS NOT NULL THEN
   UPDATE data.iam_users SET nickname=nullif(btrim(p_nickname),'') WHERE tenant_id=data.session_tenant() AND id=p_id AND coalesce(nickname,'')=p_old_nickname;
   IF NOT FOUND THEN RAISE EXCEPTION '昵称已更新' USING ERRCODE='AD409'; END IF;
 END IF;
END $$;

-- 同一平台命令内创建账号与分配初始角色，任一校验失败则回滚整个账号。
CREATE FUNCTION api.create_customer_iam_user(p_tenant uuid,p_epoch bigint,p_fields jsonb,p_reason text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE result jsonb; keys text[]; target text; g text:=p_fields->>'groupId';
BEGIN
 result:=api.change_customer_iam(p_tenant,p_epoch,'users','new','create',NULL,p_fields,p_reason);
 target:=result->>'id';
 keys:=ARRAY(SELECT jsonb_array_elements_text(p_fields->'keys'));
 IF cardinality(keys)=0 THEN
   SELECT ARRAY[r.id::text] INTO STRICT keys FROM data.iam_roles r
     WHERE r.tenant_id=p_tenant AND r.tenant_role_key='tenant.member' AND r.status AND r.assignable;
 END IF;
 IF cardinality(keys)>64 OR cardinality(keys)<>(SELECT count(*) FROM data.iam_roles WHERE tenant_id=p_tenant AND id=ANY(keys)
   AND (data.role_in_department(p_tenant,group_id,g) OR tenant_role_key IN ('tenant.admin','dept.manager','tenant.member','tenant.auditor')) AND status AND assignable) THEN RAISE invalid_parameter_value; END IF;
 INSERT INTO data.iam_user_role_bindings(tenant_id,user_id,role_id,group_id,created_at)
   SELECT p_tenant,target,k,g,(extract(epoch FROM clock_timestamp())*1000)::bigint FROM unnest(keys) k;
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.create_named_department_user(text,text,text,text,boolean,text[],text[],text,text),
 api.edit_department_account(text,text,text,text,text,text,text),api.create_customer_iam_user(uuid,bigint,jsonb,text) FROM PUBLIC;

-- 先验证资料版本，再由同一事务和同一真实操作者设置角色，返回应推进的凭据版本。
CREATE FUNCTION api.import_customer_iam_user(p_tenant uuid,p_epoch bigint,p_id text,p_revision bigint,p_fields jsonb,p_reason text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE rev bigint; result jsonb;
BEGIN
 result:=api.change_customer_iam(p_tenant,p_epoch,'users',p_id,'properties',p_revision,p_fields,p_reason);
 IF EXISTS(SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
   WHERE b.tenant_id=p_tenant AND b.user_id=p_id AND r.system_builtin AND NOT r.assignable) THEN RAISE insufficient_privilege; END IF;
 IF p_fields ? 'keys' THEN
   SELECT updated_at INTO STRICT rev FROM data.iam_users WHERE tenant_id=p_tenant AND id=p_id;
   result:=api.change_customer_iam(p_tenant,p_epoch,'users',p_id,'roles',rev,p_fields,p_reason);
 END IF;
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.import_customer_iam_user(uuid,bigint,text,bigint,jsonb,text) FROM PUBLIC;
