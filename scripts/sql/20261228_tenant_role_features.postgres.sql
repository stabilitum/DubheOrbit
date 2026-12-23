-- 角色委派的部门、功能和接口来源必须可追溯到同一条操作者绑定。
ALTER TABLE data.iam_roles ADD COLUMN grant_revision bigint NOT NULL DEFAULT 1 CHECK (grant_revision>0);
CREATE VIEW data.role_delegation_sources WITH (security_invoker=true, security_barrier=true) AS
SELECT DISTINCT s.tenant_id,r.id AS role_id,s.source_id FROM data.role_department_scopes s JOIN data.iam_roles r
 ON (r.tenant_id,r.group_id)=(s.tenant_id,s.id) JOIN data.visible_role_directory v ON v.id=r.id AND v.can_read_detail
 WHERE s.api_code='PATCH:/api/v1/usage/roles/{id}/features' AND ((s.data_scope=1 AND r.data_scope<>5) OR (s.data_scope=2 AND r.data_scope=2) OR r.data_scope IN (3,4)
 OR (r.data_scope=5 AND NOT EXISTS (SELECT FROM data.role_selected_departments chosen
    WHERE (chosen.tenant_id,chosen.role_id)=(r.tenant_id,r.id) AND NOT EXISTS (
    SELECT FROM data.role_department_scopes covered WHERE (covered.tenant_id,covered.source_id,covered.id,covered.api_code)=
      (s.tenant_id,s.source_id,chosen.group_id,s.api_code)))))
 AND r.editable AND NOT r.system_builtin AND NOT EXISTS (SELECT FROM data.iam_role_api_overrides o WHERE o.role_id=r.id)
 AND NOT EXISTS (SELECT FROM data.iam_user_role_bindings b WHERE b.role_id=r.id AND
    (b.group_id<>r.group_id OR b.user_id=current_setting('adms.actor_id',true)))
 AND NOT EXISTS (SELECT FROM data.iam_invitation_code_roles b JOIN data.iam_invitation_codes i
    ON (i.tenant_id,i.id)=(b.tenant_id,b.invitation_code_id) WHERE b.role_id=r.id AND i.target_group_id<>r.group_id);

CREATE VIEW data.delegable_role_feature_sources WITH (security_invoker=true,security_barrier=true) AS
 WITH RECURSIVE required(feature_key,prerequisite) AS (
    SELECT feature_key,parent_key FROM data.iam_feature_catalog WHERE parent_key IS NOT NULL
    UNION SELECT feature_key,depends_on_key FROM data.iam_feature_dependencies
 ), closure(feature_key,prerequisite) AS (
    SELECT feature_key,prerequisite FROM required
    UNION SELECT c.feature_key,r.prerequisite FROM closure c JOIN required r ON r.feature_key=c.prerequisite
 ), candidates AS (
 SELECT DISTINCT s.role_id,s.source_id,f.feature_key FROM data.role_delegation_sources s JOIN data.principal_role_features f
 ON (f.tenant_id,f.role_id)=(s.tenant_id,s.source_id) AND f.user_id=current_setting('adms.actor_id',true)
 JOIN data.assignable_package_features p USING(feature_key)
 WHERE NOT EXISTS (SELECT FROM data.iam_feature_api_links l WHERE l.feature_key=f.feature_key
    AND NOT EXISTS (SELECT FROM data.iam_role_effective_api_grants a WHERE a.role_id=s.source_id AND a.api_code=l.api_code))
 ) SELECT c.role_id,c.source_id,c.feature_key FROM candidates c WHERE NOT EXISTS (
   SELECT FROM closure d WHERE d.feature_key=c.feature_key AND NOT EXISTS (
     SELECT FROM candidates p WHERE (p.role_id,p.source_id)=(c.role_id,c.source_id) AND p.feature_key=d.prerequisite));

-- 列表展示去重，写入时仍需为本次全部变更找到共同的授权来源。
CREATE VIEW data.delegable_role_features WITH (security_invoker=true,security_barrier=true) AS
 SELECT DISTINCT role_id,feature_key FROM data.delegable_role_feature_sources;

CREATE FUNCTION api.set_role_features(p_id text,p_revision bigint,p_keys text[]) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid:=data.session_tenant(); rev bigint; previous text[]; next_keys text[]; apis text[];
 ts bigint:=(extract(epoch FROM clock_timestamp())*1000)::bigint;
BEGIN
 IF realm IS NULL OR nullif(current_setting('adms.actor_id',true),'') IS NULL THEN RAISE insufficient_privilege; END IF;
 IF p_revision IS NULL OR p_revision<1 OR p_keys IS NULL OR cardinality(p_keys)>512 OR
   cardinality(p_keys)<>(SELECT count(DISTINCT k) FROM unnest(p_keys) k) THEN RAISE invalid_parameter_value; END IF;
 -- 同租户的授权委派序列化；持有目标角色行锁直到受影响账号的版本与审计一起提交。
 PERFORM FROM data.tenants WHERE id=realm AND enabled FOR UPDATE;
 IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('iam:role:'||p_id,0));
 SELECT grant_revision INTO rev FROM data.iam_roles WHERE tenant_id=realm AND id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE no_data_found; END IF;
 -- 新增绑定受角色外键锁约束；锁住已有绑定和账号，直到会话版本同步完成。
 PERFORM FROM data.iam_user_role_bindings b JOIN data.iam_users u ON (u.tenant_id,u.id)=(b.tenant_id,b.user_id)
   WHERE b.role_id=p_id AND b.tenant_id=realm ORDER BY u.id,b.id FOR UPDATE OF u,b;
 PERFORM FROM data.iam_invitation_code_roles b JOIN data.iam_invitation_codes i
   ON (i.tenant_id,i.id)=(b.tenant_id,b.invitation_code_id)
   WHERE b.role_id=p_id AND b.tenant_id=realm ORDER BY i.id,b.id FOR SHARE OF i,b;
 IF NOT EXISTS(SELECT FROM data.role_delegation_sources WHERE role_id=p_id) THEN RAISE no_data_found; END IF;
 IF rev<>p_revision THEN RAISE EXCEPTION '角色授权已更新' USING ERRCODE='AD409'; END IF;
 previous:=ARRAY(SELECT feature_key FROM data.iam_role_feature_grants WHERE role_id=p_id ORDER BY 1);
 next_keys:=ARRAY(SELECT k FROM unnest(p_keys) k ORDER BY 1);
 IF cardinality(previous||next_keys)>0 AND NOT EXISTS (
    SELECT FROM data.delegable_role_feature_sources WHERE role_id=p_id GROUP BY source_id
    HAVING (previous||next_keys) <@ array_agg(feature_key::text)) THEN RAISE insufficient_privilege; END IF;
 IF EXISTS(SELECT FROM data.iam_feature_catalog f WHERE f.feature_key=ANY(next_keys) AND f.parent_key IS NOT NULL AND NOT f.parent_key=ANY(next_keys))
 OR EXISTS(SELECT FROM data.iam_feature_dependencies d WHERE d.feature_key=ANY(next_keys) AND NOT d.depends_on_key=ANY(next_keys)) THEN RAISE invalid_parameter_value; END IF;
 IF previous=next_keys THEN RETURN false; END IF;
 apis:=ARRAY(SELECT DISTINCT api_code FROM data.iam_feature_api_links WHERE feature_key=ANY(next_keys) ORDER BY 1);
 PERFORM api.replace_iam_role_feature_grants(p_id,next_keys,ts);
 PERFORM api.replace_iam_role_effective_api_grants(p_id,apis,ts);
 UPDATE data.iam_roles SET grant_revision=grant_revision+1,updated_at=ts WHERE tenant_id=realm AND id=p_id;
 PERFORM audit.append_command_audit('iam.role.features','iam_role',p_id,jsonb_build_object('before',previous,'after',next_keys,'revision',rev+1),ts);
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION api.set_role_features(text,bigint,text[]) FROM PUBLIC;
