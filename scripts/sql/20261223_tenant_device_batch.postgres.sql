-- 两个条件分开：普通管理角色可改分组，只有拥有当前套餐管理权的内置租户管理员可删除。
CREATE VIEW data.device_batch_authority WITH (security_barrier=true,security_invoker=true) AS
 SELECT r.system_builtin AND r.code='admin' AS may_delete
 FROM data.principal_role_features f
 JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
 JOIN data.iam_role_effective_api_grants a ON a.role_id=f.role_id
 JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,a.api_code)
 WHERE f.tenant_id=data.session_tenant() AND f.user_id=nullif(current_setting('adms.actor_id',true),'')
   AND f.feature_key='feature.my-assets.device-management.manage' AND a.api_code='POST:/api/v1/my-assets/devices/batch';

CREATE FUNCTION api.batch_assigned_devices(p_ids text[],p_action text,p_group text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE target text; realm uuid:=data.session_tenant(); actor text:=nullif(current_setting('adms.actor_id',true),'');
BEGIN
 IF p_ids IS NULL OR cardinality(p_ids) NOT BETWEEN 1 AND 500 OR array_ndims(p_ids)<>1
    OR (SELECT count(DISTINCT id) FROM unnest(p_ids) id)<>cardinality(p_ids)
    OR p_action IS NULL OR p_action NOT IN ('group','delete')
    OR (p_action='delete' AND p_group IS NOT NULL) OR (p_action='group' AND coalesce(length(btrim(p_group)),0) NOT BETWEEN 1 AND 128)
 THEN RAISE EXCEPTION 'invalid batch' USING ERRCODE='22023'; END IF;
 IF NOT EXISTS(SELECT FROM data.device_batch_authority WHERE p_action='group' OR may_delete) THEN
    RAISE EXCEPTION 'batch forbidden' USING ERRCODE='42501'; END IF;
 IF p_action='group' AND NOT EXISTS(SELECT FROM data.device_groups WHERE tenant_id=realm AND name=p_group FOR KEY SHARE) THEN
    RAISE EXCEPTION 'group unavailable' USING ERRCODE='23503'; END IF;
 FOR target IN SELECT id FROM unnest(p_ids) id ORDER BY id LOOP
    PERFORM pg_advisory_xact_lock(hashtextextended('assets:device:'||target,0));
    IF NOT EXISTS(SELECT FROM data.devices d JOIN data.user_resources g ON (g.tenant_id,g.device_id)=(d.tenant_id,d.id)
       WHERE d.tenant_id=realm AND d.id=target AND g.user_id=actor FOR UPDATE OF d FOR SHARE OF g) THEN
       RAISE EXCEPTION 'device unavailable' USING ERRCODE='P0002'; END IF;
    IF p_action='group' THEN UPDATE data.devices SET group_name=p_group WHERE tenant_id=realm AND id=target;
    ELSIF NOT api.delete_device(target) THEN RAISE EXCEPTION 'device unavailable' USING ERRCODE='P0002'; END IF;
 END LOOP;
 RETURN cardinality(p_ids);
END; $$;
REVOKE ALL ON FUNCTION api.batch_assigned_devices(text[],text,text) FROM PUBLIC;
