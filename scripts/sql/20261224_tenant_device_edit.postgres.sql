-- 两次校验分别保护编辑前的资源读取和实际写入。所有锁在审计提交后一起释放。
CREATE FUNCTION api.lock_assigned_device_edit(p_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NOT EXISTS (SELECT FROM data.principal_role_features f
   JOIN data.iam_role_effective_api_grants g ON g.role_id=f.role_id
   JOIN data.iam_feature_api_links l ON (l.feature_key,l.api_code)=(f.feature_key,g.api_code)
   WHERE f.tenant_id=data.session_tenant() AND f.user_id=nullif(current_setting('adms.actor_id',true),'')
     AND f.feature_key='feature.my-assets.device-management.manage' AND g.api_code='PUT:/api/v1/my-assets/devices/{id}') THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('assets:device:'||p_id,0));
 RETURN EXISTS (SELECT FROM data.devices d JOIN data.user_resources g ON (g.tenant_id,g.device_id)=(d.tenant_id,d.id)
   WHERE d.tenant_id=data.session_tenant() AND d.id=p_id AND g.user_id=nullif(current_setting('adms.actor_id',true),'')
   FOR UPDATE OF d FOR SHARE OF g);
END; $$;
CREATE FUNCTION api.update_assigned_device(text,text,text,text,integer,text,text,text,text,boolean,text,text,text,text,text,text,text,bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NOT api.lock_assigned_device_edit($1) THEN RETURN false; END IF;
 RETURN api.update_device($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18);
END; $$;
REVOKE ALL ON FUNCTION api.lock_assigned_device_edit(text),api.update_assigned_device(text,text,text,text,integer,text,text,text,text,boolean,text,text,text,text,text,text,text,bigint) FROM PUBLIC;
