-- 应用公开属性和凭据分开：这个名册不存明文或摘要，也不签发调用权。
CREATE TABLE data.personal_apps (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, owner_id text NOT NULL,
    access_key uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100 AND name !~ '[[:cntrl:]]'),
    description text CHECK (length(description)<=200), enabled boolean NOT NULL DEFAULT true,
    expires_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz,
    FOREIGN KEY (tenant_id,owner_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE
);
CREATE INDEX personal_apps_owner_page ON data.personal_apps(tenant_id,owner_id,id DESC);
ALTER TABLE data.personal_apps ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.personal_apps FORCE ROW LEVEL SECURITY;
CREATE POLICY personal_app_owner ON data.personal_apps TO CURRENT_USER
    USING (tenant_id=data.session_tenant() AND owner_id=current_setting('adms.actor_id',true))
    WITH CHECK (tenant_id=data.session_tenant() AND owner_id=current_setting('adms.actor_id',true));

-- 列表和详情沿用同一投影。详情不可见时返回 NULL；列表总数在同一语句内计算，不计其他账号。
CREATE FUNCTION api.personal_app_directory(p_id uuid,p_search text,p_status integer,p_limit integer,p_offset bigint) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text:=current_setting('adms.actor_id',true); realm uuid:=data.session_tenant(); login text; result jsonb;
BEGIN
    IF p_search IS NULL OR length(p_search)>200 OR p_search ~ '[[:cntrl:]]' OR p_status NOT IN (1,2)
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000000 THEN RAISE invalid_parameter_value; END IF;
    SELECT u.username INTO login FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
        WHERE u.tenant_id=realm AND u.id=actor AND u.status AND NOT u.bootstrap_admin AND EXISTS
        (SELECT FROM data.principal_effective_apis e WHERE e.user_id=u.id AND e.api_code=CASE WHEN p_id IS NULL THEN 'GET:/api/v1/open/app' ELSE 'GET:/api/v1/open/app/{id}' END);
    IF NOT FOUND OR NOT row_security_active('data.personal_apps') THEN RAISE insufficient_privilege; END IF;
    WITH visible AS MATERIALIZED (SELECT a.* FROM data.personal_apps a WHERE a.tenant_id=realm AND a.owner_id=actor
        AND (p_id IS NULL OR a.id=p_id) AND (p_status IS NULL OR a.enabled=(p_status=1))
        AND (p_search='' OR strpos(lower(a.name),lower(p_search))>0 OR strpos(lower(a.description),lower(p_search))>0)),
    entries AS (SELECT id,jsonb_build_object('id',id,'name',name,'description',description,'accessKey',access_key,'expireTime',expires_at,
        'status',CASE WHEN enabled THEN 1 ELSE 2 END,'createUserString',login,'createTime',created_at,'updateUserString',CASE WHEN updated_at IS NOT NULL THEN login END,'updateTime',updated_at,'disabled',false) AS item
        FROM visible ORDER BY id DESC LIMIT p_limit OFFSET p_offset)
    SELECT CASE WHEN p_id IS NOT NULL THEN (SELECT item FROM entries) ELSE jsonb_build_object('total',(SELECT count(*) FROM visible),
        'list',coalesce((SELECT jsonb_agg(item ORDER BY id DESC) FROM entries),'[]'::jsonb)) END INTO result;
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION api.personal_app_directory(uuid,text,integer,integer,bigint) FROM PUBLIC;
