-- 客户事件始终留在原租户。受托人只能从自己的日志读到真实操作的身份和时间。
CREATE TABLE audit.delegated_actor_log (
    event_id uuid PRIMARY KEY REFERENCES audit.audit_event(event_id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES data.tenants(id),
    actor_id text NOT NULL,
    subject_tenant_id uuid NOT NULL REFERENCES data.tenants(id),
    username text NOT NULL,
    action varchar(128) NOT NULL,
    created_at_ms bigint NOT NULL,
    CHECK (subject_tenant_id <> tenant_id)
);
CREATE INDEX delegated_actor_time ON audit.delegated_actor_log(tenant_id,actor_id,created_at_ms DESC);
ALTER TABLE audit.delegated_actor_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.delegated_actor_log FORCE ROW LEVEL SECURITY;
CREATE POLICY delegated_actor_write ON audit.delegated_actor_log FOR INSERT
    WITH CHECK (subject_tenant_id=data.session_tenant());
CREATE POLICY delegated_actor_read ON audit.delegated_actor_log FOR SELECT USING (
    tenant_id=data.session_tenant() AND actor_id=nullif(current_setting('adms.actor_id',true),'')
    AND (SELECT api.audit_reader_is_admin()) IS NOT NULL
);

CREATE FUNCTION audit.record_delegated_actor() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    INSERT INTO audit.delegated_actor_log(event_id,tenant_id,actor_id,subject_tenant_id,username,action,created_at_ms)
    VALUES(NEW.event_id,NEW.actor_tenant_id,NEW.actor_id,NEW.tenant_id,
        format('[%s]%s([%s]%s)',NEW.actor_tenant_code,NEW.actor_login_name,NEW.subject_tenant_code,NEW.subject_login_name),
        NEW.action,NEW.created_at_ms);
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION audit.record_delegated_actor() FROM PUBLIC;
CREATE TRIGGER record_delegated_actor AFTER INSERT OR UPDATE OF business_consent_id ON audit.audit_event
    FOR EACH ROW WHEN (NEW.business_consent_id IS NOT NULL AND NEW.actor_tenant_id <> NEW.tenant_id)
    EXECUTE FUNCTION audit.record_delegated_actor();

-- 运营账号不能用审计辖区读取客户日志，当前请求须持有日志功能及实际接口。
CREATE FUNCTION api.can_audit_customer(customer uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM data.platform_administrators a JOIN data.tenants c ON c.id=customer AND NOT c.is_system
        WHERE a.id=current_setting('adms.actor_id',true) AND data.session_tenant() IS NULL)
       OR (data.has_jurisdiction(customer,current_setting('adms.actor_id',true),'audit')
        AND EXISTS (SELECT FROM data.tenants s WHERE s.id=data.session_tenant() AND s.is_system AND s.enabled)
        AND api.audit_reader_is_admin() IS NOT NULL
        AND NOT EXISTS (SELECT FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON r.id=b.role_id AND r.status
            JOIN data.iam_role_feature_grants f ON f.role_id=r.id
            WHERE b.user_id=current_setting('adms.actor_id',true) AND b.tenant_id=data.session_tenant()
              AND f.feature_key LIKE 'feature.system.customer-operations.%'))
$$;
REVOKE ALL ON FUNCTION api.can_audit_customer(uuid) FROM PUBLIC;
CREATE POLICY customer_audit_read ON audit.audit_event FOR SELECT USING (api.can_audit_customer(tenant_id));

CREATE OR REPLACE VIEW data.audit_logs WITH (security_barrier=true) AS
SELECT
  event.event_id::text AS id,
  COALESCE(event.level, 'INFO') AS level,
  COALESCE(NULLIF(event.source, ''), 'backend')::VARCHAR AS source,
  COALESCE(NULLIF(NULLIF(event.source_name, ''), '-'),
    NULLIF(event.source, ''), '后端服务')::VARCHAR AS source_name,
  event.action AS event_type,
  COALESCE(event.summary, event.action) AS summary,
  COALESCE('[' || event.actor_tenant_code || ']' || event.actor_login_name || coalesce('([' || event.subject_tenant_code || ']' || event.subject_login_name || ')',''), NULLIF(event.actor_name, ''), NULLIF(event.actor_id,''), CASE WHEN event.detail->>'actorType'='system' THEN 'System' END)::VARCHAR AS username,
  event.ip,
  event.detail::text AS detail,
  event.created_at_ms AS timestamp,
  event.fingerprint,
  event.related_resource
FROM audit.audit_event AS event
WHERE api.can_audit_customer(event.tenant_id) OR (event.tenant_id=data.session_tenant() AND CASE (SELECT api.audit_reader_is_admin())
  WHEN true THEN true
  WHEN false THEN event.actor_tenant_id=event.tenant_id AND event.actor_id=nullif(current_setting('adms.actor_id',true),'')
  ELSE false END)
UNION ALL
SELECT event_id::text,'INFO'::varchar,'backend'::varchar,'后端服务'::varchar,action,
    action::varchar,username::varchar,NULL::varchar(128),'{}'::text,created_at_ms,NULL::varchar(255),NULL::varchar(128)
FROM audit.delegated_actor_log
WHERE tenant_id=data.session_tenant() AND actor_id=nullif(current_setting('adms.actor_id',true),'')
    AND (SELECT api.audit_reader_is_admin()) IS NOT NULL;
