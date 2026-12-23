-- 租户归属在写入时取自可信事务。平台及未绑定租户的系统事件不出现在租户视图。
ALTER TABLE audit.audit_event ADD COLUMN tenant_id uuid DEFAULT data.session_tenant() REFERENCES data.tenants(id);
-- 事件归属与操作者归属分开。按写入时的可信主体保存快照，之后的改码、改名不重写历史。
ALTER TABLE audit.audit_event ADD COLUMN actor_tenant_id uuid REFERENCES data.tenants(id),
  ADD COLUMN actor_tenant_code text, ADD COLUMN actor_login_name text;
CREATE FUNCTION audit.snapshot_event_actor() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
  IF NEW.actor_id IS NOT NULL THEN
    SELECT u.tenant_id,t.code,u.username INTO NEW.actor_tenant_id,NEW.actor_tenant_code,NEW.actor_login_name
    FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id
    WHERE u.id=NEW.actor_id AND (t.id=NEW.tenant_id OR (t.is_system AND
      (NEW.tenant_id IS NULL OR current_setting('adms.platform_scope',true)='true')));
  END IF;
  RETURN NEW;
END; $$;
CREATE TRIGGER snapshot_event_actor BEFORE INSERT ON audit.audit_event
FOR EACH ROW EXECUTE FUNCTION audit.snapshot_event_actor();
CREATE INDEX audit_tenant_time ON audit.audit_event (tenant_id,created_at_ms DESC,event_id DESC);
ALTER TABLE audit.audit_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_event FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_realm ON audit.audit_event USING (tenant_id IS NOT DISTINCT FROM data.session_tenant())
  WITH CHECK (tenant_id IS NOT DISTINCT FROM data.session_tenant());
-- 干净安装不迁入历史事件；没有可验证归属的旧数据不能参与租户查询。
ALTER TABLE data.audit_logs_legacy ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.audit_logs_legacy FORCE ROW LEVEL SECURITY;
-- 只解析当前会话，不能传入任意用户枚举权限。无授权返回 NULL，普通审计角色返回 false。
CREATE FUNCTION api.audit_reader_is_admin() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path=pg_catalog AS $$
  SELECT bool_or(r.system_builtin AND r.code='admin' AND NOT (r.assignable OR r.editable OR r.deletable))
  FROM data.principal_role_features f
  JOIN data.iam_roles r ON (r.tenant_id,r.id)=(f.tenant_id,f.role_id)
  JOIN data.iam_user_role_bindings b ON (b.tenant_id,b.user_id,b.role_id,b.group_id)=(f.tenant_id,f.user_id,r.id,r.group_id)
  JOIN data.iam_user_group_members m ON (m.tenant_id,m.user_id,m.group_id)=(b.tenant_id,b.user_id,b.group_id)
  JOIN data.tenants t ON t.id=f.tenant_id AND t.enabled
  WHERE f.tenant_id=data.session_tenant() AND f.user_id=nullif(current_setting('adms.actor_id',true),'')
    AND f.feature_key='feature.system.audit-log.view'
$$;
REVOKE ALL ON FUNCTION api.audit_reader_is_admin() FROM PUBLIC;
DROP VIEW data.audit_logs;
CREATE VIEW data.audit_logs WITH (security_barrier=true) AS
SELECT
  event.event_id::text AS id,
  COALESCE(event.level, 'INFO') AS level,
  COALESCE(NULLIF(event.source, ''), 'backend')::VARCHAR AS source,
  COALESCE(NULLIF(NULLIF(event.source_name, ''), '-'),
    NULLIF(event.source, ''), '后端服务')::VARCHAR AS source_name,
  event.action AS event_type,
  COALESCE(event.summary, event.action) AS summary,
  COALESCE('[' || event.actor_tenant_code || ']' || event.actor_login_name, NULLIF(event.actor_name, ''), NULLIF(event.actor_id,''), CASE WHEN event.detail->>'actorType'='system' THEN 'System' END)::VARCHAR AS username,
  event.ip,
  event.detail::text AS detail,
  event.created_at_ms AS timestamp,
  event.fingerprint,
  event.related_resource
FROM audit.audit_event AS event
WHERE event.tenant_id=data.session_tenant() AND CASE (SELECT api.audit_reader_is_admin())
  WHEN true THEN true
  WHEN false THEN event.actor_tenant_id=event.tenant_id AND event.actor_id=nullif(current_setting('adms.actor_id',true),'')
  ELSE false END;
