-- 后台从 SNMP 权威接收的是登记设备 ID。仅无登录 owner 能读取此路由，保留已删除 ID 防止迟到事件归属改变。
CREATE SCHEMA alert_internal;
REVOKE ALL ON SCHEMA alert_internal FROM PUBLIC;
CREATE TABLE alert_internal.device_origin (
  device_id text PRIMARY KEY, tenant_id uuid NOT NULL, UNIQUE (tenant_id,device_id)
);
CREATE FUNCTION alert_internal.register_origin() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  IF TG_OP='INSERT' THEN
    INSERT INTO alert_internal.device_origin(device_id,tenant_id) VALUES (NEW.id,NEW.tenant_id);
  ELSIF (NEW.id,NEW.tenant_id) IS DISTINCT FROM (OLD.id,OLD.tenant_id) THEN
    RAISE EXCEPTION '设备归属不可更改' USING ERRCODE='23514';
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER alert_device_origin AFTER INSERT OR UPDATE OF id,tenant_id ON data.devices
FOR EACH ROW EXECUTE FUNCTION alert_internal.register_origin();
-- 日期迁移在干净数据库的 seed 前执行；拒绝悄悄漏掉已有设备。
DO $$ DECLARE realm uuid; prior text:=coalesce(current_setting('adms.tenant_id',true),''); BEGIN
  FOR realm IN SELECT id FROM data.tenants LOOP
    PERFORM set_config('adms.tenant_id',realm::text,true);
    INSERT INTO alert_internal.device_origin SELECT id,tenant_id FROM data.devices WHERE tenant_id=realm;
  END LOOP;
  PERFORM set_config('adms.tenant_id',prior,true);
END $$;
ALTER TABLE data.alerts ADD COLUMN tenant_id uuid NOT NULL DEFAULT data.session_tenant() REFERENCES data.tenants(id),
  ALTER COLUMN device_id SET NOT NULL,
  ADD FOREIGN KEY (tenant_id,device_id) REFERENCES alert_internal.device_origin(tenant_id,device_id);
ALTER TABLE data.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.alerts FORCE ROW LEVEL SECURITY;
CREATE POLICY alert_realm ON data.alerts USING (tenant_id=data.session_tenant());
CREATE INDEX alert_device_time ON data.alerts(tenant_id,device_id,event_time DESC,id DESC);
-- 运行角色拥有基表 SELECT，故授权必须在基表生效，不能只靠业务视图。
CREATE POLICY alert_device_reader ON data.alerts AS RESTRICTIVE FOR SELECT USING (
  (nullif(current_setting('adms.actor_id',true),'') IS NULL AND current_user=(
    SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='data.alerts'::regclass))
  OR (EXISTS (SELECT FROM data.user_resources g WHERE g.tenant_id=alerts.tenant_id
       AND g.device_id=alerts.device_id AND g.user_id=nullif(current_setting('adms.actor_id',true),''))
      AND EXISTS (SELECT FROM data.principal_effective_apis a
       WHERE a.user_id=nullif(current_setting('adms.actor_id',true),'')
         AND a.api_code IN ('GET:/api/v1/alerts/records','GET:/api/v1/alerts/live/bootstrap','GET:/api/v1/alerts/{id}')))
);
CREATE VIEW data.visible_device_alerts WITH (security_barrier=true,security_invoker=true) AS
SELECT * FROM data.alerts WHERE nullif(current_setting('adms.actor_id',true),'') IS NOT NULL;
