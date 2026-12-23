-- 界面通过会话状态发现跨用户的资产归属、部门和辖区变化。该版本仅控制页面刷新。
CREATE TABLE data.workspace_revisions (
    tenant_id uuid PRIMARY KEY REFERENCES data.tenants(id) ON DELETE CASCADE,
    revision bigint NOT NULL CHECK (revision>0)
);
ALTER TABLE data.workspace_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE data.workspace_revisions FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_revision_maintainer ON data.workspace_revisions TO CURRENT_USER USING (true) WITH CHECK (true);
REVOKE ALL ON data.workspace_revisions FROM PUBLIC;
CREATE FUNCTION data.advance_workspace_revision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid;
BEGIN
    IF TG_OP='DELETE' THEN realm:=OLD.tenant_id; ELSE realm:=NEW.tenant_id; END IF;
    INSERT INTO data.workspace_revisions(tenant_id,revision)
        SELECT realm,1 WHERE EXISTS (SELECT FROM data.tenants WHERE id=realm)
        ON CONFLICT(tenant_id) DO UPDATE SET revision=data.workspace_revisions.revision+1;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.advance_workspace_revision() FROM PUBLIC;
CREATE TRIGGER device_workspace_revision AFTER UPDATE ON data.devices FOR EACH ROW
    WHEN (NEW.ownership_version IS DISTINCT FROM OLD.ownership_version) EXECUTE FUNCTION data.advance_workspace_revision();
CREATE TRIGGER device_workspace_membership AFTER INSERT OR DELETE ON data.devices FOR EACH ROW
    EXECUTE FUNCTION data.advance_workspace_revision();
CREATE TRIGGER department_workspace_revision AFTER UPDATE ON data.iam_user_groups FOR EACH ROW
    WHEN (NEW.dept_version IS DISTINCT FROM OLD.dept_version) EXECUTE FUNCTION data.advance_workspace_revision();
CREATE FUNCTION api.workspace_revision() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT concat_ws('.',coalesce(w.revision,0),u.jurisdiction_version,t.session_epoch)
    FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id AND t.enabled
    LEFT JOIN data.workspace_revisions w ON w.tenant_id=t.id
    WHERE u.id=current_setting('adms.actor_id',true) AND u.status
      AND (u.tenant_id=data.session_tenant() OR (data.session_tenant() IS NULL AND t.is_system AND u.bootstrap_admin))
$$;
REVOKE ALL ON FUNCTION api.workspace_revision() FROM PUBLIC;
