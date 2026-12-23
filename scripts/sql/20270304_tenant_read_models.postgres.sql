-- 同事务推进租户公告版本，避免其他租户的工作台和部门目录一同失效。
ALTER TABLE data.directory_versions ADD COLUMN notice_revision bigint NOT NULL DEFAULT 0;
CREATE FUNCTION data.advance_notice_revision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE previous uuid; current_realm uuid;
BEGIN
    IF TG_OP <> 'INSERT' THEN previous := OLD.tenant_id; END IF;
    IF TG_OP <> 'DELETE' THEN current_realm := NEW.tenant_id; END IF;
    INSERT INTO data.directory_versions(tenant_id,revision,notice_revision)
        SELECT id,1,1 FROM data.tenants WHERE id IN (previous,current_realm) ORDER BY id
        ON CONFLICT(tenant_id) DO UPDATE SET notice_revision=data.directory_versions.notice_revision+1;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.advance_notice_revision() FROM PUBLIC;
CREATE TRIGGER dashboard_notices AFTER INSERT OR UPDATE OR DELETE ON data.tenant_notices
    FOR EACH ROW EXECUTE FUNCTION data.advance_notice_revision();

-- 回执只使收件人自己的未读列表失效，避免广播公告引发全租户反复重建。
CREATE TABLE data.inbox_versions (
    tenant_id uuid NOT NULL,
    user_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision>0),
    PRIMARY KEY (tenant_id,user_id),
    FOREIGN KEY (tenant_id,user_id) REFERENCES data.iam_users(tenant_id,id) ON DELETE CASCADE
);
ALTER TABLE data.inbox_versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_inbox ON data.inbox_versions FOR SELECT USING (
    tenant_id=data.session_tenant() AND user_id=current_setting('adms.actor_id',true)
);
CREATE FUNCTION data.advance_inbox() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    INSERT INTO data.inbox_versions(tenant_id,user_id,revision)
        SELECT tenant_id,id,1 FROM data.iam_users
        WHERE (tenant_id,id) IN ((OLD.tenant_id,OLD.user_id),(NEW.tenant_id,NEW.user_id))
        ORDER BY tenant_id,id
        ON CONFLICT(tenant_id,user_id) DO UPDATE SET revision=data.inbox_versions.revision+1;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION data.advance_inbox() FROM PUBLIC;
CREATE TRIGGER inbox_receipt AFTER INSERT OR UPDATE OR DELETE ON data.tenant_notice_receipts
    FOR EACH ROW EXECUTE FUNCTION data.advance_inbox();
