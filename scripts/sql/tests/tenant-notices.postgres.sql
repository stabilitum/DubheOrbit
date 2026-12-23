-- 普通读角色验证行级策略；数据和角色只存在于 CI 独立集群内。
BEGIN;
SET LOCAL search_path=data,pg_catalog;
CREATE ROLE notices_reader NOSUPERUSER NOBYPASSRLS;
CREATE ROLE notices_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api,audit TO notices_owner;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO notices_owner;
ALTER TABLE data.tenant_notices OWNER TO notices_owner;
ALTER TABLE data.tenant_notice_receipts OWNER TO notices_owner;
ALTER FUNCTION api.mark_notice_read(uuid) OWNER TO notices_owner;
ALTER FUNCTION api.publish_tenant_notice(text,text,text,text) OWNER TO notices_owner;
GRANT EXECUTE ON FUNCTION audit.append_command_audit(text,text,text,jsonb,bigint) TO notices_owner;
GRANT EXECUTE ON FUNCTION data.write_notice_receipt(uuid,data.business_consents),data.session_tenant() TO notices_owner;
GRANT USAGE ON SCHEMA data,api TO notices_reader;
GRANT EXECUTE ON FUNCTION data.session_tenant() TO notices_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO notices_reader;
GRANT EXECUTE ON FUNCTION api.mark_notice_read(uuid) TO notices_reader;
GRANT EXECUTE ON FUNCTION api.publish_tenant_notice(text,text,text,text) TO notices_reader;
INSERT INTO tenants(code,name,package_id) SELECT 'notice-b','乙',package_id FROM tenants WHERE code='default';
DO $$
DECLARE realm record; suffix text;
BEGIN
    FOR realm IN SELECT * FROM tenants WHERE code IN ('default','notice-b') LOOP
        suffix:=realm.code;
        PERFORM set_config('adms.tenant_id',realm.id::text,true);
        INSERT INTO iam_users(id,username,created_at,updated_at) VALUES ('qa-reader-'||suffix,'读者'||suffix,0,0);
        INSERT INTO iam_user_groups(id,code,name,path,depth,created_at,updated_at) VALUES ('qa-group-'||suffix,'qa','部门','/qa',0,0,0);
        INSERT INTO iam_roles(id,name,code,group_id,created_at,updated_at) VALUES ('qa-role-'||suffix,'读者','reader','qa-group-'||suffix,0,0);
        INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES ('qa-reader-'||suffix,'qa-role-'||suffix,'qa-group-'||suffix,0);
        INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES ('qa-role-'||suffix,'feature.dashboard.view',0);
        INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES ('qa-role-'||suffix,'GET:/api/v1/notices',0),('qa-role-'||suffix,'POST:/api/v1/notices/{id}/read',0);
        INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES ('qa-role-'||suffix,'GET:/api/v1/dashboard/overview',0);
    END LOOP;
    PERFORM set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='default'),true);
    INSERT INTO iam_users(id,username,created_at,updated_at) VALUES ('qa-second','另一个读者',0,0);
    INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES ('qa-second','qa-role-default','qa-group-default',0);
    INSERT INTO iam_users(id,username,created_at,updated_at) VALUES ('qa-author','发布者',0,0);
    INSERT INTO iam_roles(id,name,code,group_id,created_at,updated_at) VALUES ('qa-publish','发布','publish','qa-group-default',0,0);
    INSERT INTO iam_user_role_bindings(user_id,role_id,group_id,created_at) VALUES ('qa-author','qa-publish','qa-group-default',0);
    INSERT INTO iam_role_feature_grants(role_id,feature_key,created_at) VALUES ('qa-publish','feature.dashboard.notice.publish',0);
    INSERT INTO iam_role_effective_api_grants(role_id,api_code,created_at) VALUES ('qa-publish','POST:/api/v1/notices',0);
    INSERT INTO iam_user_group_members(user_id,group_id,created_at) VALUES ('qa-reader-default','qa-group-default',0);
END $$;
SET LOCAL ROLE notices_reader;
SELECT set_config('adms.actor_id','qa-author',true);
DO $$ DECLARE dept uuid; broadcast uuid; BEGIN
    IF api.publish_tenant_notice('全体','正文','all',NULL) IS NULL
        OR api.publish_tenant_notice('部门','正文','department','qa-group-default') IS NULL
        OR api.publish_tenant_notice('指定','正文','user','qa-reader-default') IS NULL
        OR api.publish_tenant_notice('私信','正文','user','qa-author') IS NULL THEN RAISE EXCEPTION '合法投递失败'; END IF;
    IF api.publish_tenant_notice('跨租户','正文','user','qa-reader-notice-b') IS NOT NULL THEN RAISE EXCEPTION '跨租户投递成功'; END IF;
    ASSERT (SELECT notice_revision >= 4 FROM directory_versions WHERE tenant_id=data.session_tenant());
    PERFORM set_config('adms.actor_id','qa-reader-default',true);
    IF (SELECT overview FROM current_dashboard_overview) IS DISTINCT FROM '{"scope":"tenant","notices":3,"features":1,"roles":1}'::jsonb THEN RAISE EXCEPTION '个人统计含有未授权的数据'; END IF;
    IF (SELECT count(*) FROM tenant_notices) <> 3 THEN RAISE EXCEPTION '公告受众错误'; END IF;
    SELECT id INTO STRICT dept FROM tenant_notices WHERE title='部门';
    SELECT id INTO STRICT broadcast FROM tenant_notices WHERE title='全体';
    IF NOT api.mark_notice_read(dept) OR NOT api.mark_notice_read(broadcast) THEN RAISE EXCEPTION '合法已读失败'; END IF;
    IF NOT api.mark_notice_read(dept) OR (SELECT count(*) FROM tenant_notice_receipts)<>2 THEN RAISE EXCEPTION '重复已读产生重复回执'; END IF;
    ASSERT (SELECT revision FROM inbox_versions)=2;
    PERFORM set_config('adms.actor_id','qa-second',true);
    ASSERT NOT EXISTS (SELECT FROM inbox_versions);
    IF EXISTS (SELECT FROM tenant_notice_receipts) OR api.mark_notice_read(dept) THEN RAISE EXCEPTION '其他用户的状态或受众泄露'; END IF;
    IF NOT api.mark_notice_read(broadcast) THEN RAISE EXCEPTION '同租户同一公告的独立回执失败'; END IF;
    ASSERT (SELECT revision FROM inbox_versions)=1;
    PERFORM set_config('adms.actor_id','qa-reader-default',true);
    IF api.publish_tenant_notice('越权','正文','all',NULL) IS NOT NULL THEN RAISE EXCEPTION '只读用户发布成功'; END IF;
    PERFORM set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='notice-b'),true);
    IF EXISTS (SELECT FROM current_dashboard_overview) THEN RAISE EXCEPTION '身份和租户不匹配仍返回统计'; END IF;
    PERFORM set_config('adms.actor_id','qa-reader-notice-b',true);
    IF (SELECT overview->>'notices' FROM current_dashboard_overview) IS DISTINCT FROM '0' THEN RAISE EXCEPTION '空收件箱统计错误'; END IF;
    IF api.mark_notice_read(dept) OR EXISTS (SELECT FROM tenant_notice_receipts) THEN RAISE EXCEPTION '跨租户读写回执'; END IF;
    IF EXISTS (SELECT FROM tenant_notices) THEN RAISE EXCEPTION '跨租户读取成功'; END IF;
END $$;
RESET ROLE;
DELETE FROM iam_user_group_members WHERE user_id='qa-reader-default';
SET LOCAL ROLE notices_reader;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM tenants WHERE code='default'),true),set_config('adms.actor_id','qa-reader-default',true);
DO $$ BEGIN
    IF (SELECT count(*) FROM tenant_notice_receipts) <> 1 THEN RAISE EXCEPTION '撤销部门后仍能读取其回执'; END IF;
    IF (SELECT count(*) FROM tenant_notices) <> 2 THEN RAISE EXCEPTION '撤销部门后仍能阅读部门公告'; END IF;
    PERFORM set_config('adms.tenant_id','',true);
    IF EXISTS (SELECT FROM tenant_notices) THEN RAISE EXCEPTION '无租户上下文仍返回数据'; END IF;
    IF EXISTS (SELECT FROM current_dashboard_overview) THEN RAISE EXCEPTION '无租户上下文仍返回个人统计'; END IF;
    PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
    -- 平台统计视图按调用者身份读 IAM；平台域需显式作用域，租户用户不会经过此分支。
    PERFORM set_config('adms.platform_scope','true',true);
    IF (SELECT overview FROM current_dashboard_overview) IS DISTINCT FROM jsonb_build_object('scope','platform','enabledTenants',(SELECT count(*) FROM tenants WHERE enabled AND NOT is_system),'disabledTenants',(SELECT count(*) FROM tenants WHERE NOT enabled AND NOT is_system),'packages',(SELECT count(*) FROM tenant_packages)) THEN RAISE EXCEPTION '平台统计范围错误'; END IF;
END $$;
ROLLBACK;
