BEGIN;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true);
INSERT INTO data.tenant_package_features(package_id,feature_key) SELECT id,'feature.system.personal-apps.view' FROM data.tenant_packages WHERE code='default' ON CONFLICT DO NOTHING;
SELECT tenant_id AS a,principal_id AS alice FROM api.provision_tenant('apps-a','应用甲',(SELECT id FROM data.tenant_packages WHERE code='default'),'apps-alice') \gset
SELECT tenant_id AS b,principal_id AS bob FROM api.provision_tenant('apps-b','应用乙',(SELECT id FROM data.tenant_packages WHERE code='default'),'apps-bob') \gset
INSERT INTO data.iam_users(tenant_id,id,username,created_at,updated_at) VALUES(:'a','qa-app-peer','apps-peer',0,0);
INSERT INTO data.personal_apps(tenant_id,owner_id,name,description) VALUES(:'a',:'alice','读取器','目录_%') RETURNING id AS mine \gset
INSERT INTO data.personal_apps(tenant_id,owner_id,name) VALUES(:'a','qa-app-peer','同租户其他人的应用') RETURNING id AS peer \gset
INSERT INTO data.personal_apps(tenant_id,owner_id,name) VALUES(:'b',:'bob','跨租户应用') RETURNING id AS other \gset
SELECT set_config('qa.mine',:'mine',true),set_config('qa.peer',:'peer',true),set_config('qa.other',:'other',true);
SELECT set_config('qa.version',u.authz_version::text,true),set_config('qa.epoch',t.session_epoch::text,true) FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id WHERE u.id=:'alice';
CREATE ROLE apps_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA api,data TO apps_client;
GRANT EXECUTE ON FUNCTION data.session_tenant(),api.personal_app_directory(uuid,text,integer,integer,bigint),api.personal_app_detail(uuid) TO apps_client;
GRANT SELECT ON data.personal_apps,data.personal_app_keys TO apps_client;
GRANT EXECUTE ON FUNCTION api.change_personal_app_key(text,uuid,text,text,text,bigint,bigint,bigint) TO apps_client;
GRANT EXECUTE ON FUNCTION api.read_personal_app_identity(uuid,text,text) TO apps_client;
SET LOCAL ROLE apps_client;
SELECT set_config('adms.actor_id',:'alice',true),set_config('adms.tenant_id',:'a',true);
DO $$ DECLARE page jsonb; detail jsonb; BEGIN
    page:=api.personal_app_directory(NULL,'',NULL,1,0);
    detail:=api.personal_app_directory(current_setting('qa.mine')::uuid,'',NULL,1,0);
    IF page->>'total' IS DISTINCT FROM '1' OR page#>'{list,0}' IS DISTINCT FROM detail OR detail->>'name' IS DISTINCT FROM '读取器' OR detail ?| ARRAY['tenant_id','tenantId','owner_id','secretKey','digest'] THEN RAISE EXCEPTION '名册归属或投影不正确'; END IF;
    IF api.personal_app_directory(NULL,'_%',1,1,1) IS DISTINCT FROM '{"list":[],"total":1}'::jsonb OR api.personal_app_directory(NULL,'%',2,1,0)->>'total'<>'0' THEN RAISE EXCEPTION '分页或状态不正确'; END IF;
    IF api.personal_app_directory(current_setting('qa.peer')::uuid,'',NULL,1,0) IS NOT NULL OR api.personal_app_directory(current_setting('qa.other')::uuid,'',NULL,1,0) IS NOT NULL OR EXISTS(SELECT FROM data.personal_apps) THEN RAISE EXCEPTION '其他应用可见或名册可被直接读取'; END IF;
END $$;
RESET ROLE;
SET LOCAL ROLE apps_client;
DO $$ BEGIN
    BEGIN PERFORM api.change_personal_app_key('issue',gen_random_uuid(),repeat('a',43),'只读不能建',NULL,NULL,current_setting('qa.version')::bigint,current_setting('qa.epoch')::bigint); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
-- 另开带管理授权的租户；原只读租户不改变角色或会话。
INSERT INTO data.tenant_package_features(package_id,feature_key) SELECT id,'feature.system.personal-apps.manage' FROM data.tenant_packages WHERE code='default' ON CONFLICT DO NOTHING;
INSERT INTO data.tenant_package_features(package_id,feature_key) SELECT id,'feature.system.personal-apps.invoke' FROM data.tenant_packages WHERE code='default' ON CONFLICT DO NOTHING;
SELECT set_config('adms.actor_id','user-bootstrap-admin',true),set_config('adms.tenant_id','',true);
SELECT tenant_id AS c,principal_id AS owner FROM api.provision_tenant('apps-c','密钥管理',(SELECT id FROM data.tenant_packages WHERE code='default'),'apps-owner') \gset
SELECT set_config('qa.version',u.authz_version::text,true),set_config('qa.epoch',t.session_epoch::text,true) FROM data.iam_users u JOIN data.tenants t ON t.id=u.tenant_id WHERE u.id=:'owner';
SET LOCAL ROLE apps_client;
SELECT set_config('adms.actor_id',:'owner',true),set_config('adms.tenant_id',:'c',true),set_config('qa.key_id',gen_random_uuid()::text,true);
DO $$ DECLARE id uuid:=current_setting('qa.key_id')::uuid; v bigint:=current_setting('qa.version')::bigint; epoch bigint:=current_setting('qa.epoch')::bigint; ak uuid; BEGIN
    ak:=api.change_personal_app_key('issue',id,repeat('a',43),'临时凭据',NULL,NULL,v,epoch);
    IF ak IS NULL OR EXISTS(SELECT FROM data.personal_app_keys) THEN RAISE EXCEPTION '签发失败或摘要泄漏'; END IF;
    IF api.personal_app_detail(id)->>'issuance' IS DISTINCT FROM encode(sha256(convert_to('ADMS personal app issuance v1:'||repeat('a',43),'UTF8')),'hex') OR api.personal_app_detail(current_setting('qa.mine')::uuid) IS NOT NULL THEN RAISE EXCEPTION '签发标签错误或可跨租户读取'; END IF;
    BEGIN PERFORM api.change_personal_app_key('rotate',id,repeat('b',43),NULL,NULL,NULL,v+1,epoch); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    IF api.change_personal_app_key('rotate',current_setting('qa.mine')::uuid,repeat('b',43),NULL,NULL,NULL,v,epoch) IS NOT NULL THEN RAISE EXCEPTION '轮换了其他用户密钥'; END IF;
    IF api.change_personal_app_key('rotate',id,repeat('b',43),NULL,NULL,NULL,v,epoch) IS DISTINCT FROM ak THEN RAISE EXCEPTION '轮换破坏公开标识'; END IF;
    IF api.personal_app_detail(id)->>'issuance' IS DISTINCT FROM encode(sha256(convert_to('ADMS personal app issuance v1:'||repeat('b',43),'UTF8')),'hex') THEN RAISE EXCEPTION '轮换后标签未更新'; END IF;
    PERFORM set_config('qa.ak',ak::text,true),set_config('adms.actor_id','',true),set_config('adms.tenant_id','',true);
    IF api.read_personal_app_identity(ak,repeat('a',43),NULL) IS NOT NULL OR api.read_personal_app_identity(gen_random_uuid(),repeat('b',43),NULL) IS NOT NULL THEN RAISE EXCEPTION '错误密钥或标识可调用'; END IF;
    IF api.read_personal_app_identity(ak,repeat('b',43),'qa-check')->>'tenantCode' IS DISTINCT FROM 'apps-c' OR data.session_tenant() IS NOT NULL OR nullif(current_setting('adms.actor_id',true),'') IS NOT NULL THEN RAISE EXCEPTION '机器调用归属错误或残留池身份'; END IF;
END $$;
RESET ROLE;
SAVEPOINT expired;
SELECT set_config('adms.actor_id',:'owner',true),set_config('adms.tenant_id',:'c',true);
UPDATE data.personal_apps SET expires_at=clock_timestamp()-interval '1 minute' WHERE id=current_setting('qa.key_id')::uuid;
SET LOCAL ROLE apps_client;
DO $$ BEGIN IF api.personal_app_detail(current_setting('qa.key_id')::uuid)->>'issuance' IS NOT NULL THEN RAISE EXCEPTION '过期仍展示密钥'; END IF; PERFORM set_config('adms.actor_id','',true),set_config('adms.tenant_id','',true); IF api.read_personal_app_identity(current_setting('qa.ak')::uuid,repeat('b',43),NULL) IS NOT NULL THEN RAISE EXCEPTION '过期应用仍能调用'; END IF; END $$;
ROLLBACK TO expired;
SAVEPOINT suspended;
UPDATE data.tenants SET enabled=false WHERE id=:'c';
SET LOCAL ROLE apps_client;
DO $$ BEGIN IF api.read_personal_app_identity(current_setting('qa.ak')::uuid,repeat('b',43),NULL) IS NOT NULL THEN RAISE EXCEPTION '停用租户仍能调用'; END IF; END $$;
ROLLBACK TO suspended;
SAVEPOINT tenant_changed;
UPDATE data.tenants SET session_epoch=session_epoch+1 WHERE id=:'c';
SET LOCAL ROLE apps_client;
DO $$ BEGIN IF api.read_personal_app_identity(current_setting('qa.ak')::uuid,repeat('b',43),NULL) IS NOT NULL THEN RAISE EXCEPTION '旧租户版本仍能调用'; END IF; END $$;
ROLLBACK TO tenant_changed;
SAVEPOINT actor_changed;
UPDATE data.iam_users SET authz_version=authz_version+1 WHERE id=:'owner';
SET LOCAL ROLE apps_client;
DO $$ BEGIN IF api.read_personal_app_identity(current_setting('qa.ak')::uuid,repeat('b',43),NULL) IS NOT NULL THEN RAISE EXCEPTION '旧账号版本仍能调用'; END IF; END $$;
ROLLBACK TO actor_changed;
DELETE FROM data.tenant_package_features WHERE feature_key='feature.system.personal-apps.invoke';
SET LOCAL ROLE apps_client;
DO $$ BEGIN IF api.read_personal_app_identity(current_setting('qa.ak')::uuid,repeat('b',43),NULL) IS NOT NULL THEN RAISE EXCEPTION '套餐撤权后仍能调用'; END IF; END $$;
RESET ROLE;
INSERT INTO data.tenant_package_features(package_id,feature_key) SELECT id,'feature.system.personal-apps.invoke' FROM data.tenant_packages WHERE code='default';
SELECT set_config('adms.actor_id',:'owner',true),set_config('adms.tenant_id',:'c',true);
DO $$ BEGIN IF NOT EXISTS(SELECT FROM data.personal_app_keys WHERE app_id=current_setting('qa.key_id')::uuid AND digest=repeat('b',43)) THEN RAISE EXCEPTION '轮换未替换旧摘要'; END IF; END $$;
SET LOCAL ROLE apps_client;
DO $$ DECLARE id uuid:=current_setting('qa.key_id')::uuid; v bigint:=current_setting('qa.version')::bigint; epoch bigint:=current_setting('qa.epoch')::bigint; BEGIN
    IF api.change_personal_app_key('disable',id,NULL,NULL,NULL,NULL,v,epoch) IS NULL OR api.change_personal_app_key('rotate',id,repeat('c',43),NULL,NULL,NULL,v,epoch) IS NOT NULL THEN RAISE EXCEPTION '停用后仍然可以轮换'; END IF;
    PERFORM set_config('adms.actor_id','',true),set_config('adms.tenant_id','',true);
    IF api.read_personal_app_identity(current_setting('qa.ak')::uuid,repeat('b',43),NULL) IS NOT NULL THEN RAISE EXCEPTION '停用后仍能调用'; END IF;
END $$;
RESET ROLE;
DO $$ BEGIN IF EXISTS(SELECT FROM data.personal_app_keys WHERE app_id=current_setting('qa.key_id')::uuid) THEN RAISE EXCEPTION '停用后摘要仍存在'; END IF; END $$;
SELECT set_config('adms.actor_id',:'alice',true),set_config('adms.tenant_id',:'a',true);
DELETE FROM data.tenant_package_features WHERE feature_key='feature.system.personal-apps.view';
SET LOCAL ROLE apps_client;
DO $$ BEGIN
    BEGIN PERFORM api.personal_app_directory(NULL,'',NULL,1,0); RAISE check_violation; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK;
