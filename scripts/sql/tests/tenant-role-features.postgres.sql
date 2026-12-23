-- 通过干净 seed 开通两个独立管理员；运行角色不能直接改业务表。
BEGIN;
CREATE ROLE role_features_client NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO role_features_client;
GRANT EXECUTE ON FUNCTION api.advance_role_members(text,bigint) TO role_features_client;
GRANT EXECUTE ON FUNCTION api.directory_stamp(uuid,text,bigint,bigint,text,boolean,boolean),
    api.permits_request(uuid,text,bigint,bigint,text) TO role_features_client;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO role_features_client;
GRANT EXECUTE ON FUNCTION api.provision_tenant(text,text,uuid,text),api.create_tenant_role(text,text,text,text,boolean,text),
 api.create_department_user(text,text,text,text,boolean,text[],text[]),api.set_role_features(text,bigint,text[]) TO role_features_client;
SET LOCAL ROLE role_features_client;
DO $$
DECLARE a record; b record; pack uuid; grp text; role_a text; admin_role text; member_id text;
 advanced record;
 shared_version bigint; tenant_version bigint;
 keys text[]:=ARRAY['feature.idcl','feature.idcl.scripts.view'];
BEGIN
 PERFORM set_config('adms.actor_id','user-bootstrap-admin',true);
 SELECT id INTO STRICT pack FROM data.tenant_packages WHERE code='default';
 SELECT * INTO STRICT a FROM api.provision_tenant('grant-a','授权甲',pack,'grant-a-admin');
 SELECT * INTO STRICT b FROM api.provision_tenant('grant-b','授权乙',pack,'grant-b-admin');
 PERFORM set_config('adms.actor_id',a.principal_id,true);
 PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
 SELECT group_id,role_id INTO STRICT grp,admin_role FROM data.iam_user_role_bindings WHERE user_id=a.principal_id;
 role_a:=api.create_tenant_role(grp,'脚本只读','script-reader','',true);
 PERFORM set_config('test.role_id',role_a,true);
 PERFORM set_config('test.admin_role',admin_role,true);
 SELECT revision INTO STRICT shared_version FROM data.read_model_versions WHERE model='policy';
 SELECT revision INTO STRICT tenant_version FROM data.directory_versions WHERE tenant_id=a.tenant_id;
 IF NOT api.set_role_features(role_a,1,keys) THEN RAISE EXCEPTION '首次授权未生效'; END IF;
 IF (SELECT revision FROM data.read_model_versions WHERE model='policy')<>shared_version
   OR (SELECT revision FROM data.directory_versions WHERE tenant_id=a.tenant_id)<=tenant_version THEN
   RAISE EXCEPTION '角色变更未正确隔离目录版本'; END IF;
 IF NOT EXISTS(SELECT FROM data.iam_role_effective_api_grants
   WHERE role_id=role_a AND api_code='GET:/api/v1/idcl/scripts') THEN RAISE EXCEPTION '未授予脚本读取'; END IF;
 IF NOT EXISTS(SELECT FROM data.user_creation_roles WHERE group_id=grp AND id=role_a) THEN RAISE EXCEPTION '首次角色分配未开放'; END IF;
 member_id:=api.create_department_user(grp,'reader',NULL,NULL,true,ARRAY[role_a],'{}');
 IF NOT api.permits_request(a.tenant_id,member_id,0,1,'GET:/api/v1/idcl/scripts')
   OR api.permits_request(b.tenant_id,member_id,0,1,'GET:/api/v1/idcl/scripts')
   OR api.permits_request(a.tenant_id,member_id,1,1,'GET:/api/v1/idcl/scripts')
   OR EXISTS(SELECT FROM api.directory_stamp(a.tenant_id,member_id,0,2,grp,false,false))
   OR NOT EXISTS(SELECT FROM api.directory_stamp(a.tenant_id,member_id,0,1,grp,false,false)
        WHERE department_uuid IS NOT NULL) THEN RAISE EXCEPTION '在线权限或目录版本检查不一致'; END IF;
 PERFORM set_config('adms.actor_id',a.principal_id,true);
 PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
 IF NOT EXISTS(SELECT FROM data.principal_effective_apis WHERE user_id=member_id AND api_code='GET:/api/v1/idcl/scripts') THEN RAISE EXCEPTION '用户没有得到角色权限'; END IF;
 BEGIN
   PERFORM api.create_department_user(grp,'forbidden',NULL,NULL,true,ARRAY[admin_role],'{}'); RAISE EXCEPTION '分配了内置角色';
 EXCEPTION WHEN no_data_found THEN NULL; END;
 IF api.set_role_features(role_a,2,keys) THEN RAISE EXCEPTION '幂等调用报告了变化'; END IF;
 BEGIN
   PERFORM api.set_role_features(role_a,1,'{}'); RAISE EXCEPTION '旧版本覆盖授权';
 EXCEPTION WHEN SQLSTATE 'AD409' THEN NULL; END;
 BEGIN
   PERFORM api.set_role_features(role_a,2,ARRAY['feature.idcl.scripts.view']); RAISE EXCEPTION '缺少父功能仍可写入';
 EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
 BEGIN
   PERFORM api.set_role_features(admin_role,1,'{}'); RAISE EXCEPTION '修改了内置角色';
 EXCEPTION WHEN no_data_found THEN NULL; END;
 IF NOT api.set_role_features(role_a,2,'{}') THEN RAISE EXCEPTION '未撤回授权'; END IF;
 SELECT * INTO STRICT advanced FROM api.advance_role_members(role_a,123);
 IF advanced.principal_id<>member_id OR NOT EXISTS(SELECT FROM data.iam_users u
   WHERE u.id=member_id AND u.authz_version=advanced.previous_version+1) THEN
   RAISE EXCEPTION '实际更新版本与身份同步输入不一致';
 END IF;
 IF EXISTS(SELECT FROM data.iam_role_effective_api_grants WHERE role_id=role_a) THEN RAISE EXCEPTION '撤权残留接口'; END IF;
 IF EXISTS(SELECT FROM data.principal_effective_apis WHERE user_id=member_id) THEN RAISE EXCEPTION '撤权后成员仍有接口'; END IF;
 PERFORM set_config('adms.actor_id',b.principal_id,true);
 PERFORM set_config('adms.tenant_id',b.tenant_id::text,true);
 BEGIN
   PERFORM api.advance_role_members(role_a,124); RAISE EXCEPTION '跨租户推进成员';
 EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN
   PERFORM api.set_role_features(role_a,3,keys); RAISE EXCEPTION '跨租户授权';
 EXCEPTION WHEN no_data_found THEN NULL; END;
 PERFORM set_config('adms.actor_id',a.principal_id,true);
 PERFORM set_config('adms.tenant_id',a.tenant_id::text,true);
END $$;
RESET ROLE;
-- 发起人保留脚本功能但丧失一个实际接口，不能再把整项功能交给别人。
DELETE FROM data.iam_role_effective_api_grants WHERE role_id=current_setting('test.admin_role') AND api_code='GET:/api/v1/idcl/scripts';
-- 辅助委派角色有读取接口，但缺少父功能；不能借内置管理员的父功能来合成授权。
SAVEPOINT split_sources;
INSERT INTO data.iam_roles(id,name,code,group_id,created_at,updated_at,data_scope)
 SELECT 'aux-grant','辅助委派','aux',group_id,0,0,2 FROM data.iam_roles WHERE id=current_setting('test.admin_role');
INSERT INTO data.iam_user_role_bindings(user_id,group_id,role_id,created_at)
 SELECT current_setting('adms.actor_id'),group_id,'aux-grant',0 FROM data.iam_roles WHERE id='aux-grant';
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at)
 SELECT 'aux-grant',feature_key,0 FROM data.iam_role_feature_grants WHERE role_id=current_setting('test.admin_role')
 AND feature_key IN ('feature.idcl.scripts.view','feature.usage-management.role-management.update');
INSERT INTO data.iam_role_effective_api_grants(role_id,api_code,created_at)
 SELECT DISTINCT 'aux-grant',l.api_code,0 FROM data.iam_feature_api_links l JOIN data.iam_role_feature_grants f USING(feature_key)
 WHERE f.role_id='aux-grant';
SET LOCAL ROLE role_features_client;
DO $$ BEGIN
 IF NOT EXISTS(SELECT FROM data.role_delegation_sources WHERE role_id=current_setting('test.role_id') AND source_id='aux-grant') THEN
 RAISE EXCEPTION '辅助来源未生效'; END IF;
 IF EXISTS(SELECT FROM data.delegable_role_features WHERE role_id=current_setting('test.role_id') AND feature_key='feature.idcl.scripts.view') THEN
 RAISE EXCEPTION '合并了不同来源的父功能和子功能'; END IF;
 BEGIN PERFORM api.set_role_features(current_setting('test.role_id'),3,ARRAY['feature.idcl','feature.idcl.scripts.view']);
 RAISE EXCEPTION '从多个角色拼接了授权'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
INSERT INTO data.iam_role_feature_grants(role_id,feature_key,created_at) VALUES('aux-grant','feature.idcl',0);
SET LOCAL ROLE role_features_client;
DO $$ BEGIN
 IF NOT EXISTS(SELECT FROM data.delegable_role_feature_sources WHERE role_id=current_setting('test.role_id') AND source_id='aux-grant'
   AND feature_key='feature.idcl.scripts.view') THEN RAISE EXCEPTION '辅助角色独立拥有完整的脚本授权'; END IF;
 BEGIN PERFORM api.set_role_features(current_setting('test.role_id'),3,ARRAY['feature.idcl','feature.idcl.scripts.view','feature.usage-management']);
 RAISE EXCEPTION '组合了两个来源各自独立的功能'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 IF NOT api.set_role_features(current_setting('test.role_id'),3,ARRAY['feature.idcl','feature.idcl.scripts.view']) THEN
 RAISE EXCEPTION '完整的单一非内置来源不能委派'; END IF;
 IF EXISTS(SELECT FROM data.user_creation_roles WHERE id=current_setting('test.role_id')) THEN
 RAISE EXCEPTION '内置管理员借辅助角色权限向新用户分配角色'; END IF;
END $$;
RESET ROLE;
ROLLBACK TO split_sources;
SET LOCAL ROLE role_features_client;
DO $$ BEGIN
 IF EXISTS(SELECT FROM data.delegable_role_features WHERE role_id=current_setting('test.role_id')
    AND feature_key IN ('feature.idcl.scripts.view','feature.idcl.scripts.manage')) THEN RAISE EXCEPTION '无权功能或其子项仍可委派'; END IF;
 BEGIN
  PERFORM api.set_role_features(current_setting('test.role_id'),3,ARRAY['feature.idcl','feature.idcl.scripts.view']); RAISE EXCEPTION '委派了缺少的接口';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
INSERT INTO data.iam_role_api_overrides(role_id,api_code,override_mode,created_at)
 VALUES(current_setting('test.role_id'),'GET:/api/v1/idcl/scripts','deny',0);
SET LOCAL ROLE role_features_client;
DO $$ BEGIN
 BEGIN
  IF EXISTS(SELECT FROM data.user_creation_roles WHERE id=current_setting('test.role_id')) THEN RAISE EXCEPTION '允许分配含显式覆盖的角色'; END IF;
  PERFORM api.create_department_user((SELECT group_id FROM data.iam_roles WHERE id=current_setting('test.role_id')),
    'no-overrides',NULL,NULL,true,ARRAY[current_setting('test.role_id')],'{}'); RAISE EXCEPTION '赋予了不可委派的角色';
 EXCEPTION WHEN no_data_found THEN NULL; END;
 BEGIN
  PERFORM api.set_role_features(current_setting('test.role_id'),3,'{}'); RAISE EXCEPTION '改写带接口覆盖的角色';
 EXCEPTION WHEN no_data_found THEN NULL; END;
END $$;
RESET ROLE;
DO $$ BEGIN
 IF (SELECT count(*) FROM audit.audit_event WHERE action='iam.role.features' AND aggregate_id=current_setting('test.role_id'))<>2
 THEN RAISE EXCEPTION '变更审计缺失或记录了拒绝、幂等调用'; END IF;
END $$;
ROLLBACK;
