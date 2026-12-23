-- 仅在门禁的私有集群中提交夹具，使另一个进程的 SQLx 连接可以读取。
BEGIN;
CREATE ROLE pool_fixture_reader LOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data,api TO pool_fixture_reader;
GRANT SELECT ON data.device_groups TO pool_fixture_reader;
GRANT EXECUTE ON FUNCTION data.session_tenant(), api.set_audit_context(text,text,text,text) TO pool_fixture_reader;
INSERT INTO data.tenants(id,code,name,package_id)
SELECT r.id::uuid,r.code,r.name,d.package_id FROM data.tenants d CROSS JOIN (VALUES
  ('b329286c-c87b-4858-b093-51471d539621','pool-a','甲'),
  ('d33ca3d6-b541-4627-bb4f-eb84e382a3ec','pool-b','乙')) r(id,code,name) WHERE d.code='default';
INSERT INTO data.iam_user_groups(tenant_id,id,code,name,path,depth,created_at,updated_at)
    SELECT id,code,code,name,'/'||code,0,0,0 FROM data.tenants WHERE code IN ('pool-a','pool-b');
DO $$ DECLARE realm record;
BEGIN
    IF data.session_tenant() IS NOT NULL THEN RAISE EXCEPTION '创建部门后泄漏租户上下文'; END IF;
    FOR realm IN SELECT id,code,name FROM data.tenants WHERE code IN ('pool-a','pool-b') LOOP
        PERFORM set_config('adms.tenant_id',realm.id::text,true);
        IF (SELECT count(*) FROM data.device_groups WHERE is_default AND department_id=realm.code)<>1 THEN
            RAISE EXCEPTION '部门默认分组缺失'; END IF;
        INSERT INTO data.device_groups(tenant_id,department_id,name) VALUES(realm.id,realm.code,realm.name);
    END LOOP;
END $$;
COMMIT;
