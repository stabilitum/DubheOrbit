-- 以非超级用户验证 IAM 行级安全：默认拒绝、租户隔离、平台作用域放行。
-- 超级用户会绕过 RLS，因此先 SET LOCAL ROLE 到 NOBYPASSRLS 的测试角色。
BEGIN;
CREATE ROLE qa_iam_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA data TO qa_iam_app;
GRANT SELECT ON ALL TABLES IN SCHEMA data TO qa_iam_app;

SELECT id AS tenant_a FROM data.tenants WHERE code='default' \gset
SELECT id AS tenant_b FROM data.tenants WHERE is_system \gset
INSERT INTO data.iam_users(id,username,status,bootstrap_admin,tenant_id,created_at,updated_at)
VALUES ('qa-iam-a','qa-iam-a',TRUE,FALSE,:'tenant_a',0,0),
       ('qa-iam-b','qa-iam-b',TRUE,FALSE,:'tenant_b',0,0);

DO $$ DECLARE before_revision bigint; BEGIN
  SELECT revision INTO STRICT before_revision FROM data.directory_versions
    WHERE tenant_id=(SELECT tenant_id FROM data.iam_users WHERE id='qa-iam-a');
  INSERT INTO data.iam_users(id,username,status,bootstrap_admin,tenant_id,created_at,updated_at)
    SELECT 'qa-batch-'||n,'qa-batch-'||n,true,false,tenant_id,0,0
    FROM data.iam_users CROSS JOIN generate_series(1,100) n WHERE id='qa-iam-a';
  before_revision:=before_revision+1;
  ASSERT (SELECT revision=before_revision FROM data.directory_versions
    WHERE tenant_id=(SELECT tenant_id FROM data.iam_users WHERE id='qa-iam-a'));
  UPDATE data.iam_users SET authz_version=authz_version+1 WHERE id LIKE 'qa-batch-%';
  before_revision:=before_revision+1;
  ASSERT (SELECT revision=before_revision FROM data.directory_versions
    WHERE tenant_id=(SELECT tenant_id FROM data.iam_users WHERE id='qa-iam-a'));
  UPDATE data.iam_users SET status=status WHERE id='qa-iam-a';
  IF NOT EXISTS (SELECT FROM data.directory_versions WHERE revision=before_revision
      AND tenant_id=(SELECT tenant_id FROM data.iam_users WHERE id='qa-iam-a')) THEN
    RAISE EXCEPTION '原值更新不应推进目录版本';
  END IF;
  BEGIN
    UPDATE data.iam_users SET object_uuid=gen_random_uuid() WHERE id='qa-iam-a';
    RAISE EXCEPTION '允许改写已分配的主体 UUID';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
  UPDATE data.iam_users SET authz_version=authz_version+1 WHERE id='qa-iam-a';
  IF NOT EXISTS (SELECT FROM data.directory_versions WHERE revision>before_revision
      AND tenant_id=(SELECT tenant_id FROM data.iam_users WHERE id='qa-iam-a')) THEN
    RAISE EXCEPTION '修改主体授权后目录版本未推进';
  END IF;
END $$;

GRANT EXECUTE ON FUNCTION data.session_tenant() TO qa_iam_app;
SET LOCAL ROLE qa_iam_app;
DO $$ BEGIN
  IF (SELECT count(*) FROM data.iam_users WHERE id IN ('qa-iam-a','qa-iam-b')) <> 0 THEN
    RAISE EXCEPTION '未设置作用域时仍能读取 IAM 用户';
  END IF;
END $$;

SELECT set_config('adms.tenant_id', :'tenant_a', TRUE);
DO $$ BEGIN
  IF (SELECT count(*) FROM data.directory_versions) <> 1 OR EXISTS (
      SELECT FROM data.directory_versions WHERE tenant_id<>data.session_tenant()) THEN
    RAISE EXCEPTION '目录版本未按租户隔离';
  END IF;
  IF (SELECT count(*) FROM data.iam_users WHERE id IN ('qa-iam-a','qa-iam-b')) <> 1
     OR NOT EXISTS (SELECT FROM data.iam_users WHERE id='qa-iam-a') THEN
    RAISE EXCEPTION '租户作用域看到了其他租户的 IAM 用户';
  END IF;
END $$;

SELECT set_config('adms.platform_scope','true',TRUE);
DO $$ BEGIN
  IF (SELECT count(*) FROM data.iam_users WHERE id IN ('qa-iam-a','qa-iam-b')) <> 2 THEN
    RAISE EXCEPTION '平台作用域看不到全部租户的 IAM 用户';
  END IF;
END $$;

ROLLBACK;
