BEGIN;
SELECT set_config('adms.tenant_id',(SELECT id::text FROM data.tenants WHERE code='default'),true);
SET LOCAL search_path = data, pg_catalog;
\ir asset-creator.inc.sql
CREATE FUNCTION pg_temp.credential_page(boolean,text,text,text,bigint,bigint)
RETURNS TABLE(total bigint, items text) LANGUAGE SQL AS :'credential_sql';
INSERT INTO device_credentials(id,category,protocol,auth_type,type,name,username,created_at,updated_at)
SELECT 'cred-page-' || i, CASE WHEN i % 20 = 0 THEN 'account-template' ELSE 'device-auth' END,
       'ssh','password','password','同名','Page_%User',0,100 FROM generate_series(1,2000) AS i;
ANALYZE device_credentials;
-- 直接测量仓储使用的完整查询，包含总数和公开字段聚合。
PREPARE credential_page_plan(boolean,text,text,text,bigint,bigint) AS :credential_sql;
EXPLAIN (ANALYZE, BUFFERS) EXECUTE credential_page_plan(true,NULL,NULL,NULL,0,20);
DEALLOCATE credential_page_plan;
DO $$
DECLARE r record;
BEGIN
  IF EXISTS (SELECT FROM iam_feature_api_links WHERE feature_key IN ('feature.my-assets.device-management.create','feature.my-assets.device-management.manage') AND api_code='GET:/api/v1/my-assets/credentials')
     OR (SELECT count(*) FROM iam_feature_api_links WHERE feature_key IN ('feature.my-assets.device-management.create','feature.my-assets.device-management.manage') AND api_code='GET:/api/v1/my-assets/device-credential-options') <> 2 THEN
    RAISE EXCEPTION '设备登记只应获得凭据选择接口'; END IF;
  SELECT * INTO r FROM pg_temp.credential_page(true,'page_%',NULL,'ssh',0,1);
  IF r.total <> 100 OR jsonb_array_length(r.items::jsonb) <> 1 OR r.items::jsonb#>>'{0,id}' <> 'cred-page-100'
     OR (r.items::jsonb->0) ?| ARRAY['encrypted_password','encrypted_private_key'] THEN
    RAISE EXCEPTION '模板分页、稳定排序或公开字段错误'; END IF;
  SELECT * INTO r FROM pg_temp.credential_page(false,'page_%','device-auth',NULL,2000,20);
  IF r.total <> 1900 OR r.items::jsonb <> '[]'::jsonb THEN RAISE EXCEPTION '凭据越界页总数错误'; END IF;
  SELECT * INTO r FROM pg_temp.credential_page(false,NULL,'account-template',NULL,0,20);
  IF r.total <> 0 THEN RAISE EXCEPTION '普通凭据混入模板'; END IF;
END $$;
ROLLBACK;
