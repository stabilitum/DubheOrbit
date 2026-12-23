-- 调用方在已开启的测试事务中选择租户，结束时随夹具一并回滚。
INSERT INTO data.iam_user_groups(id,name,code,path,depth,created_at,updated_at)
    VALUES('fixture-asset-dept','资产验收部门','fixture-asset-dept','/fixture-asset-dept',0,0,0);
INSERT INTO data.iam_users(id,username,created_at,updated_at) VALUES('fixture-asset-owner','资产验收负责人',0,0);
INSERT INTO data.iam_user_group_members(user_id,group_id,created_at) VALUES('fixture-asset-owner','fixture-asset-dept',0);
SELECT set_config('adms.actor_id','fixture-asset-owner',true);
\ir credential-manager.inc.sql
SELECT pg_temp.credential_manager('fixture-asset-owner');
