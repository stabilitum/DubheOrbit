-- 部门写链路合同修复：确保已有数据库也具备部门管理所需的保护字段。
-- 仅新增字段并对空路径做安全回填，不删除、不重建、不修改有效部门数据。

ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS system_builtin BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS editable BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS deletable BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS allow_member_bind BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS hidden BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS parent_id VARCHAR(64) NULL;
ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS path VARCHAR(1024) NOT NULL DEFAULT '/';
ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS depth INT NOT NULL DEFAULT 0;
ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS sort_order INT NOT NULL DEFAULT 0;
ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS status BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE data.iam_user_groups
  ADD COLUMN IF NOT EXISTS remark VARCHAR(1000) NULL;

UPDATE data.iam_user_groups
SET path = CASE WHEN path IS NULL OR path = '' THEN '/' || code ELSE path END,
    depth = CASE WHEN depth IS NULL OR depth < 0 THEN 0 ELSE depth END;

