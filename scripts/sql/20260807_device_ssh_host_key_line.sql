-- 设备 SSH host key 的 known_hosts 形态（PostgreSQL 15+）
--
-- 为何与既有的 ssh_host_key_fingerprint 并存：摘要无法反推公钥。
-- Base-Connection 统一经 guacd 把该参数交给 libssh2_knownhost_readline，
-- 要求 OpenSSH known_hosts 的完整公钥行 → ssh_host_key_line；摘要继续用于审计与设备录入校验。
--
-- 幂等：可重复执行。**注意：本文件不会被 init.postgres.sh 自动执行** —— 执行 glob 为
-- `[0-9]*.postgres.sql`，而本文件名不以 `.postgres.sql` 结尾；其列已并入 schema.postgres.sql
-- 基线。本文件仅作历史存证，改名反而会破坏基线权威。适用状态见 scripts/sql/MIGRATIONS.md。
-- 管理员如需在旧实例上单独补列，请手工执行。

ALTER TABLE devices
  ADD COLUMN IF NOT EXISTS ssh_host_key_line VARCHAR(1024) NULL;

COMMENT ON COLUMN devices.ssh_host_key_line IS
  'SSH host key 的 OpenSSH known_hosts 形态（<algo> <base64>），由 Base-Connection 的 guacd host-key 参数使用；NULL 表示未预录入。';
