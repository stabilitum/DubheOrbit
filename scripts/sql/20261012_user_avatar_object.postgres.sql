-- 用户头像对象引用（UPG-01 方案 A）
--
-- 背景：头像字节存放在 StorageExecutor 的共享 `avatar` 命名空间（见
-- `Plugins/storageExecutor/src/main.rs` 的 `AVATAR_NAMESPACE_PREFIX` 与允许矩阵），
-- 数据库只保存**对象句柄**与**受保护的 DEK**，绝不保存图片本身。
--
-- 为什么新增列而不是复用既有 `avatar`：`data.iam_users.avatar` 已被当作
-- **对外 URL 字符串**消费（`RDaemon/src/repository/iam.rs` 多处 SELECT + `domain/iam.rs`
-- 的用户视图字段），往里塞 JSON 会破坏管理端用户列表的图片显示。
--
-- 为什么 DEK 要包装：与站点 LOGO 同范式——`state.credential_cipher.encrypt(dek_base64)`
-- 后再落库，避免明文 DEK 出现在数据库、备份与日志中。
--
-- 幂等：全部 `IF NOT EXISTS`，可重复执行。

ALTER TABLE data.iam_users
  ADD COLUMN IF NOT EXISTS avatar_operation_id UUID NULL,
  ADD COLUMN IF NOT EXISTS avatar_wrapped_dek TEXT NULL,
  ADD COLUMN IF NOT EXISTS avatar_mime VARCHAR(64) NULL;

COMMENT ON COLUMN data.iam_users.avatar_operation_id IS
  'StorageExecutor 中 avatar 命名空间的对象句柄（operation id）';
COMMENT ON COLUMN data.iam_users.avatar_wrapped_dek IS
  '经 CredentialCipher 包装的 32 字节 DEK（base64 后加密），与 site_logo 同范式';
COMMENT ON COLUMN data.iam_users.avatar_mime IS
  '头像 MIME 类型（png/jpeg/webp），用于读取时设置 Content-Type';
