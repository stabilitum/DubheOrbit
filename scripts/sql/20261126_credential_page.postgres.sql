-- 首列区分两种列表，其余列与分页排序完全一致；索引不包含账号、密码或私钥。
CREATE INDEX IF NOT EXISTS device_credentials_scope_page_idx ON data.device_credentials
  ((category = 'account-template'), updated_at DESC, name, id);
