-- 与 RDaemon 的票据用途上限一致，保留已签发票据和精确用途匹配。
ALTER TABLE data.op_tokens ALTER COLUMN op_type TYPE varchar(192);
