-- 仅由安装/迁移入口执行，不删除节点，也不修改地址及名称。
ALTER TABLE data.nodes DROP CONSTRAINT IF EXISTS uk_nodes_host_port;
CREATE UNIQUE INDEX IF NOT EXISTS uk_nodes_host_port ON data.nodes (host, port)
  WHERE NOT (type = 'virtual' AND host = '255.255.255.255' AND port = 784);
