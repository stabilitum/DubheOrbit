-- 连接方式可以包含附加文件协议；登记协议与交互终端的能力独立校验。
ALTER TABLE data.device_methods DROP CONSTRAINT device_methods_protocol_check;
ALTER TABLE data.device_methods ADD CONSTRAINT device_methods_protocol_check
  CHECK (protocol IN ('ssh','rdp','vnc','telnet','ftp','sftp','smb','nfs','winrm'));
