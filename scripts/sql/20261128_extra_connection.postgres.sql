-- FTP 是设备附加连接方式；原有终端协议和设备数据保持不变。
ALTER TABLE data.device_methods DROP CONSTRAINT IF EXISTS device_methods_protocol_check;
ALTER TABLE data.device_methods ADD CONSTRAINT device_methods_protocol_check CHECK (protocol IN ('ssh','rdp','telnet','vnc','ftp'));
