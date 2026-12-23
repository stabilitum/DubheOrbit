-- 新入口同时核对投递和告警；废止仅凭投递 ID 就能重新入队的旧签名。
DROP FUNCTION IF EXISTS api.replay_snmp_notification_dead_letter(text,bigint);
