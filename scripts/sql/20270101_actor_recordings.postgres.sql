-- 前台查看录像使用当前授权；后台编码、归档仍遵循各自的作业租约。
CREATE VIEW data.actor_recordings WITH (security_invoker=true,security_barrier=true) AS
SELECT r.tenant_id,r.recording_id,r.user_id,r.session_id,r.device_id,r.protocol,r.state,
       r.created_at,r.started_at,r.finished_at,r.failure_reason
FROM data.remote_recordings r
WHERE r.tenant_id=data.session_tenant() AND r.user_id=nullif(current_setting('adms.actor_id',true),'')
  AND EXISTS (SELECT FROM data.user_resources g WHERE (g.tenant_id,g.user_id,g.device_id)=(r.tenant_id,r.user_id,r.device_id))
  AND NOT EXISTS (SELECT FROM data.recording_tombstones t WHERE (t.tenant_id,t.recording_id)=(r.tenant_id,r.recording_id));
