SELECT s.* FROM data.remote_sessions s
JOIN data.remote_connect_methods m ON (m.tenant_id,m.id,m.protocol)=(s.tenant_id,s.device_id,s.protocol)
WHERE s.session_id=$1 AND s.main_session_id=$2 AND s.tenant_id=data.session_tenant()
  AND s.user_id=nullif(current_setting('adms.actor_id',true),'')
