-- 仅缩短作业私有实例的一次等待时间；不代替 RDaemon 的判断或执行器认领。
BEGIN;
DO $$ BEGIN
 IF current_database()<>'adms_idcl' OR current_setting('data_directory')<>'/tmp/db/data'
    OR current_user<>'adms-rdaemon' OR inet_client_addr() IS NOT NULL THEN
   RAISE EXCEPTION '需要作业私有的本地执行库';
 END IF;
END $$;
SET LOCAL ROLE adms_idcl_owner;
SELECT set_config('adms.tenant_id',:'tenant',true);
UPDATE data.idcl_event_bindings SET next_run_at=1, timer_actor=coalesce(nullif(:'actor',''),timer_actor)
 WHERE tenant_id=data.idcl_realm() AND script_id=:'script' AND event_type='timer.10m' AND enabled RETURNING id \gset
COMMIT;
