-- 由独立执行库的安装入口载入；定时间隔限定在已登记类型，不接受任意执行器参数。
CREATE OR REPLACE FUNCTION data.timer_period_ms(kind text) RETURNS bigint
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
  SELECT CASE kind WHEN 'timer.10m' THEN 600000 WHEN 'timer.hourly' THEN 3600000
    WHEN 'timer.daily' THEN 86400000 END::bigint
$$;
ALTER TABLE data.idcl_event_bindings ADD COLUMN IF NOT EXISTS timer_actor text,
  ADD COLUMN IF NOT EXISTS next_run_at bigint;
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid='data.idcl_event_bindings'::regclass AND conname='timer_binding_shape') THEN
    ALTER TABLE data.idcl_event_bindings ADD CONSTRAINT timer_binding_shape CHECK (
      CASE WHEN data.timer_period_ms(event_type) IS NULL THEN timer_actor IS NULL AND next_run_at IS NULL
        ELSE timer_actor IS NOT NULL AND length(timer_actor) BETWEEN 1 AND 64 AND next_run_at IS NOT NULL AND next_run_at > 0 END);
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS idcl_timer_due ON data.idcl_event_bindings(tenant_id,next_run_at,id) WHERE enabled AND next_run_at IS NOT NULL;

-- 与脚本保存遵循相同锁序；旧快照、重复 IPC 或其他租户的认领不推进时钟也不产生运行记录。
CREATE OR REPLACE FUNCTION api.claim_idcl_timer(p_id bigint,p_actor text,p_due bigint,p_allowed boolean,p_run text,p_decision bigint)
RETURNS TABLE(script_id text,handler text,event text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE tick bigint; b data.idcl_event_bindings%ROWTYPE;
BEGIN
  IF p_allowed IS NULL OR p_run IS NULL OR NOT audit.is_safe_token(p_run,64) THEN RAISE invalid_parameter_value; END IF;
  PERFORM FROM data.idcl_scripts s JOIN data.idcl_event_bindings e ON (e.tenant_id,e.script_id)=(s.tenant_id,s.id)
    WHERE e.id=p_id AND s.enabled AND s.tenant_id=data.idcl_realm() FOR SHARE OF s;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM FROM data.idcl_event_bindings e WHERE e.id=p_id AND e.tenant_id=data.idcl_realm()
    AND e.enabled AND e.timer_actor=p_actor AND e.next_run_at=p_due FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  tick := (extract(epoch FROM clock_timestamp())*1000)::bigint;
  IF p_decision IS NULL OR p_decision NOT BETWEEN tick-5000 AND tick THEN RETURN; END IF;
  UPDATE data.idcl_event_bindings e SET enabled=p_allowed,next_run_at=tick+data.timer_period_ms(e.event_type)
    WHERE e.id=p_id AND e.tenant_id=data.idcl_realm() AND e.enabled AND e.timer_actor=p_actor AND e.next_run_at=p_due AND p_due<=tick
    RETURNING e.* INTO b;
  IF NOT FOUND THEN RETURN; END IF;
  INSERT INTO data.idcl_run_stats(run_id,script_id,event_type,started_at,finished_at,status,error_message)
    VALUES(p_run,b.script_id,b.event_type,tick,CASE WHEN NOT p_allowed THEN tick END,
      CASE WHEN p_allowed THEN 'running' ELSE 'revoked' END,CASE WHEN NOT p_allowed THEN '登记人的当前授权不允许执行' END);
  IF p_allowed THEN RETURN QUERY SELECT b.script_id::text,b.handler_function::text,b.event_type::text; END IF;
END $$;

CREATE OR REPLACE FUNCTION api.finish_idcl_timer(p_run text,p_status text,p_instructions int,p_error text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  IF p_status IS NULL OR p_status NOT IN ('success','failed','timeout') OR p_instructions IS NULL OR p_instructions<0 THEN RAISE invalid_parameter_value; END IF;
  UPDATE data.idcl_run_stats SET finished_at=greatest(started_at,(extract(epoch FROM clock_timestamp())*1000)::bigint),
    status=p_status,instructions_executed=p_instructions,error_message=left(p_error,2000)
    WHERE tenant_id=data.idcl_realm() AND run_id=p_run AND status='running';
  IF NOT FOUND THEN RAISE no_data_found; END IF;
END $$;
