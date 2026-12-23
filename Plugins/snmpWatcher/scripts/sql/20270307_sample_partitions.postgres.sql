-- 仅在停写窗口由库属主执行。保留旧表供逐行核对，运行账号没有归档或分区直读权。
LOCK TABLE data.snmp_sample IN ACCESS EXCLUSIVE MODE;
CREATE SCHEMA telemetry;
REVOKE ALL ON SCHEMA telemetry FROM PUBLIC;
ALTER TABLE data.snmp_sample SET SCHEMA telemetry;
ALTER TABLE telemetry.snmp_sample RENAME TO sample_archive;
CREATE TABLE telemetry.sample_ids (id varchar(64) PRIMARY KEY);
CREATE TABLE telemetry.latest (
    device_id varchar(64) NOT NULL, item_id varchar(64) NOT NULL, item_key varchar(255) NOT NULL,
    checked_at bigint NOT NULL, mapped_value text, raw_value text, state varchar(32) NOT NULL,
    PRIMARY KEY(device_id,item_id)
);
CREATE TABLE data.snmp_sample (
    LIKE telemetry.sample_archive INCLUDING DEFAULTS INCLUDING CONSTRAINTS,
    PRIMARY KEY(device_id,item_id,checked_at)
) PARTITION BY RANGE(checked_at);
CREATE INDEX idx_snmp_sample_device_time ON data.snmp_sample(device_id,checked_at);

-- 分区维护只允许属主调用，边界按 UTC 月初生成。默认分区已覆盖目标范围时停止并交给离线维护。
CREATE FUNCTION telemetry.create_months(first_month date, months integer) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog SET timezone='UTC' AS $$
DECLARE start_at timestamp; name text;
BEGIN
    IF first_month IS NULL OR months IS NULL OR months NOT BETWEEN 1 AND 36
        OR first_month<date '1970-01-01' OR first_month>date '9996-12-01'
        OR extract(day FROM first_month)<>1 THEN RAISE invalid_parameter_value; END IF;
    FOR n IN 0..months-1 LOOP
        start_at:=first_month+make_interval(months=>n);
        name:='sample_'||to_char(start_at,'YYYYMM');
        EXECUTE format('CREATE TABLE IF NOT EXISTS telemetry.%I PARTITION OF data.snmp_sample
            FOR VALUES FROM (%s) TO (%s)',name,(extract(epoch FROM start_at)*1000)::bigint,
            (extract(epoch FROM start_at+interval '1 month')*1000)::bigint);
    END LOOP;
END $$;
REVOKE ALL ON FUNCTION telemetry.create_months(date,integer) FROM PUBLIC;
SELECT telemetry.create_months((date_trunc('month',now() AT TIME ZONE 'UTC')-interval '12 months')::date,25);
CREATE TABLE telemetry.sample_other PARTITION OF data.snmp_sample DEFAULT;

-- 只有真正插入的样本才能占用全局 ID。重复时间戳被 ON CONFLICT 跳过，不遗留空占位。
CREATE FUNCTION telemetry.capture_sample() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    INSERT INTO telemetry.sample_ids VALUES(NEW.id);
    INSERT INTO telemetry.latest AS l(device_id,item_id,item_key,checked_at,mapped_value,raw_value,state)
        VALUES(NEW.device_id,NEW.item_id,NEW.item_key,NEW.checked_at,NEW.mapped_value,NEW.raw_value,NEW.state)
        ON CONFLICT(device_id,item_id) DO UPDATE SET item_key=excluded.item_key,checked_at=excluded.checked_at,
            mapped_value=excluded.mapped_value,raw_value=excluded.raw_value,state=excluded.state
        WHERE l.checked_at<excluded.checked_at;
    RETURN NULL;
END $$;
CREATE FUNCTION telemetry.forget_sample() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    DELETE FROM telemetry.sample_ids WHERE id=OLD.id;
    DELETE FROM telemetry.latest WHERE (device_id,item_id,checked_at)=(OLD.device_id,OLD.item_id,OLD.checked_at);
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION telemetry.capture_sample(),telemetry.forget_sample() FROM PUBLIC;

INSERT INTO data.snmp_sample SELECT * FROM telemetry.sample_archive;
INSERT INTO telemetry.sample_ids SELECT id FROM telemetry.sample_archive;
INSERT INTO telemetry.latest SELECT DISTINCT ON(device_id,item_id)
    device_id,item_id,item_key,checked_at,mapped_value,raw_value,state FROM telemetry.sample_archive
    ORDER BY device_id,item_id,checked_at DESC;
DO $$ BEGIN
    IF (SELECT count(*) FROM telemetry.sample_archive)<>(SELECT count(*) FROM data.snmp_sample)
        OR EXISTS (SELECT FROM telemetry.sample_archive a LEFT JOIN data.snmp_sample s
            USING(device_id,item_id,checked_at) WHERE s.id IS NULL OR to_jsonb(a) IS DISTINCT FROM to_jsonb(s))
        THEN RAISE EXCEPTION '分区迁移样本不一致'; END IF;
END $$;
CREATE TRIGGER capture_sample AFTER INSERT ON data.snmp_sample FOR EACH ROW EXECUTE FUNCTION telemetry.capture_sample();
CREATE TRIGGER forget_sample AFTER DELETE ON data.snmp_sample FOR EACH ROW EXECUTE FUNCTION telemetry.forget_sample();

CREATE VIEW data.snmp_latest WITH (security_barrier=true) AS
    SELECT l.* FROM telemetry.latest l JOIN data.snmp_device_origin o USING(device_id)
    WHERE o.tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid;

-- 时间范围为左闭右开，按 UTC 对齐。文本型采样只统计成功数和样本数。
CREATE FUNCTION api.sample_buckets(device text,item text,lo bigint,hi bigint,width_ms integer)
RETURNS TABLE(bucket_ms bigint,samples bigint,successes bigint,numeric_samples bigint,
    minimum numeric,maximum numeric,mean numeric)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF device IS NULL OR item IS NULL OR NOT audit.is_safe_token(device,64) OR NOT audit.is_safe_token(item,64)
      OR lo IS NULL OR hi IS NULL OR lo<0 OR hi<=lo OR hi::numeric-lo>2678400000
      OR width_ms IS NULL OR width_ms NOT IN (300000,3600000) THEN RAISE invalid_parameter_value; END IF;
    IF NOT EXISTS(SELECT FROM data.snmp_device_origin o WHERE o.device_id=device
      AND o.tenant_id=nullif(current_setting('adms.tenant_id',true),'')::uuid) THEN RAISE insufficient_privilege; END IF;
    RETURN QUERY WITH points AS (
        SELECT s.checked_at/width_ms*width_ms AS bucket,s.state,
            CASE WHEN s.state='ok' AND length(s.raw_value)<=64 AND s.raw_value ~ '^[+-]?[0-9]+([.][0-9]+)?$'
                 THEN s.raw_value::numeric END AS value
        FROM data.snmp_sample s WHERE s.device_id=device AND s.item_id=item AND s.checked_at>=lo AND s.checked_at<hi
    ) SELECT bucket,count(*),count(*) FILTER(WHERE state='ok'),count(value),min(value),max(value),avg(value)
        FROM points GROUP BY bucket ORDER BY bucket;
END $$;
REVOKE ALL ON FUNCTION api.sample_buckets(text,text,bigint,bigint,integer) FROM PUBLIC;

-- 与分区迁移同时启用跨月 ID 冲突处理，生产升级无需重放其他 API。
CREATE OR REPLACE FUNCTION api.append_snmp_sample(
  p_id TEXT,
  p_item_id TEXT,
  p_device_id TEXT,
  p_item_key TEXT,
  p_raw_value TEXT,
  p_mapped_value TEXT,
  p_state TEXT,
  p_error TEXT,
  p_checked_at BIGINT,
  p_created_at BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, data, audit
AS $$
BEGIN
  IF NOT audit.is_safe_token(p_id, 64)
    OR NOT audit.is_safe_token(p_item_id, 64)
    OR NOT audit.is_safe_token(p_device_id, 64)
    OR NOT audit.is_safe_token(p_item_key, 255)
    OR p_state IS NULL
    OR octet_length(p_state) > 32
    OR p_raw_value IS NOT NULL AND octet_length(p_raw_value) > 4096
    OR p_mapped_value IS NOT NULL AND octet_length(p_mapped_value) > 4096
    OR p_error IS NOT NULL AND octet_length(p_error) > 1000
    OR p_checked_at IS NULL OR p_checked_at < 0
    OR p_created_at IS NULL OR p_created_at < 0
  THEN
    RAISE EXCEPTION 'invalid_snmp_sample' USING ERRCODE = '22023';
  END IF;
  PERFORM data.lock_active_snmp_device(p_device_id);
  IF NOT EXISTS (
    SELECT 1
    FROM data.snmp_monitor_item AS item
    JOIN data.snmp_device_config AS device ON device.device_id = item.device_id
    WHERE item.id = p_item_id
      AND item.device_id = p_device_id
      AND item.item_key = p_item_key
      AND item.enabled = TRUE
      AND device.enabled = TRUE
  ) THEN
    RAISE EXCEPTION 'snmp_sample_target_not_active' USING ERRCODE = '23503';
  END IF;
  INSERT INTO data.snmp_sample (
    id, item_id, device_id, item_key, raw_value, mapped_value, state, error,
    checked_at, created_at
  ) VALUES (
    p_id, p_item_id, p_device_id, p_item_key, p_raw_value, p_mapped_value,
    p_state, p_error, p_checked_at, p_created_at
  ) ON CONFLICT DO NOTHING;
  RETURN FOUND;
EXCEPTION WHEN unique_violation THEN
  -- 分区表的跨月 ID 冲突来自登记表，保持原始幂等返回值。
  DECLARE constraint_name_seen text;
  BEGIN
    GET STACKED DIAGNOSTICS constraint_name_seen=CONSTRAINT_NAME;
    IF constraint_name_seen='sample_ids_pkey' THEN RETURN false; END IF;
    RAISE;
  END;
END;
$$;
