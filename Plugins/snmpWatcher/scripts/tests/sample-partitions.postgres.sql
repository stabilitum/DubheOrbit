BEGIN;
SET LOCAL ROLE snmp_test_owner;
SET LOCAL adms.tenant_id='00000000-0000-0000-0000-000000000001';
SELECT api.bind_snmp_device_origin('sample-device');
INSERT INTO data.snmp_sample(id,device_id,item_id,item_key,checked_at,created_at,raw_value,state) VALUES
    ('sample-new','sample-device','item','key',300000,300100,'3','ok'),
    ('sample-old','sample-device','item','key',299999,300101,'1','ok'),
    ('sample-text','sample-device','item','key',200000,300102,'bad','error');
DO $$ BEGIN
    BEGIN
        INSERT INTO data.snmp_sample(id,device_id,item_id,item_key,checked_at,created_at,state)
            VALUES('sample-new','sample-device','item','key',(extract(epoch FROM now())*1000)::bigint,400000,'ok');
        RAISE EXCEPTION '跨月重复 ID';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    ASSERT (SELECT count(*) FROM telemetry.sample_ids WHERE id LIKE 'sample-%')=3;
END $$;
SET LOCAL ROLE snmp_test_app;
DO $$ BEGIN
    ASSERT NOT has_table_privilege(current_user,'data.snmp_sample','SELECT');
    ASSERT (SELECT checked_at=300000 FROM data.snmp_latest WHERE device_id='sample-device');
    ASSERT (SELECT count(*)=2 FROM api.sample_buckets('sample-device','item',0,300001,300000));
    ASSERT (SELECT samples=3 AND successes=2 AND numeric_samples=2 AND mean=2
        FROM api.sample_buckets('sample-device','item',0,300001,3600000));
    PERFORM set_config('adms.tenant_id','00000000-0000-0000-0000-000000000002',true);
    ASSERT NOT EXISTS(SELECT FROM data.snmp_latest WHERE device_id='sample-device');
    BEGIN
        PERFORM api.sample_buckets('sample-device','item',0,300001,300000);
        RAISE EXCEPTION '跨租户聚合';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    PERFORM set_config('adms.tenant_id','00000000-0000-0000-0000-000000000001',true);
    ASSERT api.delete_snmp_device_authority('sample-device',400000);
    ASSERT NOT EXISTS(SELECT FROM data.snmp_latest WHERE device_id='sample-device');
END $$;
ROLLBACK;
