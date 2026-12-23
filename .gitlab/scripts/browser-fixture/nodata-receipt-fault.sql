-- 只加载到浏览器作业私有的主库；SNMP 写入成功后，首次记录该工单回执的事务故意失败。
-- 序列递增不随回滚撤销，后台能在第二次记录同一张回执时完成对账。
BEGIN;
DO $$ BEGIN
 IF current_database()<>'device_manage' OR current_setting('data_directory')<>'/tmp/db/data'
    OR current_user<>'adms-rdaemon' OR inet_client_addr() IS NOT NULL THEN
   RAISE EXCEPTION '需要作业私有的本地验收数据库';
 END IF;
END $$;
CREATE SCHEMA qa_nodata_receipt;
CREATE SEQUENCE qa_nodata_receipt.attempts;
CREATE FUNCTION qa_nodata_receipt.interrupt_once() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF nextval('qa_nodata_receipt.attempts') = 1 THEN RAISE lock_not_available; END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION qa_nodata_receipt.interrupt_once() FROM PUBLIC;
CREATE TRIGGER qa_interrupt_receipt BEFORE UPDATE OF applied_revision ON data.device_diagnoses
FOR EACH ROW WHEN (NEW.id=:'ticket'::uuid AND NEW.applied_revision IS NOT NULL)
EXECUTE FUNCTION qa_nodata_receipt.interrupt_once();
COMMIT;
