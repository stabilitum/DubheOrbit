"""仅在临时 SNMP 测试库中验证：设备退役或规则编辑持锁时，诊断执行立即拒绝。"""
import subprocess
import threading
import sys
import uuid


def run():
    base = ["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-h", sys.argv[1], "-d", "snmp_test"]
    realm = str(uuid.uuid4())
    device = "diag-" + uuid.uuid4().hex
    rule = "rule-" + uuid.uuid4().hex
    report, ticket = uuid.uuid4(), uuid.uuid4()
    session = f"SET LOCAL ROLE snmp_test_app; SET LOCAL adms.tenant_id='{realm}'; "
    call = (f"api.apply_diagnosis_nodata('{report}','{ticket}','{device}','{rule}',1,300,90,"
            "'operator','approver',9000000000000,(extract(epoch FROM clock_timestamp())*1000)::bigint+2000)")

    def sql(command):
        return subprocess.run(base+["-c", command], check=True, capture_output=True, text=True, timeout=8).stdout.strip()

    sql(f"BEGIN; {session} SELECT api.upsert_snmp_trigger_rule('{rule}','hold','{device}',NULL,"
        "'nodata',NULL,300,'WARN',true,NULL,1,NULL); COMMIT;")
    for lock in (f"SELECT pg_advisory_xact_lock(hashtextextended('snmp-device:{device}',0))",
                 f"SELECT 1 FROM data.snmp_trigger_rule WHERE tenant_id='{realm}' AND id='{rule}' FOR UPDATE"):
        holder = subprocess.Popen(base, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        reader = None
        try:
            holder.stdin.write(f"BEGIN; SET LOCAL statement_timeout='5s'; {lock};\n\\echo READY\n")
            holder.stdin.flush()
            ready = threading.Event()
            def await_ready():
                if any(line.strip() == "READY" for line in holder.stdout):
                    ready.set()
            reader = threading.Thread(target=await_ready, daemon=True)
            reader.start()
            if not ready.wait(7):
                raise RuntimeError("持锁连接未就绪")
            if sql(f"BEGIN; {session} SET LOCAL statement_timeout='1s'; SELECT {call} IS NULL; COMMIT;") != 't':
                raise AssertionError("锁冲突仍写入了规则")
        finally:
            holder.kill()
            holder.wait(timeout=5)
            if reader is not None:
                reader.join(timeout=2)
            holder.stdin.close()
            holder.stdout.close()
    if sql(f"BEGIN; {session} SELECT seconds FROM api.diagnosis_nodata_rules('{device}','{rule}'); ROLLBACK;") != "300":
        raise AssertionError("拒绝后等待秒数发生变化")
    if sql(f"BEGIN; {session} SELECT {call} IS NOT NULL; COMMIT;") != 't':
        raise AssertionError("释放锁后获准变更未能执行")
    print("已验证：持有设备锁、规则锁均立即拒绝，释放后可以执行。")


if __name__ == "__main__":
    run()
