#!/usr/bin/env python3
"""仅在 CI 独立 PostgreSQL 集群中制造锁交叉；不用真实录像和部署数据。"""
import json
import os
import queue
import subprocess
import sys
import threading
import time
import uuid

HOST = sys.argv[1]
BASE = ["psql", "-X", "-qAt", "-h", HOST, "-d", "audit_test", "-v", "ON_ERROR_STOP=1"]


def sql(statement):
    result = subprocess.run(BASE + ["-c", statement], capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise AssertionError("临时数据库 SQL 执行失败")
    return result.stdout.strip()


def exercise(operation, contender):
    generation, job, lease, object_id = [str(uuid.uuid4()) for _ in range(4)]
    recording = "rr-lock-" + str(uuid.uuid4())
    now = int(time.time() * 1000)
    sql(f"""
        INSERT INTO data.remote_recordings(recording_id,session_id,user_id,device_id,protocol,
          storage_operation_id,wrapped_dek,state,created_at,started_at,finished_at)
        VALUES('{recording}','rs-{job}','owner-lock','device-lock','rdp',gen_random_uuid(),
          'synthetic','COMPLETED',{now-10000},{now-9000},{now-1000});
        INSERT INTO data.recording_generations(generation_id,recording_id,profile_version,state,
          source_expires_at_ms,preview_expires_at_ms,source_finished,created_at_ms,updated_at_ms,
          durable_next_frame) VALUES('{generation}','{recording}',1,'RUNNING',
          {now+604800000},{now+2592000000},TRUE,{now},{now},100);
        INSERT INTO data.recording_jobs(job_id,generation_id,owner_id,kind,priority,state,
          lease_token,lease_expires_at_ms,attempts,available_at_ms,created_at_ms,updated_at_ms)
        VALUES('{job}','{generation}','owner-lock','PREVIEW',1,'RUNNING','{lease}',
          {now+120000},1,{now},{now},{now});
        INSERT INTO data.recording_media_objects(object_id,generation_id,storage_operation_id,
          wrapped_dek,kind,sequence,first_frame,end_frame_exclusive,start_ms,duration_ms,state,
          expires_at_ms,created_at_ms) VALUES('{object_id}','{generation}',gen_random_uuid(),
          'synthetic','SEGMENT',0,0,100,0,6000,'WRITING',{now+2592000000},{now});
    """)
    commands = {
        "progress": f"SELECT api.recordings_v2_progress('{job}','{lease}',2,100,{now});",
        "commit": f"SELECT api.recordings_v2_commit('{job}','{lease}','{object_id}',{now});",
        "finish": f"SELECT api.recordings_v2_finish_job('{job}','{lease}',NULL,{now});",
        "media_progress": f"SELECT api.recordings_v2_media_progress('{job}','{lease}',FALSE,{now});",
        "claim": f"SELECT count(*) FROM api.recordings_v2_claim({now},gen_random_uuid(),'PREVIEW');",
    }
    if contender == "claim":
        # 触发领取时的耗尽维护：必须跳过被占用的代次，不能先锁 job。
        sql(f"UPDATE data.recording_jobs SET attempts=8,lease_expires_at_ms={now-1} WHERE job_id='{job}'")
    blocker = subprocess.Popen(BASE, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, bufsize=1)
    lines = queue.Queue()

    def collect():
        for line in blocker.stdout:
            lines.put(line.strip())

    reader = threading.Thread(target=collect, daemon=True)
    reader.start()
    worker = None
    try:
        blocker.stdin.write(f"BEGIN; SET LOCAL statement_timeout='5s'; SET LOCAL deadlock_timeout='100ms';\n"
                            f"SELECT 1 FROM data.recording_generations WHERE generation_id='{generation}' FOR UPDATE;\n"
                            "\\echo LOCKED\n")
        blocker.stdin.flush()
        while lines.get(timeout=10) != "LOCKED":
            pass
        name = "recordings-lock-" + uuid.uuid4().hex
        worker = subprocess.Popen(BASE + ["-c", "SET statement_timeout='5s'; SET deadlock_timeout='100ms'; "
                                  + commands[contender]], env={**os.environ, "PGAPPNAME": name},
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if contender != "claim":
            deadline = time.monotonic() + 5
            while sql(f"SELECT count(*) FROM pg_stat_activity WHERE application_name='{name}' AND wait_event_type='Lock'") != "1":
                if worker.poll() is not None or time.monotonic() > deadline:
                    raise AssertionError("并发控制操作未抵达锁屏障")
                time.sleep(0.01)
        else:
            # 领取维护应无等待返回；旧实现在这里会持有 job 后等 generation。
            worker.wait(timeout=3)
        request = (f"SELECT api.recordings_v2_export('{recording}','owner-lock',{now});" if operation == "export"
                   else f"SELECT api.recordings_v2_watch('{recording}',{now},2000,10000,30000);")
        blocker.stdin.write(request + "\nCOMMIT;\n\\echo COMMITTED\n\\q\n")
        blocker.stdin.flush()
        while lines.get(timeout=10) != "COMMITTED":
            pass
        blocker.wait(timeout=5)
        output, _ = worker.communicate(timeout=8)
        assert blocker.returncode == 0 and worker.returncode == 0, "控制面并发出现死锁或失败"
        if contender != "claim":
            assert output.strip().endswith("t"), "控制面并发被静默拒绝"
        target, count = sql(f"SELECT target_ms,(SELECT count(*) FROM data.recording_jobs WHERE generation_id='{generation}' AND kind='EXPORT') "
                            f"FROM data.recording_generations WHERE generation_id='{generation}'").split("|")
        assert int(target) == (86400000 if operation == "export" else 32000)
        assert int(count) == (1 if operation == "export" else 0)
        if contender == "progress":
            assert sql(f"SELECT next_raw_chunk FROM data.recording_generations WHERE generation_id='{generation}'") == "2"
        if contender == "commit":
            assert sql(f"SELECT state FROM data.recording_media_objects WHERE object_id='{object_id}'") == "COMMITTED"
        print(json.dumps({"stage": "recordings-lock-order", "operation": operation,
                          "contender": contender, "status": "success"}), flush=True)
    finally:
        for process in (blocker, worker):
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
        reader.join(timeout=2)
        # 只删除本函数创建的随机合成对象；集群本身由既有 CI trap 回收。
        sql(f"DELETE FROM data.recording_media_objects WHERE generation_id='{generation}'; "
            f"DELETE FROM data.recording_jobs WHERE generation_id='{generation}'; "
            f"DELETE FROM data.recording_generations WHERE generation_id='{generation}'; "
            f"DELETE FROM data.remote_recordings WHERE recording_id='{recording}';")


realm = uuid.UUID(sql("SELECT id FROM data.tenants WHERE code='default'"))
os.environ["PGOPTIONS"] = f"-c adms.tenant_id={realm}"
for action in ("export", "watch"):
    for competitor in ("progress", "commit", "finish", "media_progress", "claim"):
        exercise(action, competitor)
