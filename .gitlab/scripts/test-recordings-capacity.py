#!/usr/bin/env python3
"""Linux CI 合成负载：测量两并发 720p 媒体任务，不把合同样本当作真实远程协议验收。"""
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "Plugins/recordingsManager/bin"


def instruction(opcode, *arguments):
    return (",".join(f"{len(value)}.{value}" for value in (opcode, *arguments)) + ";").encode()


def workload(index):
    source = instruction("size", "0", "1280", "720")
    for second in range(13):
        source += instruction("rect", "0", "0", "0", "1280", "720")
        source += instruction("cfill", "12", "0", str(second * 19), "64", "192", "255")
        source += instruction("sync", str(1000 + second * 1000), "1")
    renderer = subprocess.Popen([str(TOOLS / "recordings-renderer"), "1280", "720", "15"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    encoder = subprocess.Popen([str(TOOLS / "ffmpeg"), "-hide_banner", "-loglevel", "error",
        "-threads", "1", "-filter_threads", "1", "-filter_complex_threads", "1",
        "-f", "rawvideo", "-pixel_format", "bgra", "-video_size", "1280x720",
        "-framerate", "15", "-i", "pipe:0", "-an", "-vf", "format=yuv420p",
        "-c:v", "libopenh264", "-threads:v", "1", "-profile:v", "constrained_baseline", "-level:v", "31",
        "-g", "30", "-bf", "0", "-b:v", "1500k", "-video_track_timescale", "15000",
        "-movflags", "+empty_moov+default_base_moof+frag_keyframe", "-f", "mp4", "pipe:1"],
        stdin=renderer.stdout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    renderer.stdout.close()
    done = threading.Event()
    peak_threads = 0
    peak_rss = 0
    cpu_seconds = 0.0

    def monitor():
        nonlocal peak_threads, peak_rss, cpu_seconds
        while not done.wait(0.01):
            threads = rss = 0
            cpu = 0.0
            for process in (renderer, encoder):
                try:
                    fields = dict(line.split(":", 1) for line in Path(f"/proc/{process.pid}/status").read_text().splitlines())
                    threads += int(fields["Threads"])
                    rss += int(fields.get("VmRSS", "0 kB").split()[0])
                    stat = Path(f"/proc/{process.pid}/stat").read_text().split(")", 1)[1].split()
                    cpu += (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")
                except (OSError, KeyError, ValueError):
                    pass
            peak_threads = max(peak_threads, threads)
            peak_rss = max(peak_rss, rss)
            cpu_seconds = max(cpu_seconds, cpu)

    observer = threading.Thread(target=monitor, daemon=True)
    started = time.monotonic()
    observer.start()
    try:
        renderer.stdin.write(source)
        renderer.stdin.close()
        output, _ = encoder.communicate(timeout=120)
        assert renderer.wait(timeout=5) == 0 and encoder.returncode == 0, "媒体任务失败"
        elapsed = time.monotonic() - started
        assert b"moof" in output and b"mdat" in output, "缺少分段输出"
        return {"task": index, "sourceSeconds": 12, "elapsedSeconds": round(elapsed, 3),
                "speed": round(12 / elapsed, 2), "peakProcessThreads": peak_threads,
                "peakRssKiB": peak_rss, "cpuSeconds": round(cpu_seconds, 3), "encodedBytes": len(output)}
    finally:
        done.set()
        observer.join(timeout=2)
        for process in (renderer, encoder):
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
    report = list(workers.map(workload, range(2)))
target = ROOT / ".ci-logs/recordings-capacity.json"
target.parent.mkdir(exist_ok=True)
target.write_text(json.dumps({"sample": "synthetic-guacamole", "tasks": report,
    "defaultBudget": 8, "admission": "1 个共享解析线程 + 每媒体任务预留 7；默认只准入 1 个媒体任务；两并发为独立压力采样"}, ensure_ascii=False, indent=2))
print(target.read_text())
for task in report:
    assert task["peakProcessThreads"] <= 7, f"实际媒体线程超出任务预留预算：{task}"
    assert task["peakRssKiB"] <= 768 * 1024, f"媒体任务超出内存预算：{task}"
    assert task["elapsedSeconds"] < 12, f"预览生成未快于实时：{task}"
