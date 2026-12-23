#!/usr/bin/env python3
"""只读核验关键录像进程实际加载的可执行文件属于本次不可变 Release。"""

import argparse
import json
from pathlib import Path
import subprocess


PROGRAMS = {
    "adms-rdaemon.service": "daemon/ADMS_RDaemon",
    "adms-base-connection-gateway.service": "Plugins/baseConnection/bin/base-connection-gateway",
    "adms-recordings-manager.service": "Plugins/recordingsManager/bin/recordings-manager",
    "adms-storage-executor.service": "Plugins/storageExecutor/bin/storage-executor",
}


def main_pid(unit):
    value = subprocess.check_output(
        ["systemctl", "show", "--property=MainPID", "--value", unit], text=True, timeout=5,
    ).strip()
    if not value.isdecimal() or int(value) <= 0:
        raise ValueError("服务没有有效主进程")
    return int(value)


def verify(release, *, pid_reader=main_pid, proc=Path("/proc")):
    """核对路径、inode 和 PID 稳定性；版本不一致、旧已删除进程或读取失败均拒绝。"""
    release = release.resolve(strict=True)
    for unit, relative in PROGRAMS.items():
        expected = release / relative
        pid = pid_reader(unit)
        executable = proc / str(pid) / "exe"
        actual = executable.resolve(strict=True)
        if actual != expected or not executable.samefile(expected) or pid_reader(unit) != pid:
            raise ValueError("进程与当前 Release 不一致")
    return sorted(PROGRAMS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, required=True)
    args = parser.parse_args()
    try:
        units = verify(args.release)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit("RUNTIME_RELEASE_MISMATCH：关键进程与本次 Release 不一致或尚未稳定") from None
    print(json.dumps({"event": "runtime.release_verified", "release": args.release.name, "units": units}))


if __name__ == "__main__":
    main()
