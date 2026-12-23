#!/usr/bin/env python3
"""在测试机上核对已激活的发行目录、RDP 依赖和 socket 实例，不使用设备凭据。"""
import ctypes
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import subprocess
import sys


def check_library(plugin):
    rdp = ctypes.CDLL(str(plugin / "src/protocols/rdp/.libs/libguac-client-rdp.so"), mode=os.RTLD_NOW)
    version = [ctypes.c_int() for _ in range(3)]
    rdp.freerdp_get_version.argtypes = [ctypes.POINTER(ctypes.c_int)] * 3
    rdp.freerdp_get_version.restype = None
    rdp.freerdp_get_version(*(ctypes.byref(v) for v in version))
    actual = ".".join(str(v.value) for v in version)
    locked = re.search(r"^version=(\d+\.\d+\.\d+)$", (plugin / "build-freerdp.sh").read_text(), re.M)
    if not locked or actual != locked[1]:
        raise RuntimeError(f"已部署 FreeRDP 版本不符：{actual}")
    rdp.freerdp_get_build_config.restype = ctypes.c_char_p
    options = dict(pair.split("=", 1) for pair in rdp.freerdp_get_build_config().decode().splitlines()[0].split() if "=" in pair)
    for option in ("WITH_KRB5", "WITH_SMARTCARD_EMULATE"):
        if options.get(option, "").upper() not in {"ON", "TRUE", "1", "YES"}:
            raise RuntimeError(f"已部署 FreeRDP 缺少域登录能力：{option}")
    pkinit = ctypes.CDLL(str(plugin / "freerdp-runtime/lib/pkinit.so"), mode=os.RTLD_NOW)
    getattr(pkinit, "clpreauth_pkinit_initvt")
    loaded = {Path(row.split()[-1]) for row in Path("/proc/self/maps").read_text().splitlines()
              if re.search(r"/lib(?:freerdp(?:-client)?3|winpr3)\.so(?:\.|$)", row)}
    if not loaded or any(file.parent != plugin / "freerdp-runtime/lib" for file in loaded):
        raise RuntimeError("RDP 加载了发行目录以外的库")
    print(f"已验证发行版 RDP 动态库，FreeRDP {actual}")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--library":
        check_library(Path(sys.argv[2]))
        return
    root = Path(sys.argv[1])
    release = (root / "current").resolve(strict=True)
    if release != root / "releases" / sys.argv[2]:
        raise RuntimeError("当前激活目录与部署流水线的提交不一致")
    agent = release / "Plugins/agentContainer"
    if json.loads((agent / "plugin.json").read_text())["enabled"] is not False:
        raise RuntimeError("测试机 AgentContainer 必须禁用")
    subprocess.run([str(agent / "bin/agent-container"), "--check"], check=True, timeout=5)
    print("已验证 AgentContainer 禁用清单及自检入口")
    plugin = release / "Plugins/baseConnection"
    paths = [plugin / "freerdp-runtime/lib", *(plugin / "src" / name / ".libs" for name in
             ("libguac", "common", "common-ssh", "terminal", "protocols/rdp"))]
    subprocess.run([sys.executable, __file__, "--library", str(plugin)],
                   env={**os.environ, "LD_LIBRARY_PATH": ":".join(map(str, paths))}, check=True, timeout=15)
    uid = pwd.getpwnam("adms-rdaemon").pw_uid
    for service, action, expected in (
        ("extra-connection", "capabilities", {"ok": True, "apiVersion": 1, "protocols": ["ftp", "sftp", "smb", "nfs", "winrm"]}),
        ("database-workspace", "workspace_status", {"ok": True, "apiVersion": 1, "service": "database-workspace"}),
    ):
        path = f"/run/devicemanage/{service}.sock"
        info = os.lstat(path)
        if os.geteuid() != uid or info.st_uid != uid or not stat.S_ISSOCK(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise RuntimeError(f"{service} 调用身份或 socket 的属主、类型、权限不符")
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect(path)
            body = json.dumps({"Action": action}).encode()
            client.sendall(struct.pack("!I", len(body)) + body)
            client.shutdown(socket.SHUT_WR)
            with client.makefile("rb") as stream:
                data = stream.read(2049)
        if len(data) > 2048 or json.loads(data) != expected:
            raise RuntimeError(f"{service} 工作进程响应异常")
    print(f"已验证发行目录 {release.name}、文件和数据库工作进程的受限 socket")


if __name__ == "__main__":
    main()
