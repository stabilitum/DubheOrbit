#!/usr/bin/env python3
"""仅 CI：临时多密钥 SSH 服务复现协商差异，调用生产路径验证 pinning。"""

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def run(command, **kwargs):
    return subprocess.run(command, check=True, timeout=20, **kwargs)


root = Path(os.environ["CI_PROJECT_DIR"])
source = root / "Plugins/baseConnection"
with tempfile.TemporaryDirectory(prefix="adms-ssh-host-key-") as temporary:
    folder = Path(temporary)
    harness = folder / "host-key-test"
    run(["gcc", "-Wall", "-Wextra", "-Werror", "-I" + str(source),
         "-I" + str(source / "src/common-ssh"), "-I" + str(source / "src/libguac"),
         str(root / ".gitlab/scripts/test-ssh-host-key.c"),
         str(source / "src/common-ssh/.libs/libguac_common_ssh.a"),
         str(source / "src/common/.libs/libguac_common.a"),
         "-L" + str(source / "src/libguac/.libs"), "-lguac", "-lssh2", "-lssl", "-lcrypto",
         "-lpthread", "-o", str(harness)])
    environment = {**os.environ, "LD_LIBRARY_PATH": str(source / "src/libguac/.libs")}
    keys = []
    for algorithm in ("ed25519", "ecdsa", "rsa"):
        key = folder / algorithm
        run(["ssh-keygen", "-q", "-t", algorithm, "-N", "", "-f", str(key)])
        keys.append(key)
    wrong = folder / "wrong"
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(wrong)])
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    config = folder / "sshd_config"
    config.write_text(
        f"Port {port}\nListenAddress 127.0.0.1\nPidFile {folder / 'sshd.pid'}\n"
        "UsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
        "HostKeyAlgorithms ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-ed25519\n"
        + "".join(f"HostKey {key}\n" for key in keys), encoding="utf-8")
    with (folder / "sshd.log").open("w+") as log:
        server = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(config)],
                                  stdout=log, stderr=log)
        try:
            for _ in range(40):
                if server.poll() is not None:
                    log.seek(0)
                    raise RuntimeError("临时 SSH 服务启动失败：" + log.read())
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("临时 SSH 服务就绪超时")
            for key in keys + [wrong]:
                fields = key.with_suffix(".pub").read_text().split()
                line = f"[127.0.0.1]:{port} {fields[0]} {fields[1]}"
                expectation = "reject" if key == wrong else "rsa-sha2" if key.name == "rsa" else "match"
                run([str(harness), str(port), line, expectation],
                    env=environment)
            run([str(harness), str(port), f"[127.0.0.1]:{port} ssh-dss AAAA", "reject"],
                env=environment)
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
print("SSH 多算法匹配、错误公钥拒绝及非法算法拒绝通过")
