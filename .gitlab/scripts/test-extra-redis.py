"""在一次性、仅回环的 Redis 上验证 TLS、ACL 与工作台操作；不使用平台的 Redis。"""
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, cwd=base, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    password = secrets.token_hex(24)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Redis CI CA", "-keyout", "ca.key", "-out", "ca.crt")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Redis CI", "-keyout", "server.key", "-out", "server.csr")
    (base / "extensions").write_text("subjectAltName=DNS:dbx-redis.test\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "1", "-extfile", "extensions", "-out", "server.crt")
    (base / "users.acl").write_text(f"user default off\nuser fixture on >{password} ~* +ping +scan +type +ttl +pttl +exists +strlen +hlen +llen +scard +zcard +getrange +set +select\n")
    (base / "redis.conf").write_text(f'''bind 127.0.0.1
port 0
tls-port {port}
tls-cert-file server.crt
tls-key-file server.key
tls-ca-cert-file ca.crt
tls-auth-clients no
aclfile users.acl
unixsocket {base}/ready.sock
unixsocketperm 600
save ""
appendonly no
''')
    server = subprocess.Popen(["redis-server", "redis.conf"], cwd=base, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 8
        while not (base / "ready.sock").is_socket():
            if server.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("一次性 Redis 未启动")
            time.sleep(0.05)
        env = dict(os.environ, ADMS_TEST_REDIS_PORT=str(port), ADMS_TEST_REDIS_PASSWORD=password, SSL_CERT_FILE=str(base / "ca.crt"))
        subprocess.run(["go", "test", "-count=1", "-run", "^TestRedisAgentTLS$", "."], env=env, check=True, timeout=90)
    finally:
        server.terminate()
        try:
            server.wait(3)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
