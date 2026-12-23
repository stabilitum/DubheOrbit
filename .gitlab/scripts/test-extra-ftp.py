"""用离线固定的 FTP 服务验证客户端、目录、空文件以及断流提交边界。"""
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tarfile
import tempfile
import threading

root = Path(__file__).resolve().parents[2]
archive = root / '.gitlab/toolchains/pyftpdlib-2.1.0.tar.gz'
if hashlib.sha256(archive.read_bytes()).hexdigest() != '5e92e7ba37c3e458ec458e5c201e2deb992cb6011c963e6a8512a634d8d80116':
    raise SystemExit('FTP 测试依赖摘要不匹配')
with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    with tarfile.open(archive) as package:
        for member in package:
            if member.isfile() and member.name.startswith('pyftpdlib-2.1.0/pyftpdlib/') and member.name.endswith('.py'):
                dest = (base / member.name).resolve()
                dest.relative_to(base)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(package.extractfile(member).read())
    sys.path.insert(0, str(base / 'pyftpdlib-2.1.0'))
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import FTPServer
    share = base / 'share'
    share.mkdir()
    password = secrets.token_hex(24)
    auth = DummyAuthorizer()
    auth.add_user('fixture', password, str(share), perm='elradfmw')
    FTPHandler.authorizer = auth
    server = FTPServer(('127.0.0.1', 0), FTPHandler)
    env = dict(os.environ, ADMS_TEST_FTP_PORT=str(server.socket.getsockname()[1]), ADMS_TEST_FTP_PASSWORD=password)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        subprocess.run(['go', 'test', '-count=1', '-run', '^TestPassiveFTP$', '.'], env=env, cwd=root / 'Plugins/ExtraConnection', check=True, timeout=90)
    finally:
        server.close_all()
