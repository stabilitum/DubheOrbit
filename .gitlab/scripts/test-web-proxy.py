#!/usr/bin/env python3
"""在 CI 的私有目录启动实际 HTTPS 代理，用本次 dist 检查页面刷新、资源、缓存和代理错误。"""
from contextlib import ExitStack, closing
from http.server import HTTPServer
import grp
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from web_proxy_cases import Upstream, check_proxy_responses

SCRIPTS = Path(__file__).resolve().parent
TEMPLATES = SCRIPTS.parent / 'webserver'


def loopback():
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    return sock


def configure(kind, tmp, port, backend):
    source = (TEMPLATES / f'adms-{kind}.conf.template').read_text()
    for key, value in {'__DEPLOY_ROOT__': str(tmp), '__BACKEND_PORT__': str(backend),
                       '__API_PREFIX__': '/api/v1', '__TLS_HOST__': '127.0.0.1',
                       '__PANEL_NETWORK__': '127.0.0.2/31',
                       '__TLS_CERT__': str(tmp / 'cert'), '__TLS_KEY__': str(tmp / 'key'),
                       '/run/devicemanage/gateway/gateway.sock': str(tmp / 'gateway.sock')}.items():
        source = source.replace(key, value)
    if kind == 'apache-tls':
        source = source.replace('*:443>', f'127.0.0.1:{port}>').replace('${APACHE_LOG_DIR}', str(tmp))
        modules = ('mpm_event unixd authz_core authz_host log_config mime dir env setenvif socache_shmcb '
                   'ssl rewrite headers proxy proxy_http proxy_wstunnel').split()
        loads = []
        for mod in modules:
            path = Path('/usr/lib/apache2/modules') / f'mod_{mod}.so'
            if path.is_file():
                loads.append(f'LoadModule {mod}_module {path}')
        prelude = '\n'.join(loads)
        user = pwd.getpwuid(os.getuid()).pw_name
        group = grp.getgrgid(os.getgid()).gr_name
        source = source.replace('/etc/adms/web-probe/apache-panel-map.py', str(SCRIPTS / 'apache-panel-map.py'))
        source = source.replace('${APACHE_RUN_USER}:${APACHE_RUN_GROUP}', f'{user}:{group}')
        return (f'ServerRoot "{tmp}"\nDefaultRuntimeDir "{tmp}"\nPidFile "{tmp}/pid"\n'
                f'ErrorLog "{tmp}/error.log"\n{prelude}\nListen 127.0.0.1:{port}\n'
                f'ServerName 127.0.0.1\nUser {user}\nGroup {group}\nTypesConfig /etc/mime.types\n'
                'DirectoryIndex index.html\n' + source)
    source = source.replace('listen 443 ssl', f'listen 127.0.0.1:{port} ssl').replace('listen [::]:443 ssl default_server;', '')
    source = source.replace('/var/log/nginx/', str(tmp) + '/')
    dirs = '\n'.join(f'{item}_temp_path {tmp}/{item};' for item in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'))
    return (f'pid {tmp}/pid;\nerror_log {tmp}/error.log;\nevents {{}}\nhttp {{\n'
            f'include /etc/nginx/mime.types;\n{dirs}\n{source}\n}}\n')


def check(binary, kind, tmp, backend_port, backend=None):
    with closing(loopback()) as ephemeral:
        port = ephemeral.getsockname()[1]
    conf = tmp / f'{kind}.conf'
    conf.write_text(configure(kind, tmp, port, backend_port))
    cmd = [binary, '-f', str(conf), '-DFOREGROUND'] if kind == 'apache-tls' else [binary, '-p', str(tmp), '-c', str(conf), '-g', 'daemon off;']
    proc = subprocess.Popen(cmd, cwd=tmp)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                err = tmp / 'error.log'
                raise RuntimeError(err.read_text()[-1500:] if err.exists() else '验收代理启动失败')
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.2):
                    break
            except OSError:
                time.sleep(.05)
        if backend is not None:
            check_proxy_responses(tmp, port, backend, kind)
            return
        base = f'https://127.0.0.1:{port}'
        # 复用实际部署检查；只改探测端口。Host 保持生产模板允许的固定值。
        subprocess.run(['bash', '-eu', '-o', 'pipefail', '-c', '''
SCRIPT_DIR="$1"; source "$SCRIPT_DIR/webserver.sh"
log() { echo "$*"; }; warn() { echo "$*" >&2; }
adms_web_verify_static_assets "$2" --noproxy '*' --cacert "$3" --header 'Host: 127.0.0.1'
''', 'proxy-ci', str(SCRIPTS), base, str(tmp / 'cert')], check=True)
        headers = tmp / 'headers'
        code = subprocess.check_output(['curl', '--noproxy', '*', '--cacert', str(tmp / 'cert'), '-sS', '-m', '5',
            '-H', 'Host: 127.0.0.1', '-D', str(headers), '-o', '/dev/null', '-w', '%{http_code}', base + '/api/v1/auth/session'], text=True)
        if code not in ('502', '503'):
            raise ValueError('未收到预期的上游不可用响应：' + code)
        subprocess.run([sys.executable, str(SCRIPTS / 'check-response-policy.py'), str(headers), 'private'], check=True)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def main():
    proxies = [(p, kind) for name, kind in [('apache2', 'apache-tls'), ('nginx', 'nginx')]
               if (p := shutil.which(name, path=os.defpath + ':/usr/sbin:/usr/local/sbin'))]
    if not any(kind == 'nginx' for _, kind in proxies) or os.getuid() == 0:
        sys.exit('需要以普通 Runner 用户运行，并预装带 auth_request 模块的 Nginx')
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='adms-proxy-ci-')))
        shutil.copytree(Path(sys.argv[1]), tmp / 'releases/ci/web')
        (tmp / 'current').symlink_to(tmp / 'releases/ci', target_is_directory=True)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '1',
            '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', str(tmp/'key'),
            '-out', str(tmp/'cert')], stderr=subprocess.DEVNULL, check=True)
        for binary, kind in proxies:
            # 分开启动代理，避免 Apache 对故障上游的退避影响成功路径。
            with closing(loopback()) as unavailable:
                check(binary, kind, tmp, unavailable.getsockname()[1])
            with HTTPServer(('127.0.0.1', 0), Upstream) as backend:
                check(binary, kind, tmp, backend.server_port, backend)
            print(f'{kind} 生产模板和构建产物通过 HTTPS 响应检查', flush=True)


if __name__ == '__main__':
    main()
