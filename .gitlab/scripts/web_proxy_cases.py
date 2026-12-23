"""用作业独占的上游检查实际代理响应；不签发业务票据。"""
from contextlib import ExitStack, closing
from http.client import HTTPSConnection, RemoteDisconnected
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import UnixStreamServer
import runpy
import ssl
import subprocess
import sys
from threading import Thread


# Apache 直接转发 101；测试上游使用与真实 Gateway 相同的编译期策略。
HANDSHAKE_HEADERS = runpy.run_path(str(Path(__file__).resolve().parents[2] / 'scripts/security/proxy-policy.py'))['handshake_headers']()
LIST = '/api/v1/remote/recordings'
MEDIA = LIST + '/ci/media/segment'
FILES = '/api/v1/remote/sessions/ci/files'
WS = '/ws/connection'
PANEL = 'panel.example.test:10240'
LOGIN = '/api/v1/auth/login'
UPGRADE = {'Upgrade': 'websocket', 'Connection': 'Upgrade', 'Sec-WebSocket-Version': '13'}
# RFC 6455 的公开握手示例，避免两端依赖同一段计算逻辑。
KEY = 'dGhlIHNhbXBsZSBub25jZQ=='
ACCEPT = 's3pPLMBiTxaQ9kYGzzhZRbK+xOo='


class Upstream(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 5

    def log_message(self, *args):
        pass

    def reply(self, status, body, **headers):
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        # 故意返回可共享缓存的头；入口必须覆盖，不能缓存私有文件。
        self.send_header('Cache-Control', 'public, max-age=3600')
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        if self.path == '/internal/panel-access' and isinstance(self.server, HTTPServer):
            allowed_source = (self.headers.get('X-ADMS-Panel-IP') == '1'
                              and self.headers.get('X-Real-IP') == '127.0.0.4')
            self.reply(204 if self.headers.get('Host') == PANEL or allowed_source else 403, b'')
            return
        if isinstance(self.server, UnixStreamServer):
            if (self.path == WS and self.headers.get('Upgrade', '').lower() == 'websocket'
                    and self.headers.get('Sec-WebSocket-Version') == '13'
                    and self.headers.get('Sec-WebSocket-Key') == KEY):
                origin = self.headers.get('Origin')
                if origin not in ('https://' + PANEL, 'https://127.0.0.1') or (
                    origin == 'https://' + PANEL and not self.mapped_headers()
                ):
                    self.reply(400, b'')
                    return
                self.send_response(101)
                self.send_header('Connection', 'Upgrade')
                self.send_header('Upgrade', 'websocket')
                self.send_header('Sec-WebSocket-Accept', ACCEPT)
                for name, value in HANDSHAKE_HEADERS.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(b'\x88\x02\x03\xe8')
                self.close_connection = True
                return
        elif self.path == LIST + '/restricted':
            self.reply(403, b'{}', **{'Content-Type': 'application/json'})
            return
        elif self.path == LIST:
            self.reply(401, b'{}', **{'Content-Type': 'application/json'})
            return
        elif self.path == MEDIA and self.headers.get('Range') == 'bytes=2-4':
            self.reply(206, b'234', **{'Content-Range': 'bytes 2-4/10', 'Content-Type': 'video/mp4'})
            return
        self.reply(404, b'')

    def do_POST(self):
        if self.path == LOGIN and isinstance(self.server, HTTPServer):
            # 登录凭据验证在浏览器作业运行。此处只验证入口交付给认证服务的主机、端口与来源。
            self.reply(200 if self.mapped_headers() else 400, b'{}')
        elif self.path == FILES and isinstance(self.server, HTTPServer):
            self.reply(200, b'\x00\x80\xff', **{'Content-Disposition': 'attachment; filename="ci.bin"'})
        else:
            self.reply(404, b'')

    def mapped_headers(self):
        expected = {'Host': PANEL, 'X-Forwarded-Host': PANEL, 'X-Forwarded-Port': '10240',
                    'X-Forwarded-Proto': 'https', 'X-Real-IP': '127.0.0.1', 'X-Forwarded-For': '127.0.0.1'}
        mismatched = [name for name, value in expected.items() if self.headers.get_all(name) != [value]]
        if self.headers.get('Forwarded') is not None:
            mismatched.append('Forwarded')
        if mismatched:
            print(f'代理转发头不匹配：{", ".join(mismatched)}', flush=True)
        return not mismatched


def check_proxy_responses(tmp, port, backend, kind):
    """启动私有上游并核对代理后的响应；退出时释放套接字和线程。"""
    context = ssl.create_default_context(cafile=str(tmp / 'cert'))
    with ExitStack() as stack:
        gateway = stack.enter_context(UnixStreamServer(str(tmp / 'gateway.sock'), Upstream))
        stack.callback((tmp / 'gateway.sock').unlink, missing_ok=True)
        for server in (backend, gateway):
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)

        def mapped_request(method, path, host, extra=None, source='127.0.0.1'):
            headers = {'Host': host, 'Connection': 'close', 'X-Forwarded-Host': 'spoof.invalid' if host == PANEL else PANEL,
                       'X-Forwarded-Port': '444', 'X-Forwarded-Proto': 'http',
                       'X-Real-IP': '192.0.2.35', 'X-Forwarded-For': '192.0.2.35',
                       'Forwarded': 'for=192.0.2.35', **(extra or {})}
            with closing(HTTPSConnection('127.0.0.1', port, context=context, timeout=5,
                                         source_address=(source, 0))) as conn:
                conn.request(method, path, headers=headers)
                with conn.getresponse() as response:
                    return response.status, response.read()

        index = (tmp / 'current/web/index.html').read_bytes()
        if kind == 'nginx':
            for source in ('127.0.0.2', '127.0.0.3', '127.0.0.4'):
                if mapped_request('GET', '/', '127.0.0.1', source=source) != (200, index):
                    raise ValueError('指定掩码内或来源白名单中的设备未获面板访问许可')
            try:
                mapped_request('GET', '/', '127.0.0.1', source='127.0.0.5')
            except (RemoteDisconnected, ConnectionResetError):
                pass
            else:
                raise ValueError('未登记的网段外来源访问面板 IP 时连接未断开')
            if mapped_request('GET', '/', PANEL, source='127.0.0.5') != (200, index):
                raise ValueError('已登记域名和端口未向外部来源开放')
        upgrade = {**UPGRADE, 'Sec-WebSocket-Key': KEY, 'Origin': 'https://' + PANEL}
        for method, path, extra, expected in [
            ('GET', '/', {}, (200, index)), ('POST', LOGIN, {}, (200, b'{}')),
            ('GET', WS, upgrade, (101, b'')),
        ]:
            if mapped_request(method, path, PANEL, extra) != expected:
                raise ValueError(f'允许的映射入口未到达预期目标：{method} {path}')
            for refused in ('panel.example.test:10241', 'panel.example.test.invalid:10240'):
                try:
                    status, _ = mapped_request(method, path, refused, extra)
                except (RemoteDisconnected, ConnectionResetError):
                    if kind == 'nginx':
                        continue
                    raise
                if kind == 'nginx' or status not in (403, 421):
                    raise ValueError(f'未拒绝白名单外主机或端口：{method} {path}，HTTP {status}')

        for method, path, extra, status, body, expected in (
            ('GET', LIST, {}, 401, b'{}', {}),
            ('GET', LIST + '/restricted', {}, 403, b'{}', {}),
            ('POST', FILES, {}, 200, b'\x00\x80\xff', {'Content-Disposition': 'attachment; filename="ci.bin"'}),
            ('GET', MEDIA, {'Range': 'bytes=2-4'}, 206, b'234', {'Content-Range': 'bytes 2-4/10'}),
            ('GET', WS, {**UPGRADE, 'Sec-WebSocket-Key': KEY, 'Origin': 'https://127.0.0.1'},
             101, b'', {'Sec-WebSocket-Accept': ACCEPT}),
        ):
            with closing(HTTPSConnection('127.0.0.1', port, context=context, timeout=5)) as conn:
                conn.request(method, path, headers={'Host': '127.0.0.1', 'Connection': 'close', **extra})
                with conn.getresponse() as response:
                    if (response.status != status or response.read() != body
                            or any(response.getheader(k) != v for k, v in expected.items())):
                        raise ValueError(f'代理响应与预期不符：{method} {path}，状态 {response.status}')
                    headers = tmp / 'response.headers'
                    headers.write_bytes(f'HTTP/1.1 {status}\r\n'.encode() + response.headers.as_bytes())
                    print(f'正在核对 {method} {path}（HTTP {status}）响应头', flush=True)
                    subprocess.run([sys.executable, str(Path(__file__).with_name('check-response-policy.py')),
                                    str(headers), 'private'], check=True)
