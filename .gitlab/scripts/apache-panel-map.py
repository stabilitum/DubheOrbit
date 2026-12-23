"""为 Apache RewriteMap 查询 RDaemon 的面板入口白名单。每行只返回 allow 或 deny。"""
import http.client
import re
import sys


def allowed(authority, port):
    if not re.fullmatch(rb'[A-Za-z0-9.\-:\[\]]{1,245}', authority):
        return False
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
    try:
        conn.request('GET', '/internal/panel-access', headers={'Host': authority.decode('ascii')})
        return conn.getresponse().status == 204
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


if __name__ == '__main__':
    backend_port = int(sys.argv[1])
    if not 1 <= backend_port <= 65535:
        sys.exit(1)
    for line in sys.stdin.buffer:
        print('allow' if allowed(line.rstrip(b'\n'), backend_port) else 'deny', flush=True)
