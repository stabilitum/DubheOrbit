#!/usr/bin/env python3
"""生成并核对三条部署路径的浏览器安全头；只处理有明确标记的片段。"""
import argparse
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = {
    '.gitlab/webserver/adms-apache-tls.conf.template': 'apache',
    '.gitlab/webserver/adms-nginx.conf.template': 'nginx',
    'scripts/nginx/adms-v1.conf.template': 'manual',
}
START = '    # ADMS 响应头：由 scripts/security/proxy-policy.py 生成。\n'
END = '    # ADMS 响应头结束。\n'


def headers(kind):
    # 入口仅允许同源 WebSocket。浏览器依据文档 URL 保留映射端口。
    extra = '__CSP_CONNECT_ORIGINS__' if kind == 'manual' else ''
    csp = ("default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
           "form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
           "img-src 'self' data: blob:; font-src 'self' data:; media-src 'self' blob:; "
           f"connect-src 'self'{extra}; worker-src 'self' blob:")
    return {
        'Strict-Transport-Security': 'max-age=31536000',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
        'Content-Security-Policy': csp,
    }


def handshake_headers():
    return {**headers('gateway'), 'Cache-Control': 'private, no-store'}


def block(kind):
    lines = []
    for name, value in headers(kind).items():
        if kind == 'manual' and name == 'Strict-Transport-Security':
            lines.append('__HSTS_DIRECTIVE__')
        elif kind == 'apache':
            lines.append(f'    Header always set {name} "{value}"')
        else:
            lines.append(f'    add_header {name} "{value}" always;')
    return START + '\n'.join(lines) + '\n' + END


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='按当前策略更新三个模板，默认只检查')
    args = parser.parse_args()
    # Rust 将这份常量表编入 Gateway，升级握手不依赖代理是否处理 1xx。
    manifest = ROOT / 'RDaemon/src/bin/policy/websocket_headers.inc'
    table = '&[\n' + ''.join(f'    ({json.dumps(k.lower())}, {json.dumps(v)}),\n' for k, v in handshake_headers().items()) + ']\n'
    if args.write:
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(table, encoding='utf-8', newline='\n')
    elif not manifest.exists() or manifest.read_text(encoding='utf-8') != table:
        raise SystemExit('Gateway 握手安全头偏离代理策略')
    for filename, kind in TEMPLATES.items():
        path = ROOT / filename
        source = path.read_text(encoding='utf-8')
        if source.count(START) != 1 or source.count(END) != 1 or source.index(START) >= source.index(END):
            raise SystemExit(f'{filename} 缺少唯一的响应头片段')
        expected = source[:source.index(START)] + block(kind) + source[source.index(END) + len(END):]
        if expected != source:
            if not args.write:
                raise SystemExit(f'{filename} 偏离响应头策略，请使用 --write 重新生成模板')
            path.write_text(expected, encoding='utf-8', newline='\n')


if __name__ == '__main__':
    main()
