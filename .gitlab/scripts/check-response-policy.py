#!/usr/bin/env python3
"""只检查 curl 保存的最终响应头。失败仅输出策略名，不记录 Cookie 或票据。"""
from email.parser import BytesHeaderParser
from pathlib import Path
import sys


def require(ok, field):
    if not ok:
        raise ValueError(f'实际 HTTP 响应不满足策略：{field}')


def verify(raw, mode):
    blocks = [block for block in raw.replace(b'\r\n', b'\n').split(b'\n\n') if block.startswith(b'HTTP/')]
    require(bool(blocks), '响应头')
    headers = BytesHeaderParser().parsebytes(blocks[-1].split(b'\n', 1)[1])

    def one(name):
        values = headers.get_all(name, [])
        require(len(values) == 1, name)
        return values[0].strip().lower()

    def clauses(value, separator):
        return {item.strip() for item in value.split(separator) if item.strip()}

    require(one('X-Frame-Options') == 'deny', 'X-Frame-Options')
    require(one('X-Content-Type-Options') == 'nosniff', 'X-Content-Type-Options')
    require(one('Referrer-Policy') in {'strict-origin-when-cross-origin', 'no-referrer', 'same-origin'}, 'Referrer-Policy')
    hsts = [part[8:] for part in clauses(one('Strict-Transport-Security'), ';') if part.startswith('max-age=')]
    require(len(hsts) == 1 and hsts[0].isdecimal() and int(hsts[0]) > 0, 'Strict-Transport-Security')
    require({f'{key}=()' for key in ('camera','microphone','usb','geolocation','payment')} <= clauses(one('Permissions-Policy'), ','), 'Permissions-Policy')
    csp = [part.split() for part in one('Content-Security-Policy').split(';') if part.strip()]
    for directive, expected in [('default-src', "'self'"), ('script-src', "'self'"), ('base-uri', "'self'"), ('object-src', "'none'"), ('frame-ancestors', "'none'"), ('form-action', "'self'")]:
        require([values[1:] for values in csp if values[0] == directive] == [[expected]], 'CSP ' + directive)
    require(not any(parts[0] in ('script-src-attr','script-src-elem') and parts[1:] not in (["'none'"],["'self'"]) for parts in csp), 'CSP 脚本覆盖策略')
    cache = clauses(one('Cache-Control'), ',')
    if mode == 'private':
        require({'private', 'no-store'} <= cache and not any(x in {'public','immutable'} or x.startswith('s-maxage=') for x in cache), '私有响应缓存')
    elif mode == 'page':
        require(('no-cache' in cache or {'private', 'no-store'} <= cache) and not any(
            x in {'public', 'immutable'} or x.startswith('s-maxage=') for x in cache), '页面缓存')
    elif mode == 'entry':
        require('no-cache' in cache and 'immutable' not in cache, '入口缓存')
    elif mode == 'asset':
        require({'public','max-age=31536000','immutable'} <= cache and 'no-store' not in cache, '静态资源缓存')
    else:
        raise ValueError('未知响应类型')


if __name__ == '__main__':
    try:
        verify(sys.stdin.buffer.read() if sys.argv[1] == '-' else Path(sys.argv[1]).read_bytes(), sys.argv[2])
    except ValueError as exc:
        sys.exit(str(exc))
