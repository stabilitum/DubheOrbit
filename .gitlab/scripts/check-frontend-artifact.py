#!/usr/bin/env python3
"""检查发布目录：禁止参考源码、调试源码及违反 script-src self 的页面脚本。"""
import json
import os
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


class ReleasePage(HTMLParser):
    def __init__(self):
        super().__init__()
        self.commits = []
        self.head = False

    def handle_starttag(self, tag, attrs):
        if tag == 'head':
            self.head = True
        if self.head and tag == 'meta' and dict(attrs).get('name') == 'adms-release-commit':
            self.commits.append(dict(attrs).get('content'))

    def handle_endtag(self, tag):
        if tag == 'head':
            self.head = False


def verify_commit(html, expected):
    if not re.fullmatch('[0-9a-f]{40}', expected):
        raise ValueError('期望的提交号无效')
    page = ReleasePage()
    page.feed(html)
    page.close()
    if page.commits != [expected]:
        raise ValueError('首页发布版本与指定提交不符')


class Page(HTMLParser):
    def __init__(self, root, page):
        super().__init__()
        self.root = root
        self.page = page
        self.script = False

    def handle_starttag(self, tag, attrs):
        if any(name.startswith('on') for name, _ in attrs):
            raise ValueError(f'{self.page.name}: 出现内联事件处理器')
        if tag != 'script':
            return
        self.script = True
        src = dict(attrs).get('src') or ''
        url = urlsplit(src)
        path = unquote(url.path)
        if not path or url.scheme or url.netloc or '\\' in path or path.startswith('//'):
            raise ValueError(f'{self.page.name}: 脚本必须来自发布目录')
        target = ((self.root if path.startswith('/') else self.page.parent) / path.lstrip('/')).resolve()
        if not target.is_relative_to(self.root) or not target.is_file():
            raise ValueError(f'{self.page.name}: 脚本未随包发布')

    def handle_endtag(self, tag):
        if tag == 'script':
            self.script = False

    def handle_data(self, data):
        if self.script and data.strip():
            raise ValueError(f'{self.page.name}: 出现内联脚本正文')


def verify(root):
    if root.is_symlink() or not (root / 'index.html').is_file():
        raise ValueError('缺少真实的前端发布目录或入口')
    root = root.resolve()
    if (root / 'assets').exists() or not (root / 'web-static').is_dir():
        raise ValueError('打包资源必须与 /assets/ 业务路由分开')
    for path in root.rglob('*'):
        parts = {part.lower() for part in path.relative_to(root).parts}
        if path.is_symlink() or parts.intersection({'reference', '.git', 'node_modules'}) or path.suffix.lower() in {'.map', '.ts', '.tsx', '.vue', '.jsx'}:
            raise ValueError(f'前端发布包混入非发布文件：{path.relative_to(root)}')
        if path.suffix.lower() == '.html':
            parser = Page(root, path)
            parser.feed(path.read_text(encoding='utf-8'))
            parser.close()

    verify_licenses(root / 'licenses')


def verify_licenses(directory):
    entries = json.loads((directory / 'bundled-modules.json').read_text(encoding='utf-8'))
    if not isinstance(entries, list) or not all(isinstance(entry, dict) and entry.get('name') and entry.get('version') for entry in entries):
        raise ValueError('前端依赖许可清单无效')
    # React 与 React DOM 都是实际入口的必要依赖；空表或只列顶层应用均不能通过。
    for name in ('react', 'react-dom'):
        if not any(e['name'] == name and e.get('identifier') == 'MIT' and 'Copyright' in e.get('text', '') for e in entries):
            raise ValueError(f'缺少随包组件的版本和许可原文：{name}')
    index = (directory / 'index.txt').read_text(encoding='utf-8')
    for filename, marker in [('continew-apache-2.0.txt', 'Apache License'),
                             ('font-geist.txt', 'SIL OPEN FONT LICENSE'),
                             ('font-noto-sans-sc.txt', 'SIL OPEN FONT LICENSE')]:
        if filename not in index or marker not in (directory / filename).read_text(encoding='utf-8'):
            raise ValueError(f'许可证索引或原文缺失：{filename}')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--served-commit':
        try:
            verify_commit(sys.stdin.read(), sys.argv[2])
        except ValueError as exc:
            sys.exit(str(exc))
    else:
        root = Path(sys.argv[1])
        verify(root)
        if 'CI_COMMIT_SHA' in os.environ:
            verify_commit((root / 'index.html').read_text(encoding='utf-8'), os.environ['CI_COMMIT_SHA'])
        print('前端发布目录及 HTML 脚本检查通过')
