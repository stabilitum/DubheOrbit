#!/usr/bin/env python3
"""校验实际发布 CSS，交互与渲染尺寸另由分页浏览器场景验证。"""
from pathlib import Path
import re

root = Path(__file__).resolve().parents[2]
styles = list((root / 'Web/dist').rglob('*.css'))
if not styles:
    raise SystemExit('缺少前端生产 CSS')
css = '\n'.join(path.read_text(encoding='utf-8') for path in styles)


def rule(selector, requirements):
    rules = re.findall(re.escape(selector) + r'\s*\{([^{}]*)\}', css)
    for prop, value in requirements.items():
        if not any(re.search(r'(?:^|;)\s*' + prop + r'\s*:\s*' + value + r'\s*(?:;|$)', body) for body in rules):
            raise SystemExit(f'生产样式缺少 {selector} 的 {prop} 布局')


rule('.adms-table-pagination', {'display': 'flex', 'align-items': 'center', 'overflow-x': 'auto'})
rule('.adms-page-control', {'display': 'inline-flex', 'align-items': 'center'})
rule('.adms-table-pagination svg', {'width': '1rem', 'height': '1rem'})
print('共享表格分页与图标样式已进入生产 CSS')
