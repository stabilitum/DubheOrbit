#!/usr/bin/env bash
# 停服前校验并解包固定的 Linux 运行时，不安装系统软件，也不访问网络。
set -euo pipefail
src=$(dirname "$(realpath "$0")")
out=$(realpath -m -- "$1")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$out/runtime"
cd "$src/vendor"
sha256sum --strict --check SHA256SUMS
/usr/bin/python3 -ISB - "$out/runtime" <<'PY'
import platform
import sys
from pathlib import Path
from zipfile import ZipFile

if sys.version_info[:2] != (3, 11) or platform.machine() != 'x86_64' or sys.platform != 'linux':
    sys.exit('此运行时需要 Linux x86_64 / CPython 3.11')
root = Path(sys.argv[1])
for line in Path('SHA256SUMS').read_text('ascii').splitlines():
    name = line.split('  ', 1)[1]
    if Path(name).name != name or not name.endswith('.whl'):
        sys.exit('运行时清单非法')
    with ZipFile(name) as wheel:
        for entry in wheel.infolist():
            path = root / entry.filename
            if not path.resolve().is_relative_to(root) or (not entry.is_dir() and path.exists()):
                sys.exit('运行时包含冲突路径')
            wheel.extract(entry, root)
PY
cp SHA256SUMS "$out/versions.txt"
cp "$src/run.py" "$out/run.py"
mkdir "$work/smoke"
cd "$work/smoke"
# 运行自检时与执行器的 UTF-8 环境一致，不继承构建工具解析英文输出所用的 C locale。
export LC_ALL=C.UTF-8
printf '%s\n' '[{"hosts":"localhost","gather_facts":false,"tasks":[{"ansible.builtin.assert":{"that":["1 == 1"]}}]}]' | /usr/bin/python3 -ISB "$out/run.py" 384
# 同时验证失败任务确实返回非零，防止命令未执行却被上报为成功。
if printf '%s\n' '[{"hosts":"localhost","gather_facts":false,"tasks":[{"ansible.builtin.fail":{"msg":"expected failure"}}]}]' | /usr/bin/python3 -ISB "$out/run.py" 384; then
    echo 'Ansible 未正确报告失败任务' >&2
    exit 1
fi
