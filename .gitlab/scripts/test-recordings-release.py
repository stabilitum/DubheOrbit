#!/usr/bin/env python3
"""验证设备权限渲染不会改变已封存的 Release；仅操作隔离临时目录。"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "Plugins/recordingsManager/scripts"
MANIFEST = ROOT / ".gitlab/scripts/activation-manifest.py"
DEPLOY = (ROOT / ".gitlab/scripts/deploy.sh").read_text(encoding="utf-8")
assert 'python3 -B "$RELEASE_DIR/Plugins/recordingsManager/scripts/render-devices.py"' in DEPLOY

environment = os.environ.copy()
environment.pop("PYTHONDONTWRITEBYTECODE", None)
environment.pop("PYTHONPYCACHEPREFIX", None)
for suppress_bytecode in (False, True):
    with tempfile.TemporaryDirectory(prefix="adms-recordings-release-") as temporary:
        commit = "a" * 40
        release = Path(temporary) / f"{commit}-1"
        scripts = release / "Plugins/recordingsManager/scripts"
        scripts.mkdir(parents=True)
        for name in ("render-devices.py", "render-config.py"):
            shutil.copyfile(SOURCE / name, scripts / name)
        config = scripts.parent / "config.json"
        config.write_text(json.dumps({"hardwareDevice": None, "deviceAllowlist": []}))
        unit = Path(temporary) / "recordings.service"
        unit.write_text("[Service]\nDevicePolicy=closed\n")
        subprocess.run([sys.executable, str(MANIFEST), "seal", "--release-dir", str(release),
                        "--commit", commit, "--pipeline-id", "1", "--ref-name", "main"],
                       check=True, capture_output=True, env=environment)
        python = [sys.executable, "-B"] if suppress_bytecode else [sys.executable]
        subprocess.run([*python, str(scripts / "render-devices.py"), "--config", str(config),
                        "--unit", str(unit)], check=True, capture_output=True, env=environment)
        validation = subprocess.run([sys.executable, str(MANIFEST), "validate", "--release-dir", str(release)],
                                    capture_output=True, env=environment)
        if suppress_bytecode:
            assert validation.returncode == 0, "设备渲染修改了已封存 Release"
            assert not list(release.rglob("__pycache__")), "Release 中产生了 Python 字节码"
        else:
            assert validation.returncode != 0, "未复现动态导入修改已封存 Release 的回归"
        assert "DevicePolicy=closed" in unit.read_text(), "设备渲染不得放宽默认设备权限"
print("设备权限渲染的不可变 Release 正向与负向回归通过")
