#!/usr/bin/env python3
"""CI 校验迁移后的真实源码、Cargo 入口和执行面解耦，避免路径修正遗漏。"""
import json
from pathlib import Path
import re

root = Path(__file__).resolve().parents[2]
plugins = ("agentContainer", "AnsibleRunner", "ExtraConnection", "identityExecutor", "baseConnection", "idclExecutor", "notificationExecutor",
           "recordingsManager", "snmpWatcher", "storageExecutor")
assert {path.name for path in (root / "Plugins").iterdir() if path.is_dir()} == set(plugins)
cargo = (root / "RDaemon/Cargo.toml").read_text()
for block in cargo.split("[[bin]]")[1:]:
    binary_path = re.search(r'^path = "([^"]+)"', block, re.M)
    assert binary_path and (root / "RDaemon" / binary_path[1]).is_file(), block.splitlines()[:3]

old_names = ("Auth", "Base", "IDCL", "Notification", "SNMP", "Storage")
old_paths = re.compile(r"Plugins[/\\](?:" + "|".join(old_names) + r")-(?:Executor|Connection|Watcher)")
sources = [root / ".gitlab-ci.yml", root / ".gitignore", root / "conf.yml"]
for directory in (root / ".gitlab", root / "RDaemon/src", root / "scripts", root / "Web/tests"):
    sources.extend(path for path in directory.rglob("*") if path.is_file()
                   and path.suffix in (".rs", ".py", ".sh", ".yml", ".template", ".ts"))
for source in sources:
    assert not old_paths.search(source.read_text(encoding="utf-8")), str(source.relative_to(root))

config = json.loads((root / "Plugins/storageExecutor/config/executor.json.template").read_text())
assert "recordingsManager" not in config
assert "recordings_manager" not in (root / "Plugins/storageExecutor/src/main.rs").read_text()
assert not (root / "Plugins/storageExecutor/src/recordings_manager.rs").exists()
for name in ("ffmpeg", "ffprobe"):
    config = json.loads((root / "Plugins/recordingsManager/config/framework.json").read_text())
    assert config[name + "Path"].startswith("./Plugins/recordingsManager/bin/")
print("插件目录、Cargo 入口和录像框架独立边界检查通过")
