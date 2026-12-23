#!/usr/bin/env python3
"""在安装服务前将已校验的最小硬件权限追加到受管 unit，不安装驱动或修改设备。"""
import argparse
import grp
import json
from pathlib import Path
import stat

from importlib.util import spec_from_file_location, module_from_spec

spec = spec_from_file_location("recordings_config", Path(__file__).with_name("render-config.py"))
config_module = module_from_spec(spec)
spec.loader.exec_module(config_module)


def directives(config):
    device = config.get("hardwareDevice")
    paths = config.get("deviceAllowlist", [])
    config_module.validate_devices(device, paths)
    groups = set()
    lines = ["\n[Service]"]
    for path in paths:
        info = Path(path).lstat()
        if not stat.S_ISCHR(info.st_mode):
            raise ValueError("硬件白名单目标必须为字符设备")
        group = grp.getgrgid(info.st_gid).gr_name
        if group not in ("video", "render", "root"):
            raise ValueError("硬件设备组不在受管范围")
        if group != "root":
            groups.add(group)
        if info.st_mode & 0o006 != 0o006 and group == "root":
            raise ValueError("不能为访问硬件授予 root 组")
        lines.append(f"DeviceAllow={path} rw")
    if groups:
        lines.append("SupplementaryGroups=" + " ".join(sorted(groups)))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--unit", type=Path, required=True)
    arguments = parser.parse_args()
    rendered = directives(json.loads(arguments.config.read_text()))
    with arguments.unit.open("a") as output:
        output.write(rendered)
