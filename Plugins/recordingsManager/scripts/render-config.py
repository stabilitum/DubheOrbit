#!/usr/bin/env python3
"""读取受管录像资源和策略配置，不读取密钥，不接受任意 YAML 类型。"""

import argparse
import json
from pathlib import Path
import re


def validate_devices(device, allowlist):
    """限制显式授权的字符设备名，禁止通配符、目录和重复设备扩大沙箱权限。"""
    pattern = r"/dev/(?:dri/renderD[0-9]{3,4}|nvidia(?:[0-9]{1,2}|ctl|-uvm))"
    if not isinstance(allowlist, list) or len(allowlist) > 16 or any(
            not isinstance(path, str) or not re.fullmatch(pattern, path) for path in allowlist):
        raise ValueError("录像设备白名单无效")
    if len(set(allowlist)) != len(allowlist):
        raise ValueError("录像设备白名单重复")
    if device is not None and (not isinstance(device, str)
            or not re.fullmatch(r"/dev/dri/renderD[0-9]{3,4}", device) or device not in allowlist):
        raise ValueError("硬件设备必须位于显式白名单")


def render(source: str) -> dict:
    """仅接受顶层映射的固定子集；重复、未知、嵌套或隐式类型均拒绝，不充当通用 YAML 解析器。"""
    values = {}
    found = False
    inside = False
    inside_policy = False
    policy = {}
    hardware = {}
    limits = {"maxThreads": (1, 8), "maxQueuedJobs": (1, 1024)}
    for original in source.splitlines():
        line = original.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if not line.startswith((" ", "\t")):
            inside = False
            if line.startswith("recordingsManager:") and not re.fullmatch(r"recordingsManager:\s*", line):
                raise ValueError("recordingsManager 必须使用受管块状映射")
            if re.fullmatch(r"recordingsManager:\s*", line):
                if found:
                    raise ValueError("recordingsManager 配置段重复")
                found = inside = True
            continue
        if not inside:
            continue
        if line == "  policy:":
            if inside_policy:
                raise ValueError("recordingsManager policy 重复")
            inside_policy = True
            continue
        if line.startswith("    "):
            if not inside_policy:
                raise ValueError("策略缩进无效")
            match = re.fullmatch(r"    ([A-Za-z]+): (true|false|[0-9]+|auto|nvenc|qsv|vaapi|openh264)", line)
            if not match or match[1] in policy:
                raise ValueError("录像策略值无效或重复")
            key, raw = match.groups()
            policy[key] = raw == "true" if raw in ("true", "false") else int(raw) if raw.isdigit() else raw
            continue
        if inside_policy:
            raise ValueError("资源预算必须在 policy 之前")
        match = re.fullmatch(r"  (hardwareDevice|deviceAllowlist): (.+)", line)
        if match:
            if match[1] in hardware:
                raise ValueError("硬件配置重复")
            hardware[match[1]] = json.loads(match[2])
            continue
        match = re.fullmatch(r"  ([A-Za-z]+): ([0-9]+)", line)
        if not match or match[1] not in limits or match[1] in values:
            raise ValueError("recordingsManager 配置必须为唯一的受管整数键")
        key, raw = match.groups()
        low, high = limits[key]
        if len(raw) > 4 or not low <= int(raw) <= high:
            raise ValueError("recordingsManager 资源预算越界")
        values[key] = int(raw)
    if not found or values.keys() != limits.keys():
        raise ValueError("recordingsManager 缺少必需资源预算")
    template = Path(__file__).resolve().parents[1] / "config/framework.json"
    config = json.loads(template.read_text(encoding="utf-8"))
    config.update(values)
    config.update(hardware)
    validate_devices(config.get("hardwareDevice"), config.get("deviceAllowlist", []))
    for key, value in policy.items():
        if key not in config["policy"] or type(value) is not type(config["policy"][key]):
            raise ValueError("未知录像策略或策略类型无效")
        config["policy"][key] = value
    return config


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--output", type=Path)
    target.add_argument("--check", action="store_true")
    arguments = parser.parse_args()
    try:
        config = render(arguments.config.read_text(encoding="utf-8"))
    except (ValueError, OSError) as error:
        raise SystemExit("recordingsManager 配置校验失败") from error
    if arguments.output:
        arguments.output.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
