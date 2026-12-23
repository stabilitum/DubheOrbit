#!/usr/bin/env python3
"""检查受管 YAML 与 IdentityExecutor JSON 的最终密钥值，不输出配置内容。"""

import json
import re
import sys
from pathlib import Path


def scalar(source: str, path: tuple[str, ...]) -> str:
    """读取仓库固定两空格缩进格式；拒绝重复、转义、别名和非受管值。"""
    stack: list[str] = []
    values: list[str] = []
    for line in source.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent % 2:
            raise ValueError("受管 YAML 缩进非法")
        depth = indent // 2
        entry = re.fullmatch(r"([A-Za-z][A-Za-z0-9]*):(?: (.*))?", line.strip())
        stack = stack[:depth]
        if not entry:
            continue
        key, raw = entry.groups()
        if depth != len(stack):
            continue
        stack.append(key)
        if tuple(stack) == path:
            match = re.fullmatch(r'"([A-Za-z0-9_-]{32,})"', raw or "")
            if not match:
                raise ValueError("受管认证密钥格式非法")
            values.append(match.group(1))
    if len(values) != 1:
        raise ValueError("受管认证密钥字段缺失或重复")
    return values[0]


def verify(runtime: str, executor: dict) -> None:
    hmac = scalar(runtime, ("identityExecutor", "hmacSecret"))
    session = scalar(runtime, ("backend", "session", "sessionSecret"))
    verify_keys(hmac, session, executor)


def verify_json(runtime: dict, executor: dict) -> None:
    verify_keys(runtime["identityExecutor"]["hmacSecret"], runtime["backend"]["session"]["sessionSecret"], executor)


def verify_keys(hmac: str, session: str, executor: dict) -> None:
    if not isinstance(executor, dict) or not isinstance(security := executor.get("security"), dict):
        raise ValueError("执行器认证配置格式非法")
    for value in (hmac, session, security.get("hmacSecret"), security.get("sessionDigestSecret")):
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,}", value) or "__GENERATED" in value:
            raise ValueError("渲染后的认证密钥非法")
    if hmac != security["hmacSecret"] or session != security["sessionDigestSecret"]:
        raise ValueError("runtime 与 IdentityExecutor 的认证密钥不一致")
    if hmac == session:
        raise ValueError("HMAC 与 session digest 密钥必须独立")
    gateway = security.get("gatewayHmacSecret")
    if not isinstance(gateway, str) or not re.fullmatch(r"[0-9a-f]{64}", gateway) or gateway in (hmac, session):
        raise ValueError("Gateway 签名凭据缺失、无效或重复")


if __name__ == "__main__":
    try:
        args = sys.argv[1:]
        fixture = len(args) == 3 and args[0] == "--fixture-json"
        if not fixture and len(args) != 2:
            raise ValueError("认证配置参数非法")
        runtime, executor = (Path(path).read_text(encoding="utf-8") for path in args[-2:])
        if fixture:
            verify_json(json.loads(runtime), json.loads(executor))
        else:
            verify(runtime, json.loads(executor))
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        raise SystemExit("认证配置一致性检查失败；请检查字段、格式和两侧密钥") from None
