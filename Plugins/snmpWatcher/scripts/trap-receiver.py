#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SNMP-Watcher trap 接收脚本（纯数据平面翻译）。

由系统 snmptrapd 以 traphandle 方式 fork 执行，从 stdin 读取标准
traphandle 文本，翻译成一行 JSON 追加写入 trap 文件，供 C worker 的
trapper 增量读取。本脚本只做翻译与转义，不做任何策略/路由判断。

snmptrapd traphandle stdin 格式：
    第 1 行  发送主机名（HOSTNAME）
    第 2 行  发送方地址，形如 "UDP: [192.168.1.10]:41070->[192.168.1.1]:162"
    其后每行 一个 varbind："<OID> <TYPE> <VALUE...>"（空格分隔，VALUE 可含空格）

配置经环境变量注入（禁止硬编码，见 CLAUDE.md 规则 16）：
    SNMP_WATCHER_TRAP_FILE   trap JSONL 输出文件（必填）
    SNMP_WATCHER_TRAP_MAXLEN 单个字段最大字节数（可选，默认 4096）
"""
import json
import os
import re
import sys
import time

DEFAULT_MAXLEN = 4096
# 从 "UDP: [ip]:port->[ip]:port" 或 "[ip]" 中抽取首个方括号内地址
_ADDR_RE = re.compile(r"\[([0-9a-fA-F:.]+)\]")


def extract_address(raw):
    """从 snmptrapd 第 2 行抽取发送方 IP；抽取失败回退原始串（截断）。"""
    if not raw:
        return "unknown"
    m = _ADDR_RE.search(raw)
    if m:
        return m.group(1)
    # 无方括号时可能直接是主机名/IP，取首段
    return raw.split()[0] if raw.split() else "unknown"


def clip(text, maxlen):
    """按字节截断，防御超长字段导致文件行膨胀。"""
    if text is None:
        return ""
    b = text.encode("utf-8", "replace")
    if len(b) <= maxlen:
        return text
    return b[:maxlen].decode("utf-8", "ignore")


def parse_varbind(line, maxlen):
    """解析一行 varbind："<OID> <VALUE...>"。

    net-snmp traphandle 文本模式下，每个 varbind 行为 "OID<空格>VALUE"
    两段（不含独立类型列，类型信息只在 snmptrapd 日志格式中出现）。
    第一段是 OID，其余全部（可含空格，如 Timeticks/字符串）为值。
    建议 snmptrapd 以 -On 启动，使 OID 输出为纯数字点分格式，便于匹配。
    """
    parts = line.split(None, 1)
    if not parts:
        return None
    oid = clip(parts[0], maxlen)
    value = clip(parts[1], maxlen) if len(parts) > 1 else ""
    return {"oid": oid, "value": value}


def read_stdin_lines():
    """读取全部 stdin 行并去除行尾换行；stdin 读失败返回空列表。"""
    try:
        data = sys.stdin.read()
    except Exception:
        return []
    return [ln.rstrip("\n") for ln in data.splitlines()]


def build_record(lines, maxlen):
    """将 traphandle 文本行翻译为结构化记录。"""
    hostname = clip(lines[0], maxlen) if len(lines) > 0 else "unknown"
    source = extract_address(lines[1]) if len(lines) > 1 else "unknown"
    varbinds = []
    trap_oid = ""
    for ln in lines[2:]:
        if not ln.strip():
            continue
        vb = parse_varbind(ln, maxlen)
        if vb is None:
            continue
        varbinds.append(vb)
        # 约定：snmpTrapOID.0 (1.3.6.1.6.3.1.1.4.1.0) 的值即 trap 标识
        if not trap_oid and vb["oid"].endswith("1.3.6.1.6.3.1.1.4.1.0"):
            trap_oid = vb["value"]
    return {
        "ts": int(time.time()),
        "source": clip(source, maxlen),
        "hostname": hostname,
        "trapOid": clip(trap_oid, maxlen),
        "varbinds": varbinds,
    }


def append_line(path, record):
    """以 O_APPEND 原子追加一行 JSON；单次 write 小于 PIPE_BUF 保证原子性。

    返回 0 成功，非 0 失败。写失败不抛出，避免阻塞 snmptrapd。
    """
    try:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    except (TypeError, ValueError):
        return 1
    payload = line.encode("utf-8", "replace")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    except OSError:
        return 2
    try:
        os.write(fd, payload)
    except OSError:
        return 3
    finally:
        os.close(fd)
    return 0


def main():
    trap_file = os.environ.get("SNMP_WATCHER_TRAP_FILE", "").strip()
    if not trap_file:
        sys.stderr.write("SNMP_WATCHER_TRAP_FILE not set\n")
        return 1
    try:
        maxlen = int(os.environ.get("SNMP_WATCHER_TRAP_MAXLEN", DEFAULT_MAXLEN))
    except ValueError:
        maxlen = DEFAULT_MAXLEN
    if maxlen < 1:
        maxlen = DEFAULT_MAXLEN
    lines = read_stdin_lines()
    if not lines:
        return 0
    record = build_record(lines, maxlen)
    return append_line(trap_file, record)


if __name__ == "__main__":
    sys.exit(main())
