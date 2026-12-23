#!/usr/bin/env python3
"""Generate deterministic ADMS release notes from Conventional Commit history.

The script never calls a network service and treats commit text as display-only data.
Complexity is O(c + b), where c is the commit count and b is total commit-message size.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path


CONVENTIONAL_RE = re.compile(
    r"^(?P<type>[a-zA-Z]+)(?:\([^)]{1,64}\))?(?P<breaking>!)?:\s+(?P<title>.+)$"
)
REMOVE_WORDS = ("remove", "removed", "delete", "deleted", "删除", "移除", "废弃")
FIX_WORDS = ("fix", "fixed", "bug", "bugfix", "hotfix", "修复", "缺陷")
SECURITY_WORDS = ("security", "cve", "安全", "漏洞")
# 发版说明生成的边界（FIX-27 复核 #3）：此前用 subprocess.check_output，
# 既无超时也会把全部输出缓冲进内存；提交量大的区间可无界占用内存或无限期挂起。
GIT_LOG_TIMEOUT_SECONDS = 120
MAX_GIT_LOG_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class Commit:
    full_hash: str
    short_hash: str
    subject: str
    body: str


def git_log(revision_range: str) -> list[Commit]:
    """读取提交列表，带**时限**与**真正的输出上限**。

    不能用 `check_output`：它无超时，且会把全部输出一次缓冲进内存。
    也不能只用 `communicate()`——那仍会先收完全部输出再判大小，内存依旧无界。
    这里用后台线程**边读边累加**，累计超过上限即杀死子进程并中止。
    """
    process = subprocess.Popen(
        [
            "git",
            "log",
            "--reverse",
            "--format=%H%x1f%h%x1f%s%x1f%b%x1e",
            revision_range,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    assert process.stdout is not None
    chunks: list[bytes] = []
    total = 0
    over_limit = False
    reading = True

    def _drain() -> None:
        nonlocal total, over_limit, reading
        while reading:
            chunk = process.stdout.read(64 * 1024)
            if not chunk:
                return
            total += len(chunk)
            if total > MAX_GIT_LOG_BYTES:
                over_limit = True
                return
            chunks.append(chunk)

    reader = threading.Thread(target=_drain, daemon=True)
    reader.start()
    reader.join(GIT_LOG_TIMEOUT_SECONDS)
    timed_out = reader.is_alive()
    # 先停读线程，再终止子进程：kill 会关闭管道，使阻塞中的 read 立刻返回，线程得以退出。
    reading = False
    killed = timed_out or over_limit
    if killed:
        process.kill()
    process.wait()
    reader.join(5)
    if over_limit:
        raise RuntimeError(
            f"git log 输出超过 {MAX_GIT_LOG_BYTES} 字节上限，拒绝生成发版说明"
        )
    if timed_out:
        raise RuntimeError(f"git log 超过 {GIT_LOG_TIMEOUT_SECONDS} 秒未完成，已终止")
    if process.returncode != 0:
        raise RuntimeError(f"git log 执行失败（退出码 {process.returncode}）")
    output = b"".join(chunks).decode("utf-8", errors="replace")
    commits: list[Commit] = []
    for record in output.split("\x1e"):
        record = record.strip("\n")
        if not record.strip():
            continue
        fields = record.split("\x1f", 3)
        if len(fields) != 4:
            raise RuntimeError("无法解析 Git 提交记录")
        commits.append(Commit(*(field.strip() for field in fields)))
    return commits


def contains_any(text: str, words: tuple[str, ...]) -> bool:
    lowered = text.lower()
    return any(word in lowered for word in words)


def classify(commit: Commit) -> str:
    text = f"{commit.subject}\n{commit.body}"
    conventional = CONVENTIONAL_RE.match(commit.subject)
    commit_type = conventional.group("type").lower() if conventional else ""

    if contains_any(text, REMOVE_WORDS):
        return "removed"
    if commit_type in {"fix", "bugfix", "hotfix"} or contains_any(text, FIX_WORDS):
        return "fixed"
    if commit_type == "feat":
        return "added"
    if commit_type == "security" or contains_any(text, SECURITY_WORDS):
        return "security"
    return "changed"


def bullets(commits: list[Commit]) -> list[str]:
    if not commits:
        return ["- 无"]
    return [f"- `{commit.short_hash}` {commit.subject}" for commit in commits]


def breaking_changes(commits: list[Commit]) -> list[str]:
    result: list[str] = []
    for commit in commits:
        conventional = CONVENTIONAL_RE.match(commit.subject)
        body_breaking = "BREAKING CHANGE:" in commit.body
        if (conventional and conventional.group("breaking")) or body_breaking:
            result.append(f"- `{commit.short_hash}` {commit.subject}")
    return result or ["- 无"]


def main() -> int:
    parser = argparse.ArgumentParser(description="生成 ADMS GitLab Release 说明")
    parser.add_argument("--version", required=True)
    parser.add_argument("--channel", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--previous-tag", default="")
    parser.add_argument("--deployed-at", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    revision_range = (
        f"{args.previous_tag}..{args.commit}" if args.previous_tag else args.commit
    )
    commits = git_log(revision_range)
    grouped: dict[str, list[Commit]] = {
        "added": [],
        "removed": [],
        "fixed": [],
        "security": [],
        "changed": [],
    }
    for commit in commits:
        grouped[classify(commit)].append(commit)

    stability = "稳定版本" if args.channel == "release" else "预发布版本 / 非稳定版本"
    previous = args.previous_tag or "首次发布"
    lines = [
        f"# ADMS-V1 {args.version}",
        "",
        "## 版本说明",
        "",
        f"- 版本号：`{args.version}`",
        f"- 指定部署提交：`{args.commit}`",
        f"- 部署时间：`{args.deployed_at}`",
        f"- 上一版本：`{previous}`",
        f"- 版本阶段：`{args.channel}`",
        f"- 稳定性：{stability}",
        "- 说明来源：自动归纳上一版本之后至指定部署提交之间的 Git 提交说明。",
        "",
        "## 加入功能",
        "",
        *bullets(grouped["added"]),
        "",
        "## 删除功能",
        "",
        *bullets(grouped["removed"]),
        "",
        "## 修复 Bug",
        "",
        *bullets(grouped["fixed"]),
        "",
        "## 安全更新",
        "",
        *bullets(grouped["security"]),
        "",
        "## 其他更新",
        "",
        *bullets(grouped["changed"]),
        "",
        "## 不兼容变更",
        "",
        *breaking_changes(commits),
        "",
        "## 发布资产",
        "",
        "- `SourceCode.zip`：当时部署到测试机的指定 Git 提交源码",
        "- `Fronted.zip`：当时部署到测试机的前端静态构建成果",
        "- `Plugins.zip`：当时部署到测试机的 Base-Connection 与 SNMP-Watcher 编译成果",
        "- `RDaemon.zip`：当时部署到测试机的 ADMS_RDaemon 编译成果",
        "- `SHA256SUMS`：上述发布文件的 SHA-256 校验值",
        "",
        "## 发布结论",
        "",
        f"- 是否稳定：{'是' if args.channel == 'release' else '否'}",
        f"- 提交数量：{len(commits)}",
        "- 生成方式：ADMS GitLab CI 自动发版流程",
        "",
    ]

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines), encoding="utf-8")
    print(f"已生成版本说明：{output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
