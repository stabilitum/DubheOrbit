"""在 Linux CI 的作业目录中按 SHA-256 复用受审查的发行归档。"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

LOCKS = Path(__file__).resolve().parents[1] / "toolchains"


def manifest(name):
    return json.loads((LOCKS / (name + ".json")).read_bytes())


def fetch_release(url, dest, checksum):
    """续传到调用者独占的临时文件。只有完整摘要匹配才返回。"""
    for attempt in range(1, 5):
        status = subprocess.run([
            "curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
            "--proto-redir", "=https", "--connect-timeout", "20", "--speed-limit", "1024",
            "--speed-time", "90", "--max-time", "2400", "--continue-at", "-",
            "--output", str(dest), url,
        ]).returncode
        if dest.is_file() and digest(dest) == checksum:
            return
        if status == 0:
            raise SystemExit("发行包 SHA-256 不匹配：" + urlsplit(url).path.rsplit("/", 1)[-1])
        if status == 33:
            dest.unlink(missing_ok=True)
        elif status not in (5, 6, 7, 18, 28, 35, 52, 55, 56):
            raise SystemExit(f"下载发行包失败（curl {status}）")
        print(f"第 {attempt} 次传输未完成", file=sys.stderr, flush=True)
    raise SystemExit("发行包未完整下载")


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def acquire(package, cache):
    """复用完整的普通文件。并发下载仅在校验成功后原子发布。"""
    checksum, url = package["sha256"], package["url"]
    if not re.fullmatch("[0-9a-f]{64}", checksum) or urlsplit(url).scheme != "https":
        raise ValueError("发行包清单缺少 HTTPS 或有效的 SHA-256")
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / (checksum + ".archive")
    name = urlsplit(url).path.rsplit("/", 1)[-1]
    if not archive.is_symlink() and archive.is_file() and digest(archive) == checksum:
        print("复用 " + name, file=sys.stderr, flush=True)
        return archive
    print("下载 " + name, file=sys.stderr, flush=True)
    with tempfile.TemporaryDirectory(dir=cache) as staging:
        download = Path(staging) / "download"
        fetch_release(url, download, checksum)
        os.replace(download, archive)
    return archive


def cache_dir(group):
    return Path(os.environ["CI_PROJECT_DIR"]) / ".cache/ci-deps" / group
