"""在作业私有前缀安装锁定的 Rust、Cargo、标准库、rustfmt 和 Clippy。"""
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

from locked_assets import acquire, cache_dir, manifest


def install(work):
    if (sys.platform, platform.machine()) != ("linux", "x86_64"):
        raise SystemExit("私有 Rust 工具链需要 Linux x86_64")
    prefix = work.resolve() / "toolchain"
    for package in manifest("rust-linux-x64")["packages"]:
        archive = acquire(package, cache_dir("rust"))
        with tempfile.TemporaryDirectory(dir=work) as temp:
            subprocess.run(["tar", "-xJf", str(archive), "--strip-components=1",
                            "--no-same-owner", "-C", temp], check=True)
            subprocess.run(["bash", "install.sh", "--prefix=" + str(prefix),
                            "--disable-ldconfig"], cwd=temp, check=True)


if __name__ == "__main__":
    install(Path(sys.argv[1]))
