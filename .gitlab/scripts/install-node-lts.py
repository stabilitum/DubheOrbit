#!/usr/bin/env python3
"""在作业私有目录解包 CI 锁定的 Linux x64 Node LTS，只安装 Node 和 npm。"""
from pathlib import Path, PurePosixPath
import shutil
import sys
import tarfile

from locked_assets import acquire, cache_dir, manifest


def install(work):
    lock = manifest("node-linux-x64")
    version = "v" + lock["version"]
    prefix = f"node-{version}-linux-x64"
    archive = acquire(lock, cache_dir("node"))
    root = work / "node"
    root.mkdir()
    with tarfile.open(archive, "r:xz") as bundle:
        for member in bundle:
            path = PurePosixPath(member.name)
            if not member.isfile() or path.parts[:1] != (prefix,) or ".." in path.parts:
                continue
            relative = PurePosixPath(*path.parts[1:])
            if str(relative) != "bin/node" and relative.parts[:3] != ("lib", "node_modules", "npm"):
                continue
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.extractfile(member) as source, target.open("xb") as dest:
                shutil.copyfileobj(source, dest)
            target.chmod(0o755 if member.mode & 0o111 else 0o644)
    (root / "bin/npm").symlink_to("../lib/node_modules/npm/bin/npm-cli.js")
    print(f"本作业选择官方 Node.js LTS {version}", flush=True)


if __name__ == "__main__":
    install(Path(sys.argv[1]))
