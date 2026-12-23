"""按当前 Playwright 的修订解包已校验归档。浏览器、库和 bwrap 只进入本次验收目录。"""
import json
from pathlib import Path
import platform
import subprocess
import sys

from locked_assets import acquire, cache_dir, manifest


def install_browser(work, metadata):
    builtin = {p["name"]: p for p in metadata["browsers"]}
    lock = manifest("browser-linux-x64")
    if metadata["version"] != lock["playwright"] or (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise SystemExit("浏览器锁与本次 Playwright 或 Runner 架构不匹配")
    for package in lock["packages"]:
        name = package["name"]
        if any(builtin[name].get(field) != package.get(field) for field in ("revision", "browserVersion")):
            raise SystemExit("浏览器锁与 Playwright 修订不匹配：" + name)
        dest = work / "chromium" / (name.replace("-", "_") + "-" + package["revision"])
        dest.mkdir(parents=True)
        archive = acquire(package, cache_dir("browser"))
        subprocess.run(["unzip", "-q", str(archive), "-d", str(dest)], check=True)


def install_libraries(root):
    packages = manifest("browser-debian12-amd64")
    for package in packages:
        archive = acquire(package, cache_dir("browser-libs"))
        subprocess.run(["dpkg-deb", "-x", str(archive), str(root)], check=True)


if __name__ == "__main__":
    if sys.argv[1] == "browser":
        install_browser(Path(sys.argv[2]), json.load(sys.stdin))
    elif sys.argv[1] == "libraries":
        install_libraries(Path(sys.argv[2]))
    else:
        raise SystemExit("未知的浏览器依赖操作")
