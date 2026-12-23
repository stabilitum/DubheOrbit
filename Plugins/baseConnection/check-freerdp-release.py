"""核对上游稳定发行版本；退出码 2 表示有待验证的升级。离线构建不访问网络。"""
import json
from pathlib import Path
import re
from urllib.request import Request, urlopen


def main():
    source = Path(__file__).with_name("build-freerdp.sh").read_text(encoding="utf-8")
    locked = re.search(r"^version=(\d+\.\d+\.\d+)$", source, re.M)[1]
    req = Request("https://api.github.com/repos/FreeRDP/FreeRDP/releases/latest",
                  headers={"Accept": "application/vnd.github+json", "User-Agent": "ADMS-release-check"})
    with urlopen(req, timeout=20) as response:
        release = json.loads(response.read(1024 * 1024))
    upstream = release["tag_name"].removeprefix("v")
    if release["draft"] or release["prerelease"] or not re.fullmatch(r"\d+\.\d+\.\d+", upstream):
        raise ValueError("上游没有返回有效的稳定版本")
    print(f"当前锁定版本：{locked}；上游稳定版本：{upstream}")
    return 2 if tuple(map(int, upstream.split("."))) > tuple(map(int, locked.split("."))) else 0


if __name__ == "__main__":
    raise SystemExit(main())
