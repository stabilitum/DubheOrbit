#!/usr/bin/env bash
set -euo pipefail
# 仅在作业目录安装锁文件指定的原生 pnpm；宿主 pnpm 11 会尝试用 Node 解释 pnpm 12 的 ELF。
frontend_node_compatible() {
  command -v node >/dev/null && command -v npm >/dev/null || return 1
  # 使用 npm 自带的 semver 检查应用引擎范围，不要求宿主机另装 semver。
  node - "$(command -v npm)" <<'JS'
const { realpathSync } = require('node:fs');
const { createRequire } = require('node:module');
const semver = createRequire(realpathSync(process.argv[2]))('semver');
const range = require('./package.json').engines.node;
const lock = require('../.gitlab/toolchains/node-linux-x64.json');
if (process.versions.node !== lock.version || !process.release.lts || !semver.satisfies(process.versions.node, range)) {
  throw new Error(`当前 Node.js ${process.version}，CI 需要 ${lock.version} LTS 且满足 ${range}`);
}
console.log(`Node.js ${process.version}，项目要求 ${range}`);
JS
}

use_frontend_toolchain() {
  local tools spec archive
  tools="$(mktemp -d "${CI_PROJECT_DIR:?}/.frontend-tools.XXXXXXXX")" || return 1
  # 使用 mktemp 创建的作业私有目录，成功与失败退出时均释放，避免大二进制留在 checkout。
  readonly ADMS_FRONTEND_TOOL_DIR="$tools"
  trap 'rm -rf -- "$ADMS_FRONTEND_TOOL_DIR"' EXIT
  [[ "$(uname -sm)" == 'Linux x86_64' ]] || return 1
  if ! frontend_node_compatible; then
    python3 "$CI_PROJECT_DIR/.gitlab/scripts/install-node-lts.py" "$tools" || return 1
    export PATH="$tools/node/bin:$PATH"
    frontend_node_compatible || return 1
  fi
  spec="$(node -p "require('./package.json').packageManager")" || return 1
  [[ "$spec" =~ ^pnpm@([0-9]+\.[0-9]+\.[0-9]+)$ && "$(uname -sm)" == 'Linux x86_64' ]] || return 1
  local version="${spec#pnpm@}"
  archive="$(cd "$tools" && npm pack --silent --prefer-offline --ignore-scripts "@pnpm/exe.linux-x64@$version")" || return 1
  python3 - "$tools" "$archive" "$version" "$PWD/pnpm-lock.yaml" <<'PY' || return 1
import base64, hashlib, pathlib, re, shutil, sys, tarfile
work = pathlib.Path(sys.argv[1]); archive = work / sys.argv[2]
if archive.parent != work: raise SystemExit('包名异常')
package = re.escape('@pnpm/exe.linux-x64@' + sys.argv[3])
match = re.search(r"^  '" + package + r"':\n    resolution: \{integrity: sha512-([A-Za-z0-9+/=]+)\}", pathlib.Path(sys.argv[4]).read_text(), re.M)
with archive.open('rb') as data:
    if not match or base64.b64encode(hashlib.file_digest(data, 'sha512').digest()).decode() != match[1]:
        raise SystemExit('pnpm 安装包与锁文件校验值不符')
with tarfile.open(archive) as bundle:
    binaries = [member for member in bundle if member.isfile() and bundle.extractfile(member).read(4) == b'\x7fELF']
    if len(binaries) != 1: raise SystemExit('pnpm 安装包没有唯一可执行文件')
    with bundle.extractfile(binaries[0]) as source, (work / 'pnpm').open('xb') as dest:
        shutil.copyfileobj(source, dest)
(work / 'pnpm').chmod(0o755)
archive.unlink()
PY
  export PATH="$tools:$PATH"
  [[ "$(pnpm --version)" == "$version" ]]
}
