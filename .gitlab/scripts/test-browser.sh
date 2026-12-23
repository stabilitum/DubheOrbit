#!/usr/bin/env bash
# 发行归档按摘要复用。解包目录、TLS 和运行环境每次重建。
set -euo pipefail
: "${CI_PROJECT_DIR:?缺少工作区}"
export LC_ALL=C
readonly tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/root"
export PLAYWRIGHT_BROWSERS_PATH="$tmp/chromium"
node <<'JS' | python3 "$CI_PROJECT_DIR/.gitlab/scripts/browser-dependencies.py" browser "$tmp"
const { createRequire } = require('node:module');
const { dirname, join } = require('node:path');
const test = createRequire(require.resolve('@playwright/test/package.json'));
const playwright = createRequire(test.resolve('playwright/package.json'));
const core = playwright.resolve('playwright-core/package.json');
console.log(JSON.stringify({version: require(core).version, ...require(join(dirname(core), 'browsers.json'))}));
JS
mapfile -t binaries < <(find "$tmp/chromium" -name chrome-headless-shell -type f)
(( ${#binaries[@]} == 1 )) && [[ -x "${binaries[0]}" ]] || { echo '锁定浏览器缺少唯一可执行文件' >&2; exit 1; }
readonly binary="${binaries[0]}" arch="$(gcc -print-multiarch)"
export LD_LIBRARY_PATH="$tmp/root/usr/lib/$arch:$tmp/root/lib/$arch${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
linked="$(ldd "$binary")"
if [[ "$linked" == *'not found'* ]] || ! command -v bwrap >/dev/null; then
  . /etc/os-release
  [[ "$ID/${VERSION_CODENAME:-}/$(dpkg --print-architecture)" == debian/bookworm/amd64 ]] || {
    echo '此 Runner 缺少浏览器系统依赖；请预装或登记匹配发行版的锁定包' >&2; exit 1;
  }
  python3 "$CI_PROJECT_DIR/.gitlab/scripts/browser-dependencies.py" libraries "$tmp/root"
  export PATH="$tmp/root/usr/bin:$PATH"
fi
linked="$(ldd "$binary")"
[[ "$linked" != *'not found'* ]] || { echo "$linked" >&2; exit 1; }
"$binary" --version
umask 077
export ADMS_E2E_TLS_CERT="$tmp/localhost.crt" ADMS_E2E_TLS_KEY="$tmp/localhost.key"
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 -subj '/CN=ADMS browser fixture' \
  -addext 'subjectAltName=IP:127.0.0.1' -addext 'extendedKeyUsage=serverAuth' \
  -keyout "$ADMS_E2E_TLS_KEY" -out "$ADMS_E2E_TLS_CERT" >/dev/null 2>&1
bash "$CI_PROJECT_DIR/.gitlab/scripts/test-browser-isolated.sh" "$tmp"
