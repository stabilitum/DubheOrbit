#!/usr/bin/env bash
# 依赖源码已随项目固定；缺少指定编译器时使用仓库内校验过的官方归档。
set -euo pipefail
cd "$(dirname "$0")"
output=${1:?缺少目标二进制绝对路径}
export CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=vendor
if ! command -v go >/dev/null || [[ $(go env GOVERSION) != go1.27.4 ]]; then
  [[ $(uname -sm) == 'Linux x86_64' ]] || { echo '需要 Go 1.27.4 编译器' >&2; exit 1; }
  sdk=$(mktemp -d)
  trap 'rm -rf -- "$sdk"' EXIT
  archive="../../.gitlab/toolchains/go1.27.4.linux-amd64.tar.gz"
  echo "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840  $archive" | sha256sum -c -
  tar -xzf "$archive" -C "$sdk"
  export PATH="$sdk/go/bin:$PATH"
fi
go test ./... ./vendor/github.com/willscott/go-nfs-client/nfs/rpc
if [[ ${2:-} == --verify ]]; then
  /usr/bin/python3 ../../.gitlab/scripts/test-extra-ftp.py
  /usr/bin/python3 ../../.gitlab/scripts/test-extra-redis.py
fi
mkdir -p -- "$(dirname "$output")"
go build -trimpath -buildvcs=false -o "$output" .
bash dbx/build-oracle.sh "$(dirname "$output")" "${2:-}"
bash dbx/jdbc/build.sh "$(dirname "$output")" "${2:-}"
