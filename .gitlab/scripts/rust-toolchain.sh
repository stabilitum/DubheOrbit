#!/usr/bin/env bash
# 构建与验收共用版本锁，发行包只解到作业私有目录。
rust_toolchain_compatible() {
  local version="$1" rust cargo_version
  rust="$(rustc --version 2>/dev/null)" && cargo_version="$(cargo --version 2>/dev/null)" || return 1
  [[ "$rust" == "rustc $version ("* && "$cargo_version" == "cargo $version ("* ]] || return 1
  cargo fmt --version >/dev/null && cargo clippy --version >/dev/null
}

locked_rust_version() {
  python3 - "${CI_PROJECT_DIR:?}" <<'PY'
import json, sys, tomllib
from pathlib import Path
root = Path(sys.argv[1])
version = json.loads((root / ".gitlab/toolchains/rust-linux-x64.json").read_bytes())["version"]
minimum = tomllib.loads((root / "RDaemon/Cargo.toml").read_text())["package"]["rust-version"]
if tuple(map(int, version.split("."))) < tuple(map(int, minimum.split("."))):
    raise SystemExit("CI Rust 锁定版本低于项目声明")
print(version)
PY
}

with_rust_toolchain() (
  set -euo pipefail
  local version tools
  version="$(locked_rust_version)" || exit 1
  if ! rust_toolchain_compatible "$version"; then
    tools="$(mktemp -d "${CI_PROJECT_DIR:?}/.rust-tools.XXXXXXXX")" || exit 1
    trap 'rm -rf -- "$tools"' EXIT
    python3 "$CI_PROJECT_DIR/.gitlab/scripts/install-rust.py" "$tools" || exit 1
    export PATH="$tools/toolchain/bin:$PATH"
    rust_toolchain_compatible "$version" || exit 1
  fi
  rustc --version && cargo --version || exit 1
  ( "$@" )
)
