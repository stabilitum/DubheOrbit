#!/usr/bin/env bash
# 从空安装目录验证锁定发行包，以新 HOME 执行格式检查、Clippy 和最小离线构建。
set -euo pipefail
[[ "$EUID" != 0 ]]
work="$(mktemp -d "${CI_PROJECT_DIR:?}/.bootstrap-check.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/node-release" "$work/rust-release" "$work/home"
export HOME="$work/home" CARGO_HOME="$work/home/cargo"
cd "$CI_PROJECT_DIR/Web"
source ../.gitlab/scripts/frontend-toolchain.sh
python3 ../.gitlab/scripts/install-node-lts.py "$work/node-release"
export PATH="$work/node-release/node/bin:$PATH"
frontend_node_compatible
node -e 'if (!process.release.lts) process.exit(1)'
source ../.gitlab/scripts/rust-toolchain.sh
python3 ../.gitlab/scripts/install-rust.py "$work/rust-release"
export PATH="$work/rust-release/toolchain/bin:$PATH"
rust_toolchain_compatible "$(locked_rust_version)"
cargo new --quiet --vcs none "$work/hello"
cargo fmt --manifest-path "$work/hello/Cargo.toml" --check
cargo clippy --offline --manifest-path "$work/hello/Cargo.toml" -- -D warnings
cargo run --quiet --offline --manifest-path "$work/hello/Cargo.toml"
