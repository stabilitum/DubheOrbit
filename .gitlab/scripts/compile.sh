#!/usr/bin/env bash

# Shared native compile routines for ADMS plugins.
#
# Contract:
# - Provides the single source of truth for compiling the Base-Connection (guacd) and
#   SNMP-Watcher plugins from the checkout at $CI_PROJECT_DIR. Both the deploy build
#   (build.sh) and the merge-request verify gate (verify.sh) source this file so the
#   fragile autotools stamping fix lives in exactly one place.
# - Compiles in-tree only (writes to the checkout's git-ignored bin/ paths). Does NOT
#   stage, checksum, install to the deploy root, or mutate any active deployment.
# - Callers MUST `source lib.sh` first: this file uses log()/die() and does not re-source
#   lib.sh to avoid redefining its readonly declarations.
# - Complexity: native project build complexity (parallelised by nproc).

compile_base_connection() {
  local source_dir="$CI_PROJECT_DIR/Plugins/baseConnection"
  cd "$source_dir"
  chmod +x configure build-aux/* 2>/dev/null || true
  find . -type f \( -name '*.pl' -o -name '*.sh' \) -exec chmod +x {} +
  mkdir -p doc/libguac doc/libguac-terminal
  : >doc/libguac/Doxyfile.in
  : >doc/libguac-terminal/Doxyfile.in

  # A fresh `git clone` writes every file with the checkout time, so the pre-generated autotools
  # outputs (aclocal.m4 / configure / config.h.in / *.Makefile.in) can look older than their
  # sources (configure.ac / *.am / m4). GNU make's maintainer-mode rules then try to regenerate
  # them with aclocal/automake, which are absent (or a different version: `aclocal-1.18: not
  # found`) on the deploy host — and we intentionally do not install autotools here. Stamping the
  # committed outputs newer than their sources, in dependency order, disables that regeneration so
  # the shipped `configure` is used as-is. Order matters: aclocal.m4 before configure/config.h.in,
  # those before the Makefile.in files.
  find . -name '*.m4' -exec touch {} + 2>/dev/null || true
  touch aclocal.m4 2>/dev/null || true
  touch configure config.h.in 2>/dev/null || true
  find . -name 'Makefile.in' -exec touch {} + 2>/dev/null || true

  bash "$source_dir/build-freerdp.sh"
  if [[ -d "$CI_PROJECT_DIR/.ci-krb5-sdk/pkgconfig" ]]; then
    export PKG_CONFIG_PATH="$CI_PROJECT_DIR/.ci-krb5-sdk/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
  fi
  export ADMS_FREERDP_MAJOR=3
  export PKG_CONFIG_PATH="$source_dir/freerdp-runtime/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
  export LD_LIBRARY_PATH="$source_dir/freerdp-runtime/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  # 上游头文件内部仍引用弃用类型；让探测和正式编译都按第三方头文件处理，保留项目自身的 -Werror。
  local sdk_flags
  sdk_flags=$(pkg-config --cflags freerdp3 freerdp-client3 winpr3) || return 1
  RDP_CFLAGS=$(sed -E 's/(^|[[:space:]])-I/\1-isystem /g' <<<"$sdk_flags") ./configure \
    --disable-guacenc \
    --disable-guaclog \
    --disable-kubernetes
  make -j"$(nproc)"

  [[ -x src/guacd/.libs/guacd ]] || die "Base-Connection 缺少真实 guacd 二进制"
  readelf -d src/protocols/rdp/.libs/libguac-client-rdp.so | grep -F 'libfreerdp3.so' >/dev/null || die "RDP 插件未链接 FreeRDP 3"
  install -m 0755 src/guacd/.libs/guacd bin/guacd
  # 内置静态通道必须随 RDP 库链接，不能依赖系统插件目录；加载失败阻止发布。
  local library_path="$source_dir/src/libguac/.libs:$source_dir/src/common/.libs:$source_dir/src/common-ssh/.libs:$source_dir/src/terminal/.libs:$source_dir/src/protocols/rdp/.libs"
  LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" python3 - "$source_dir" <<'PY'
import ctypes
import os
import sys
from pathlib import Path

library = Path(sys.argv[1]) / "src/protocols/rdp/.libs/libguac-client-rdp.so"
rdp = ctypes.CDLL(str(library), mode=os.RTLD_NOW)
getattr(rdp, "VirtualChannelEntryEx")
print("RDP 内置通道依赖加载通过")
PY
  LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    python3 "$CI_PROJECT_DIR/.gitlab/scripts/test-deployed-remote.py" --library "$source_dir"
}

compile_snmp_watcher() {
  make -C "$CI_PROJECT_DIR/Plugins/snmpWatcher/src" -j"$(nproc)"
  [[ -x "$CI_PROJECT_DIR/Plugins/snmpWatcher/bin/snmp-watcher-worker" ]] ||
    die "SNMP-Watcher 缺少 worker 二进制"
}

compile_recordings_manager() {
  bash "$CI_PROJECT_DIR/Plugins/recordingsManager/scripts/build.sh"
}

compile_recordings_renderer() {
  bash "$CI_PROJECT_DIR/Plugins/recordingsManager/scripts/build-renderer.sh"
}

compile_rust_executor() {
  local name="$1"
  cargo build --manifest-path "$CI_PROJECT_DIR/RDaemon/Cargo.toml" --locked --bin "$name"
}
