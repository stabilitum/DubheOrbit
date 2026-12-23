#!/usr/bin/env bash
# 只构建锁定且校验过的发行源码，不安装到主机，也不使用发行版的 FreeRDP 2。
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
version=3.33.1
sum=0248c0d70cba3c2d2e1203eefff39c1bda369518d4cd1006c074461a9b9f7c49
archive="$root/vendor/freerdp-$version.tar.xz"
printf '%s  %s\n' "$sum" "$archive" | sha256sum -c -
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
if ! command -v cmake >/dev/null; then
  wheel="$root/../../.gitlab/toolchains/cmake-3.31.10-py3-none-manylinux_2_12_x86_64.manylinux2010_x86_64.whl"
  echo "3c17bb24dba15f8ecc3fd706afe04264410ef88796f4115c119327c961d5dc57  $wheel" | sha256sum -c -
  python3 -m zipfile -e "$wheel" "$build/cmake"
  chmod 0755 "$build/cmake/cmake/data/bin/"*
  export PATH="$build/cmake/cmake/data/bin:$PATH"
fi
tar -xf "$archive" -C "$build"
# 对已校验的上游源码应用定版修正；版本变化或补丁不匹配时停止构建。
(cd "$build/freerdp-$version" && git apply --unidiff-zero "$root/patches/freerdp-$version-winpr-resize.patch")
prefix="$root/freerdp-runtime"
# 使用宿主已维护的 Kerberos 运行库；仅在缺少开发包时展开 ABI 匹配的编译头文件。
if ! pkg-config --exists mit-krb5; then
  sdk="$root/../../.ci-krb5-sdk"
  bash "$root/prepare-krb5-sdk.sh" "$sdk"
  export PKG_CONFIG_PATH="$sdk/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
fi
cmake -S "$build/freerdp-$version" -B "$build/build" \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_RPATH='$ORIGIN' -DWITH_ABSOLUTE_PLUGIN_LOAD_PATHS=OFF \
  -DWITH_CLIENT=OFF -DWITH_CLIENT_COMMON=ON -DWITH_CLIENT_CHANNELS=ON -DWITH_SERVER=OFF \
  -DWITH_X11=OFF -DWITH_WAYLAND=OFF -DWITH_SAMPLE=OFF -DWITH_MANPAGES=OFF \
  -DWITH_FREERDP_DEPRECATED=ON -DWITH_WINPR_TOOLS=OFF -DBUILD_TESTING=OFF \
  -DWITH_FUSE=OFF -DCHANNEL_URBDRC=OFF -DCHANNEL_RDPECAM=OFF -DWITH_CUPS=OFF \
  -DWITH_KRB5=ON -DWITH_UNICODE_BUILTIN=ON -DWITH_AAD=OFF -DWITH_SMARTCARD_EMULATE=ON -DWITH_FFMPEG=OFF -DWITH_SWSCALE=OFF
cmake --build "$build/build" --parallel "$(nproc)"
cmake --install "$build/build"
# 部署机没有安装系统 PKINIT 时，使用同一发行版的客户端预认证模块。
pkinit="$root/../../.gitlab/toolchains/krb5-pkinit_1.20.1-2+deb12u5_amd64.deb"
printf '%s  %s\n' 0c67f6df7858c63c89883e1b16c7b135de43dc57d093f0cbad007a83a8ca3aa9 "$pkinit" | sha256sum -c -
dpkg-deb -x "$pkinit" "$build/pkinit"
install -Dm644 "$build/pkinit/usr/lib/x86_64-linux-gnu/krb5/plugins/preauth/pkinit.so" "$prefix/lib/pkinit.so"
install -Dm644 "$build/pkinit/usr/share/doc/krb5-pkinit/copyright" "$prefix/share/licenses/krb5-pkinit/copyright"
python3 -c 'import ctypes, sys; getattr(ctypes.CDLL(sys.argv[1]), "clpreauth_pkinit_initvt")' "$prefix/lib/pkinit.so"
PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" pkg-config --exact-version="$version" freerdp3
