#!/usr/bin/env bash
set -euo pipefail

# 从已签名、锁定 SHA-256 的官方源码构建模块内置工具；不安装系统包，不下载运行时依赖。
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly VENDOR="$ROOT/vendor"
readonly BUILD="$ROOT/.build"
readonly VERSION="8.0.3"
python3 - "$VENDOR" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
manifest = json.loads((root / "manifest.json").read_text())
archive = root / f"ffmpeg-{manifest['version']}.tar.xz"
if manifest['version'] != '8.0.3' or hashlib.sha256(archive.read_bytes()).hexdigest() != manifest['sha256']:
    raise SystemExit("recordingsManager FFmpeg 源码校验失败")
for dependency in json.loads((root / 'media-dependencies.json').read_text())['dependencies']:
    if hashlib.sha256((root / dependency['archive']).read_bytes()).hexdigest() != dependency['sha256']:
        raise SystemExit("recordingsManager 媒体依赖摘要不匹配")
    if not (root / dependency['licenseFile']).is_file():
        raise SystemExit("recordingsManager 媒体依赖缺少许可证")
PY
mkdir -p "$BUILD" "$ROOT/bin"
mkdir -p "$BUILD/openh264" "$BUILD/nv-codec-headers" "$BUILD/sysroot"
tar -xzf "$VENDOR/openh264-2.6.0.tar.gz" -C "$BUILD/openh264" --strip-components=1 --no-same-owner
tar -xzf "$VENDOR/nv-codec-headers-13.0.19.0.tar.gz" -C "$BUILD/nv-codec-headers" --strip-components=1 --no-same-owner
make -C "$BUILD/openh264" -j2 libopenh264.a USE_ASM=No BUILDTYPE=Release
make -C "$BUILD/openh264" install-static PREFIX="$BUILD/sysroot" USE_ASM=No
make -C "$BUILD/nv-codec-headers" install PREFIX="$BUILD/sysroot"
export PKG_CONFIG_PATH="$BUILD/sysroot/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
tar -xJf "$VENDOR/ffmpeg-$VERSION.tar.xz" -C "$BUILD" --no-same-owner
cd "$BUILD/ffmpeg-$VERSION"
# QSV/VAAPI 的系统开发接口由受管 Linux Runner 提供；不自动安装驱动或下载依赖。
hardware=(--enable-ffnvcodec --enable-nvenc)
if pkg-config --exists vpl; then hardware+=(--enable-libvpl); fi
if pkg-config --exists libva; then hardware+=(--enable-vaapi); fi
# FFmpeg 8 的 MMX 内联初始化会切换滤波器布局；只禁外部汇编时仍保留该路径，
# 但配套平面输出汇编已经被关闭，导致 C 输出函数读取错误的色度布局。两者必须同时关闭。
./configure --prefix="$ROOT" --disable-autodetect --disable-network --disable-doc \
  --disable-debug --disable-shared --enable-static --disable-x86asm --disable-inline-asm --disable-gpl --disable-nonfree \
  --disable-avdevice --disable-everything --enable-ffmpeg --enable-ffprobe \
  --enable-avcodec --enable-avformat --enable-avfilter --enable-swscale --enable-swresample \
  --enable-libopenh264 --enable-protocol=pipe --enable-demuxer=rawvideo,mov \
  --enable-decoder=rawvideo,h264 --enable-parser=h264 --enable-muxer=mp4,null,rawvideo \
  --enable-encoder=libopenh264,h264_nvenc,h264_qsv,h264_vaapi,rawvideo \
  --enable-filter=scale,format,pad,hwupload --enable-bsf=h264_mp4toannexb,h264_metadata \
  --extra-cflags="-I$BUILD/sysroot/include" --extra-ldflags="-L$BUILD/sysroot/lib" \
  --extra-libs="-lstdc++ -lpthread -lm" \
  --extra-version=adms-recordings "${hardware[@]}"
make -j2
install -m 0755 ffmpeg ffprobe "$ROOT/bin/"
"$ROOT/bin/ffmpeg" -version
"$ROOT/bin/ffprobe" -version
ldd "$ROOT/bin/ffmpeg"
ldd "$ROOT/bin/ffprobe"
