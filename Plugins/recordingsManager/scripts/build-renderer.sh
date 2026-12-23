#!/usr/bin/env bash
set -euo pipefail
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly BASE="$ROOT/../baseConnection"
readonly SOURCE="$BASE/src/guacenc"
[[ -f "$BASE/config.h" && -f "$BASE/src/libguac/.libs/libguac.so" ]] || {
  echo "录像渲染器必须在 BaseConnection 完成构建后编译" >&2
  exit 1
}
mkdir -p "$ROOT/bin"
sources=()
for file in "$SOURCE"/*.c; do
  case "$(basename "$file")" in
    guacenc.c|encode.c|video.c|ffmpeg-compat.c) continue ;;
  esac
  sources+=("$file")
done
# 上游头文件引用 FFmpeg 类型；这里只复用绘制器，不使用上游文件编码或其默认 mpeg4。
native_flags="$(pkg-config --cflags --libs cairo libjpeg libpng libwebp)"
read -r -a flags <<<"$native_flags"
readonly FFMPEG_HEADERS="$ROOT/.build/ffmpeg-8.0.3"
[[ -f "$FFMPEG_HEADERS/libavcodec/avcodec.h" && -f "$FFMPEG_HEADERS/config.h" ]] || {
  echo "录像渲染器缺少已锁定的内置 FFmpeg 头文件" >&2
  exit 1
}
cc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Werror -O2 \
  -I"$BASE" -I"$BASE/src/libguac" -I"$SOURCE" -I"$FFMPEG_HEADERS" \
  "$ROOT/native/renderer.c" "${sources[@]}" "${flags[@]}" \
  -L"$BASE/src/libguac/.libs" -lguac -lm \
  -Wl,-rpath,'$ORIGIN/../../baseConnection/src/libguac/.libs' \
  -o "$ROOT/bin/recordings-renderer"
