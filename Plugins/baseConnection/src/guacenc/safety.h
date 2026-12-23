/* ADMS 绘制安全边界；仅输出稳定原因码，不输出录像内容。 */
#ifndef GUACENC_SAFETY_H
#define GUACENC_SAFETY_H

#include <cairo/cairo.h>
#include <stdint.h>
#include <stdio.h>

#define GUACENC_MAX_DIMENSION 16384
#define GUACENC_MAX_SURFACE_BYTES (64U * 1024 * 1024)
#define GUACENC_MAX_BUFFER_BYTES (192U * 1024 * 1024)
#define GUACENC_MAX_IMAGE_BYTES (16U * 1024 * 1024)
#define GUACENC_MAX_STREAM_BYTES (32U * 1024 * 1024)

/* 调用方只能传入编译期原因码；返回非零供原有 handler 传播失败。 */
static inline int guacenc_fail(const char* reason) {
    fprintf(stderr, "%s\n", reason);
    return 1;
}

/* 同时约束轴长、stride 和像素字节数，保留 512 MiB 地址空间内的解码余量。 */
static inline int guacenc_valid_size(int64_t width, int64_t height) {
    if (width < 0 || height < 0 || width > GUACENC_MAX_DIMENSION
            || height > GUACENC_MAX_DIMENSION)
        return 0;
    int stride = cairo_format_stride_for_width(CAIRO_FORMAT_ARGB32, (int) width);
    return stride >= 0 && (uint64_t) stride * (uint64_t) height <= GUACENC_MAX_SURFACE_BYTES;
}

#endif
