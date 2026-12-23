/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

#include "config.h"
#include "jpeg.h"
#include "log.h"
#include "safety.h"

#include <stdio.h>
#include <unistd.h>

#include <cairo/cairo.h>
#include <guacamole/mem.h>
#include <jpeglib.h>

#include <stdlib.h>
#include <setjmp.h>

/**
 * Translates libjpeg's 24-bit RGB format into Cairo's 32-bit ARGB32 / RGB24
 * format. The red, green, and blue components from the libjpeg pixel are
 * copied verbatim, while the extra high byte used within Cairo is set to 0xFF.
 *
 * @param src
 *     A pointer to the first byte of the 24-bit RGB pixel within a libjpeg
 *     scanline buffer.
 *
 * @return
 *     A 32-bit Cairo ARGB32 / RGB24 pixel value equivalent to the libjpeg
 *     pixel at the given pointer.
 */
static uint32_t guacenc_jpeg_translate_rgb(const unsigned char* src) {

    /* Pull components from source */
    int r = *(src++);
    int g = *(src++);
    int b = *(src++);

    /* Translate to 32-bit integer compatible with Cairo */
    return 0xFF000000 | (r << 16) | (g << 8) | b;

}

/**
 * Copies the data from a libjpeg scanline buffer into a row of image data
 * within a Cairo surface, translating each pixel as necessary.
 *
 * @param dst
 *     The destination buffer into which the scanline should be copied.
 *
 * @param src
 *     The libjpeg scanline buffer that should be copied into the
 *     destination buffer.
 *
 * @param width
 *     The number of pixels available within both the scanline buffer and the
 *     destination buffer.
 */
static void guacenc_jpeg_copy_scanline(unsigned char* dst,
        const unsigned char* src, int width) {

    uint32_t* current = (uint32_t*) dst;

    /* Copy all pixels from source to destination, translating for Cairo */
    for (; width > 0; width--, src += 3) {
        *(current++) = guacenc_jpeg_translate_rgb(src);
    }

}

/* longjmp 后清理状态放在堆上，避免读取已变为不确定值的自动变量。 */
typedef struct guacenc_jpeg_state {
    struct jpeg_error_mgr error;
    struct jpeg_decompress_struct decoder;
    jmp_buf recovery;
    unsigned char* scanline;
    cairo_surface_t* surface;
} guacenc_jpeg_state;

static void guacenc_jpeg_error(j_common_ptr decoder) {
    guacenc_jpeg_state* state = (guacenc_jpeg_state*) decoder->err;
    longjmp(state->recovery, 1);
}

static void guacenc_jpeg_message(j_common_ptr decoder, int level) {
    /* 截断等 warning 也必须拒绝，不能由 libjpeg 填补成貌似完整的图像。 */
    if (level < 0) guacenc_jpeg_error(decoder);
}

cairo_surface_t* guacenc_jpeg_decoder(unsigned char* data, int length) {
    if (data == NULL || length <= 0) return NULL;
    guacenc_jpeg_state* state = guac_mem_zalloc(sizeof(guacenc_jpeg_state));
    if (state == NULL) {
        guacenc_fail("RM_BUFFER_ALLOC_FAILED");
        return NULL;
    }
    state->decoder.err = jpeg_std_error(&state->error);
    state->error.error_exit = guacenc_jpeg_error;
    state->error.emit_message = guacenc_jpeg_message;
    if (setjmp(state->recovery)) {
        guacenc_fail("RM_IMAGE_DATA_INVALID");
        goto failed;
    }
    /* 必须先设置 error manager，jpeg_create_decompress 内部也可能调用它。 */
    jpeg_create_decompress(&state->decoder);
    jpeg_mem_src(&state->decoder, data, (unsigned long) length);
    if (jpeg_read_header(&state->decoder, TRUE) != JPEG_HEADER_OK) goto failed;
    if (!guacenc_valid_size(state->decoder.image_width, state->decoder.image_height)) {
        guacenc_fail("RM_BUFFER_SIZE_INVALID");
        goto failed;
    }
    state->decoder.out_color_space = JCS_RGB;
    if (!jpeg_start_decompress(&state->decoder)) goto failed;
    int width = state->decoder.output_width;
    int height = state->decoder.output_height;
    if (!guacenc_valid_size(width, height) || state->decoder.output_components != 3)
        goto failed;
    state->scanline = guac_mem_alloc(width, 3);
    if (state->scanline == NULL) {
        guacenc_fail("RM_BUFFER_ALLOC_FAILED");
        goto failed;
    }
    state->surface = cairo_image_surface_create(CAIRO_FORMAT_RGB24, width, height);
    if (cairo_surface_status(state->surface) != CAIRO_STATUS_SUCCESS) {
        guacenc_fail("RM_CAIRO_FAILED");
        goto failed;
    }
    int stride = cairo_image_surface_get_stride(state->surface);
    unsigned char* row = cairo_image_surface_get_data(state->surface);
    while (state->decoder.output_scanline < (JDIMENSION) height) {
        unsigned char* buffers[1] = { state->scanline };
        if (jpeg_read_scanlines(&state->decoder, buffers, 1) != 1) goto failed;
        guacenc_jpeg_copy_scanline(row, state->scanline, width);
        row += stride;
    }
    if (!jpeg_finish_decompress(&state->decoder)) goto failed;
    jpeg_destroy_decompress(&state->decoder);
    guac_mem_free(state->scanline);
    cairo_surface_t* surface = state->surface;
    cairo_surface_mark_dirty(surface);
    guac_mem_free(state);
    return surface;

failed:
    jpeg_destroy_decompress(&state->decoder);
    guac_mem_free(state->scanline);
    if (state->surface != NULL) cairo_surface_destroy(state->surface);
    guac_mem_free(state);
    return NULL;
}

