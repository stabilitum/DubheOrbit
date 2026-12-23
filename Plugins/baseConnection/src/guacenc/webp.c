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
#include "log.h"
#include "webp.h"
#include "safety.h"

#include <cairo/cairo.h>
#include <guacamole/client.h>
#include <webp/decode.h>

#include <stdint.h>
#include <stdlib.h>

cairo_surface_t* guacenc_webp_decoder(unsigned char* data, int length) {

    int width, height;

    /* Validate WebP and pull dimensions */
    if (data == NULL || length <= 0 || !WebPGetInfo((uint8_t*) data, length, &width, &height)) {
        guacenc_log(GUAC_LOG_WARNING, "Invalid WebP data");
        return NULL;
    }

    if (!guacenc_valid_size(width, height)) {
        guacenc_fail("RM_BUFFER_SIZE_INVALID");
        return NULL;
    }

    /* Create blank Cairo surface */
    cairo_surface_t* surface = cairo_image_surface_create(CAIRO_FORMAT_ARGB32,
            width, height);
    if (cairo_surface_status(surface) != CAIRO_STATUS_SUCCESS) {
        cairo_surface_destroy(surface);
        guacenc_fail("RM_CAIRO_FAILED");
        return NULL;
    }

    /* Cairo ARGB32 使用本机字节序及预乘 alpha，直接解码到目标 surface。 */
    cairo_surface_flush(surface);
    WebPDecoderConfig config;
    if (!WebPInitDecoderConfig(&config)) {
        cairo_surface_destroy(surface);
        return NULL;
    }
    const uint16_t endian = 1;
    config.output.colorspace = *(const uint8_t*) &endian ? MODE_bgrA : MODE_Argb;
    config.output.is_external_memory = 1;
    config.output.u.RGBA.rgba = cairo_image_surface_get_data(surface);
    config.output.u.RGBA.stride = cairo_image_surface_get_stride(surface);
    config.output.u.RGBA.size = (size_t) config.output.u.RGBA.stride * height;
    VP8StatusCode status = WebPDecode(data, length, &config);
    WebPFreeDecBuffer(&config.output);
    if (status != VP8_STATUS_OK) {
        guacenc_log(GUAC_LOG_WARNING, "Invalid WebP data");
        cairo_surface_destroy(surface);
        return NULL;
    }

    cairo_surface_mark_dirty(surface);
    /* WebP was read successfully */
    return surface;

}

