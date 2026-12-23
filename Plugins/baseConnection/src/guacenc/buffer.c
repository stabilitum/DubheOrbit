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
#include "buffer.h"
#include "safety.h"

#include <cairo/cairo.h>
#include <guacamole/mem.h>

#include <stdlib.h>

/* 绘制器单线程消费；全局记账覆盖图层、帧副本和光标的分配峰值。 */
static size_t buffer_bytes;
static cairo_user_data_key_t image_owner_key;

typedef struct guacenc_image_owner {
    unsigned char* image;
    size_t bytes;
} guacenc_image_owner;

static void guacenc_free_surface_image(void* data) {
    guacenc_image_owner* owner = data;
    buffer_bytes -= owner->bytes;
    guac_mem_free(owner->image);
    guac_mem_free(owner);
}

guacenc_buffer* guacenc_buffer_alloc() {
    return guac_mem_zalloc(sizeof(guacenc_buffer));
}

/**
 * Frees the underlying image data, surface, and graphics context of the given
 * buffer, marking each as unallocated.
 *
 * @param buffer
 *     The guacenc_buffer whose image data, surface, and graphics context
 *     should be freed.
 */
static void guacenc_buffer_free_image(guacenc_buffer* buffer) {

    /* Free graphics context */
    if (buffer->cairo != NULL) {
        cairo_destroy(buffer->cairo);
        buffer->cairo = NULL;
    }

    /* Free Cairo surface */
    if (buffer->surface != NULL) {
        cairo_surface_destroy(buffer->surface);
        buffer->surface = NULL;
    }

    /* Cairo 图案可能仍引用此 surface；像素必须由最后一个 surface 引用释放。 */
    buffer->image = NULL;

}

void guacenc_buffer_free(guacenc_buffer* buffer) {

    /* Ignore NULL buffer */
    if (buffer == NULL)
        return;

    /* Free buffer and underlying image */
    guacenc_buffer_free_image(buffer);
    guac_mem_free(buffer);

}

int guacenc_buffer_resize(guacenc_buffer* buffer, int width, int height) {

    if (buffer == NULL || !guacenc_valid_size(width, height))
        return guacenc_fail("RM_BUFFER_SIZE_INVALID");

    /* Ignore requests which do not change the size */
    if (buffer->width == width && buffer->height == height)
        return 0;

    /* Simply deallocate if new image has absolutely no pixels */
    if (width == 0 || height == 0) {
        guacenc_buffer_free_image(buffer);
        buffer->width = width;
        buffer->height = height;
        buffer->stride = 0;
        return 0;
    }

    /* Allocate data for new image */
    int stride = cairo_format_stride_for_width(CAIRO_FORMAT_ARGB32, width);
    size_t bytes = (size_t) stride * height;
    if (bytes > GUACENC_MAX_BUFFER_BYTES - buffer_bytes)
        return guacenc_fail("RM_BUFFER_BUDGET_EXCEEDED");
    unsigned char* image = guac_mem_zalloc(stride, height);
    if (image == NULL)
        return guacenc_fail("RM_BUFFER_ALLOC_FAILED");

    /* Wrap data in surface */
    cairo_surface_t* surface = cairo_image_surface_create_for_data(image,
            CAIRO_FORMAT_ARGB32, width, height, stride);

    /* Obtain graphics context of new surface */
    cairo_t* cairo = cairo_create(surface);
    if (cairo_surface_status(surface) != CAIRO_STATUS_SUCCESS
            || cairo_status(cairo) != CAIRO_STATUS_SUCCESS) {
        cairo_destroy(cairo);
        cairo_surface_destroy(surface);
        guac_mem_free(image);
        return guacenc_fail("RM_CAIRO_FAILED");
    }

    guacenc_image_owner* owner = guac_mem_alloc(sizeof(guacenc_image_owner));
    if (owner == NULL) {
        cairo_destroy(cairo);
        cairo_surface_destroy(surface);
        guac_mem_free(image);
        return guacenc_fail("RM_BUFFER_ALLOC_FAILED");
    }
    owner->image = image;
    owner->bytes = bytes;
    if (cairo_surface_set_user_data(surface, &image_owner_key, owner,
            guacenc_free_surface_image) != CAIRO_STATUS_SUCCESS) {
        cairo_destroy(cairo);
        cairo_surface_destroy(surface);
        guac_mem_free(image);
        guac_mem_free(owner);
        return guacenc_fail("RM_CAIRO_FAILED");
    }
    buffer_bytes += bytes;

    /* Copy old surface, if defined */
    if (buffer->surface != NULL) {
        cairo_set_operator(cairo, CAIRO_OPERATOR_SOURCE);
        cairo_set_source_surface(cairo, buffer->surface, 0, 0);
        cairo_set_operator(cairo, CAIRO_OPERATOR_OVER);
        cairo_paint(cairo);
        cairo_set_source_rgb(cairo, 0, 0, 0);
    }

    if (cairo_status(cairo) != CAIRO_STATUS_SUCCESS) {
        cairo_destroy(cairo);
        cairo_surface_destroy(surface);
        return guacenc_fail("RM_CAIRO_FAILED");
    }

    /* Replace old image */
    guacenc_buffer_free_image(buffer);
    buffer->width = width;
    buffer->height = height;
    buffer->stride = stride;
    buffer->image = image;
    buffer->surface = surface;
    buffer->cairo = cairo;

    return 0;

}

int guacenc_buffer_fit(guacenc_buffer* buffer, int64_t x, int64_t y) {

    if (buffer == NULL || x >= GUACENC_MAX_DIMENSION || y >= GUACENC_MAX_DIMENSION)
        return guacenc_fail("RM_BUFFER_SIZE_INVALID");

    /* Increase width to fit X (if necessary) */
    int new_width = buffer->width;
    if (new_width < x+1)
        new_width = x+1;

    /* Increase height to fit Y (if necessary) */
    int new_height = buffer->height;
    if (new_height < y+1)
        new_height = y+1;

    /* Resize buffer if size needs to change to fit X/Y coordinate */
    if (new_width != buffer->width || new_height != buffer->height)
        return guacenc_buffer_resize(buffer, new_width, new_height);

    /* No change necessary */
    return 0;

}

int guacenc_buffer_copy(guacenc_buffer* dst, guacenc_buffer* src) {

    /* Resize destination to exactly fit source */
    if (guacenc_buffer_resize(dst, src->width, src->height))
        return 1;

    /* Copy surface contents identically */
    if (src->surface != NULL) {

        /* Destination must be non-NULL as its size is that of the source */
        if (dst->cairo == NULL)
            return guacenc_fail("RM_CAIRO_FAILED");

        /* Reset state of destination */
        cairo_t* cairo = dst->cairo;
        cairo_reset_clip(cairo);

        /* Overwrite destination with contents of source */
        cairo_set_operator(cairo, CAIRO_OPERATOR_SOURCE);
        cairo_set_source_surface(cairo, src->surface, 0, 0);
        cairo_paint(cairo);
        cairo_set_source_rgb(cairo, 0, 0, 0);

        /* Reset operator of destination to default */
        cairo_set_operator(cairo, CAIRO_OPERATOR_OVER);
        if (cairo_status(cairo) != CAIRO_STATUS_SUCCESS)
            return guacenc_fail("RM_CAIRO_FAILED");

    }

    return 0;

}

