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
#include "display.h"
#include "safety.h"

#include <guacamole/client.h>

#include <stdlib.h>

/* 协议以四位真值表描述 RGB 的布尔运算，alpha 遵循实时画布的规则。 */
static uint32_t transfer_pixel(unsigned op, uint32_t src, uint32_t dst) {
    uint32_t rgb = ((op & 1) ? src & dst : 0) | ((op & 2) ? src & ~dst : 0)
                 | ((op & 4) ? ~src & dst : 0) | ((op & 8) ? ~src & ~dst : 0);
    uint32_t alpha = (op == 0 || op == 15) ? 0xFF000000u
                   : (op == 3 || op == 12) ? src : dst;
    return (alpha & 0xFF000000u) | (rgb & 0x00FFFFFFu);
}

static int64_t lesser(int64_t a, int64_t b) { return a < b ? a : b; }
static int64_t greater(int64_t a, int64_t b) { return a > b ? a : b; }

int guacenc_handle_transfer(guacenc_display* display, int argc, char** argv) {
    if (argc != 9)
        return guacenc_fail("RM_INVALID_ARGUMENT");
    int64_t sx = atoi(argv[1]), sy = atoi(argv[2]);
    int width = atoi(argv[3]), height = atoi(argv[4]), op = atoi(argv[5]);
    int64_t dx = atoi(argv[7]), dy = atoi(argv[8]);
    if (!guacenc_valid_size(width, height) || op < 0 || op > 15)
        return guacenc_fail("RM_INVALID_ARGUMENT");
    guacenc_buffer* src = guacenc_display_get_related_buffer(display, atoi(argv[0]));
    guacenc_buffer* dst = guacenc_display_get_related_buffer(display, atoi(argv[6]));
    if (!src || !dst)
        return 1;
    int64_t left = greater(0, greater(-sx, -dx)), top = greater(0, greater(-sy, -dy));
    int64_t right = lesser(width, src->width - sx), bottom = lesser(height, src->height - sy);
    if (right <= left || bottom <= top || op == 5)
        return 0;
    if (dst->autosize && guacenc_buffer_fit(dst, dx + right - 1, dy + bottom - 1))
        return 1;
    right = lesser(right, dst->width - dx);
    bottom = lesser(bottom, dst->height - dy);
    if (right <= left || bottom <= top)
        return 0;
    cairo_surface_flush(src->surface);
    if (dst != src)
        cairo_surface_flush(dst->surface);
    /* 同层重叠时从远端开始覆盖，不分配整块临时图像。 */
    int reverse_y = src == dst && dy > sy;
    int reverse_x = src == dst && dy == sy && dx > sx;
    for (int64_t row = top; row < bottom; row++) {
        int64_t y = reverse_y ? bottom - 1 - (row - top) : row;
        uint32_t* from = (uint32_t*) (src->image + (sy + y) * src->stride);
        uint32_t* to = (uint32_t*) (dst->image + (dy + y) * dst->stride);
        for (int64_t col = left; col < right; col++) {
            int64_t x = reverse_x ? right - 1 - (col - left) : col;
            to[dx + x] = transfer_pixel(op, from[sx + x], to[dx + x]);
        }
    }
    cairo_surface_mark_dirty_rectangle(dst->surface, dx + left, dy + top, right - left, bottom - top);
    return 0;
}
