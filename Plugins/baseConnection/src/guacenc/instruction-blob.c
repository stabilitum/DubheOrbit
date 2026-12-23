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
#include "log.h"
#include "safety.h"

#include <guacamole/client.h>
#include <guacamole/protocol.h>

#include <stdlib.h>
#include <string.h>

static int base64_value(unsigned char value) {
    if (value >= 'A' && value <= 'Z') return value - 'A';
    if (value >= 'a' && value <= 'z') return value - 'a' + 26;
    if (value >= '0' && value <= '9') return value - '0' + 52;
    if (value == '+') return 62;
    if (value == '/') return 63;
    return -1;
}

/* 原地解码前完整检查 padding；使用无符号小累加器避免上游有符号移位溢出。 */
static int decode_blob(char* data) {
    size_t size = strlen(data);
    if (size % 4 || size > GUACENC_MAX_IMAGE_BYTES)
        return -1;
    size_t padding = size && data[size - 1] == '=' ? 1 : 0;
    if (padding && size > 1 && data[size - 2] == '=') padding++;
    size_t digits = size - padding;
    for (size_t index = 0; index < digits; index++)
        if (base64_value((unsigned char) data[index]) < 0) return -1;
    if (padding && (base64_value((unsigned char) data[digits - 1])
            & (padding == 2 ? 15 : 3))) return -1;
    unsigned int value = 0;
    int bits = 0;
    int length = 0;
    for (size_t index = 0; index < digits; index++) {
        value = (value << 6) | base64_value((unsigned char) data[index]);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            data[length++] = (value >> bits) & 0xFF;
        }
        value &= (1U << bits) - 1;
    }
    return length;
}

int guacenc_handle_blob(guacenc_display* display, int argc, char** argv) {

    /* Verify argument count */
    if (argc < 2) {
        guacenc_log(GUAC_LOG_WARNING, "\"blob\" instruction incomplete");
        return 1;
    }

    /* Parse arguments */
    int index = atoi(argv[0]);
    char* data = argv[1];
    int length = decode_blob(data);
    if (length < 0)
        return guacenc_fail("RM_IMAGE_DATA_INVALID");

    /* Retrieve image stream */
    guacenc_image_stream* stream =
        guacenc_display_get_image_stream(display, index);
    if (stream == NULL)
        return 1;

    /* Send data to decoder within associated stream */
    return guacenc_image_stream_receive(stream, (unsigned char*) data, length);

}

