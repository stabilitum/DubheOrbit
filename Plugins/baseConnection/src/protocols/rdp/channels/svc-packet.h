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

#ifndef GUAC_RDP_SVC_PACKET_H
#define GUAC_RDP_SVC_PACKET_H

#include <winpr/stream.h>
#include <stddef.h>

#define GUAC_SVC_MAX_ASSEMBLED_LENGTH (1024U * 1024U)
/* RDPDR 写包：通道头 4 字节、设备 I/O 请求头 20 字节、写请求头 32 字节。 */
#define GUAC_RDPDR_MAX_ASSEMBLED_LENGTH (GUAC_SVC_MAX_ASSEMBLED_LENGTH + 56U)

typedef struct {
    wStream* stream;
    size_t expected;
} guac_svc_packet;

static inline void guac_svc_packet_reset(guac_svc_packet* packet) {
    if (packet->stream)
        Stream_Free(packet->stream, TRUE);
    packet->stream = NULL;
    packet->expected = 0;
}

/* 返回 1 表示完整包（由调用方处理后释放），0 表示等待，-1 表示整包拒绝。 */
static inline int guac_svc_packet_append(guac_svc_packet* packet, size_t limit,
        int first, int last, size_t total, const void* data, size_t length) {
    if (first) {
        guac_svc_packet_reset(packet);
        if (!total || total > limit || !(packet->stream = Stream_New(NULL, total)))
            return -1;
        packet->expected = total;
    }
    if (!packet->stream)
        return 0;

    size_t position = Stream_GetPosition(packet->stream);
    if (length > packet->expected - position || (!data && length)) {
        guac_svc_packet_reset(packet);
        return -1;
    }
    if (length)
        Stream_Write(packet->stream, data, length);
    if (!last)
        return 0;
    if (Stream_GetPosition(packet->stream) != packet->expected) {
        guac_svc_packet_reset(packet);
        return -1;
    }
    Stream_SealLength(packet->stream);
    Stream_SetPosition(packet->stream, 0);
    return 1;
}

#endif
