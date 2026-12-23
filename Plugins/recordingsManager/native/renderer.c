/* 服务端 Guacamole 渲染适配器；仅 stdin -> stdout 管道，不接受文件路径。
 * 绘制语义复用仓库 Apache-2.0 guacenc，输出固定画布 BGRA 帧给受限编码器。
 */
#include "config.h"
#include "display.h"
#include "instructions.h"
#include "video.h"
#include "safety.h"
#include <guacamole/error.h>
#include <guacamole/mem.h>
#include <guacamole/parser.h>
#include <guacamole/socket.h>
#include <cairo/cairo.h>
#include <stdint.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

static cairo_surface_t* frame_surface;
static cairo_t* frame_context;
static uint64_t first_timestamp;
static uint64_t next_frame;
static int frame_ready;
static int output_failed;
static int output_width;
static int output_height;
static int output_fps;
static uint64_t skip_frames;

static int write_frame(void) {
    if (next_frame < skip_frames) { next_frame++; return 0; }
    cairo_surface_flush(frame_surface);
    unsigned char* bytes = cairo_image_surface_get_data(frame_surface);
    int stride = cairo_image_surface_get_stride(frame_surface);
    for (int row = 0; row < output_height; row++) {
        if (fwrite(bytes + row * stride, 4, output_width, stdout) != (size_t) output_width)
            return 1;
    }
    next_frame++;
    return 0;
}

/* 替代上游文件编码器，不链接 video.c/ffmpeg-compat.c。 */
guacenc_video* guacenc_video_alloc(const char* path, const char* codec,
        int width, int height, int bitrate) {
    (void) path; (void) codec; (void) bitrate;
    if (width != output_width || height != output_height)
        return NULL;
    guacenc_video* video = guac_mem_zalloc(sizeof(guacenc_video));
    if (video) { video->width = width; video->height = height; }
    return video;
}

int guacenc_video_advance_timeline(guacenc_video* video, guac_timestamp timestamp) {
    (void) video;
    if (timestamp < 0)
        return 1;
    if (!frame_ready) {
        first_timestamp = (uint64_t) timestamp;
        return 0;
    }
    if ((uint64_t) timestamp < first_timestamp)
        return 1;
    uint64_t elapsed = (uint64_t) timestamp - first_timestamp;
    /* 单个作业最多 24 小时；长录像须由受管策略拆分任务。 */
    if (elapsed > 86400000)
        return guacenc_fail("RM_TIMELINE_LIMIT");
    uint64_t target = elapsed * output_fps / 1000;
    while (next_frame < target) {
        if (write_frame()) {
            output_failed = 1;
            return 1;
        }
    }
    return 0;
}

void guacenc_video_prepare_frame(guacenc_video* video, guacenc_buffer* buffer) {
    (void) video;
    cairo_save(frame_context);
    cairo_set_operator(frame_context, CAIRO_OPERATOR_SOURCE);
    cairo_set_source_rgb(frame_context, 0, 0, 0);
    cairo_paint(frame_context);
    if (buffer->width > 0 && buffer->height > 0 && buffer->surface != NULL) {
        double horizontal = (double) output_width / buffer->width;
        double vertical = (double) output_height / buffer->height;
        double scale = horizontal < vertical ? horizontal : vertical;
        cairo_translate(frame_context, (output_width - buffer->width * scale) / 2,
                (output_height - buffer->height * scale) / 2);
        cairo_scale(frame_context, scale, scale);
        /* 透明图层只能覆盖画布内容，不能清除已经绘制的实色留边。 */
        cairo_set_operator(frame_context, CAIRO_OPERATOR_OVER);
        cairo_set_source_surface(frame_context, buffer->surface, 0, 0);
        cairo_paint(frame_context);
    }
    cairo_restore(frame_context);
    frame_ready = 1;
    if (cairo_status(frame_context) != CAIRO_STATUS_SUCCESS)
        output_failed = 1;
}

int guacenc_video_free(guacenc_video* video) {
    if (frame_ready && !output_failed)
        output_failed = write_frame();
    guac_mem_free(video);
    return output_failed;
}

static int parse_limit(const char* text, int maximum) {
    char* end;
    errno = 0;
    long value = strtol(text, &end, 10);
    return !errno && *text && !*end && value >= 1 && value <= maximum ? (int) value : 0;
}

/* 只校验绘制 handler 实际消费的数字字段，元数据和正文不能按整数解释。 */
static int integer_argument(const char* text, long long minimum, long long maximum) {
    if (!*text || *text == '+' || *text == ' ' || (*text == '-' && !text[1])) return 0;
    const char* digit = *text == '-' ? text + 1 : text;
    for (; *digit; digit++) if (*digit < '0' || *digit > '9') return 0;
    char* end;
    errno = 0;
    long long value = strtoll(text, &end, 10);
    return !errno && !*end && value >= minimum && value <= maximum;
}

static int bounded_instruction(guac_parser* parser) {
    if (!strcmp(parser->opcode, "sync")) {
        /* 服务端 sync 同时携带毫秒时间戳与帧数；不能用客户端 ACK 的形状校验录像。 */
        if (parser->argc != 2) return 0;
        for (int index = 0; index < 2; index++) {
            const char* text = parser->argv[index];
            if (!*text) return 0;
            for (const char* digit = text; *digit; digit++)
                if (*digit < '0' || *digit > '9') return 0;
            char* end;
            errno = 0;
            unsigned long long value = strtoull(text, &end, 10);
            if (errno || *end || value > (unsigned long long) (index ? INT_MAX : LLONG_MAX)) return 0;
        }
        return 1;
    }
    if (!strcmp(parser->opcode, "mouse")) {
        if (parser->argc < 2 || parser->argc > 4) return 0;
        for (int index = 0; index < parser->argc; index++) {
            if (!integer_argument(parser->argv[index], index >= 2 ? 0 : INT_MIN,
                    index == 3 ? LLONG_MAX : INT_MAX)) return 0;
        }
        return 1;
    }
    if (!strcmp(parser->opcode, "size")) {
        if (parser->argc != 3) return 0;
        return integer_argument(parser->argv[0], INT_MIN, INT_MAX)
            && integer_argument(parser->argv[1], 0, GUACENC_MAX_DIMENSION)
            && integer_argument(parser->argv[2], 0, GUACENC_MAX_DIMENSION);
    }
    const struct { const char* opcode; int count; } numeric[] = {
        {"cursor", 7}, {"copy", 9}, {"transfer", 9}, {"rect", 5},
        {"cfill", 6}, {"move", 5}, {"shade", 2}, {"dispose", 1}, {"end", 1},
        {"img", 6}, {"blob", 2}
    };
    int count = -1;
    for (size_t index = 0; index < sizeof(numeric) / sizeof(*numeric); index++)
        if (!strcmp(parser->opcode, numeric[index].opcode)) count = numeric[index].count;
    if (count == -1) return 1;
    if (parser->argc != count) return 0;
    for (int index = 0; index < parser->argc; index++) {
        if ((!strcmp(parser->opcode, "img") && index == 3)
                || (!strcmp(parser->opcode, "blob") && index == 1)) continue;
        if (!integer_argument(parser->argv[index], INT_MIN, INT_MAX)) return 0;
    }
    return 1;
}

static int supported_instruction(const char* opcode) {
    const char* supported[] = {"blob", "img", "end", "mouse", "sync", "cursor", "copy",
        "transfer", "size", "rect", "cfill", "move", "shade", "dispose", "ack", "nop",
        "clipboard", "name", "error", "disconnect", "audio", "pipe", "file",
        "filesystem", "body", "argv", "required", "msg", "log", ""};
    for (size_t index = 0; index < sizeof(supported) / sizeof(*supported); index++) {
        if (!strcmp(opcode, supported[index]))
            return 1;
    }
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 4 && argc != 5)
        return 2;
    output_width = parse_limit(argv[1], 1280);
    output_height = parse_limit(argv[2], 720);
    output_fps = parse_limit(argv[3], 15);
    if (argc == 5) {
        int skip_ms = !strcmp(argv[4], "0") ? 0 : parse_limit(argv[4], 86400000);
        if (!skip_ms && strcmp(argv[4], "0")) return 2;
        skip_frames = (uint64_t) skip_ms * output_fps / 1000;
    }
    if (!output_width || !output_height || !output_fps
            || output_width % 2 || output_height % 2)
        return 2;
    /* OS 预算防止恶意图层尺寸使解释器无界占用内存或生成 core 明文。 */
    struct rlimit memory = { 512ULL * 1024 * 1024, 512ULL * 1024 * 1024 };
    struct rlimit core = { 0, 0 };
    if (setrlimit(RLIMIT_AS, &memory) || setrlimit(RLIMIT_CORE, &core)) {
        guacenc_fail("RM_RESOURCE_LIMIT_FAILED");
        return 3;
    }
    frame_surface = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, output_width, output_height);
    frame_context = cairo_create(frame_surface);
    if (cairo_surface_status(frame_surface) != CAIRO_STATUS_SUCCESS
            || cairo_status(frame_context) != CAIRO_STATUS_SUCCESS) {
        guacenc_fail("RM_CAIRO_FAILED");
        cairo_destroy(frame_context);
        cairo_surface_destroy(frame_surface);
        return 3;
    }
    guacenc_display* display = guacenc_display_alloc("pipe", "raw", output_width, output_height, 0);
    guac_parser* parser = guac_parser_alloc();
    guac_socket* socket = guac_socket_open(STDIN_FILENO);
    if (!display || !parser || !socket) {
        guacenc_fail("RM_BUFFER_ALLOC_FAILED");
        if (display) guacenc_display_free(display);
        if (parser) guac_parser_free(parser);
        if (socket) guac_socket_free(socket);
        cairo_destroy(frame_context);
        cairo_surface_destroy(frame_surface);
        return 3;
    }
    unsigned char nonvisual[GUACENC_DISPLAY_MAX_STREAMS] = {0};
    int failed = 0;
    while (!guac_parser_read(parser, socket, 5000000)) {
        /* 未实现绘制语义必须显式失败，不能把缺失画面的视频标记为完整。 */
        if (!supported_instruction(parser->opcode)) {
            fputs("RM_UNSUPPORTED_OPCODE\n", stderr); failed = 1; break;
        }
        if (!bounded_instruction(parser)) {
            fputs("RM_INVALID_ARGUMENT\n", stderr); failed = 1; break;
        }
        const char* op = parser->opcode;
        int body = !strcmp(op, "body");
        int opens = body || !strcmp(op, "audio") || !strcmp(op, "file")
            || !strcmp(op, "pipe") || !strcmp(op, "argv") || !strcmp(op, "clipboard");
        if (opens || !strcmp(op, "blob") || !strcmp(op, "end") || !strcmp(op, "img")) {
            int arg = body ? 1 : 0;
            if (parser->argc <= arg || !integer_argument(parser->argv[arg], 0,
                    GUACENC_DISPLAY_MAX_STREAMS - 1)) {
                guacenc_fail("RM_INVALID_ARGUMENT"); failed = 1; break;
            }
            int id = atoi(parser->argv[arg]);
            if (opens || !strcmp(op, "img")) {
                if (nonvisual[id] || display->image_streams[id]) {
                    guacenc_fail("RM_PROTOCOL_INVALID"); failed = 1; break;
                }
                if (opens) { nonvisual[id] = 1; continue; }
            } else if (nonvisual[id]) {
                if (!strcmp(op, "end")) nonvisual[id] = 0;
                continue;
            }
        }
        /* 浏览器鼠标时钟可与服务端相差任意时长；只有服务端 sync 推进录像。 */
        int draw_argc = !strcmp(op, "mouse") ? 2 : parser->argc;
        if (guacenc_handle_instruction(display, op, draw_argc, parser->argv)
                || output_failed) {
            /* 只记录已知绘制指令，不输出参数或原始流。 */
            const struct { const char* opcode; const char* marker; } handlers[] = {
                {"blob", "RM_RENDER_BLOB_FAILED"}, {"img", "RM_RENDER_IMG_FAILED"},
                {"end", "RM_RENDER_END_FAILED"}, {"mouse", "RM_RENDER_MOUSE_FAILED"},
                {"sync", "RM_RENDER_SYNC_FAILED"}, {"cursor", "RM_RENDER_CURSOR_FAILED"},
                {"copy", "RM_RENDER_COPY_FAILED"}, {"transfer", "RM_RENDER_TRANSFER_FAILED"},
                {"size", "RM_RENDER_SIZE_FAILED"}, {"rect", "RM_RENDER_RECT_FAILED"},
                {"cfill", "RM_RENDER_CFILL_FAILED"}, {"move", "RM_RENDER_MOVE_FAILED"},
                {"shade", "RM_RENDER_SHADE_FAILED"}, {"dispose", "RM_RENDER_DISPOSE_FAILED"}
            };
            const char* marker = "RM_RENDER_HANDLER_FAILED";
            for (size_t index = 0; index < sizeof(handlers) / sizeof(*handlers); index++)
                if (!strcmp(parser->opcode, handlers[index].opcode)) {
                    marker = handlers[index].marker;
                    break;
                }
            fprintf(stderr, "%s\n", marker);
            failed = 1;
            break;
        }
    }
    if (!failed && (guac_error != GUAC_STATUS_CLOSED || parser->state != GUAC_PARSE_LENGTH
            || parser->__elementc != 0 || parser->__element_length != 0)) {
        guacenc_fail("RM_PROTOCOL_INVALID");
        failed = 1;
    }
    if (!failed) {
        for (int index = 0; index < GUACENC_DISPLAY_MAX_STREAMS; index++) {
            if (display->image_streams[index] != NULL) {
                guacenc_fail("RM_IMAGE_DATA_INVALID");
                failed = 1;
                break;
            }
        }
    }
    /* 失败后不再输出残帧，避免把错误清理当作正常收尾。 */
    output_failed |= failed;
    failed |= guacenc_display_free(display);
    guac_parser_free(parser);
    guac_socket_free(socket);
    cairo_destroy(frame_context);
    cairo_surface_destroy(frame_surface);
    return failed || fflush(stdout) ? 4 : 0;
}
