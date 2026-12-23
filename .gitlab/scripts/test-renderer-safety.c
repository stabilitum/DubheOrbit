/* CI 故障注入：检查分配失败后原缓冲仍可用，不读取真实录像。 */
#include "buffer.h"
#include "display.h"
#include "image-stream.h"
#include "webp.h"
#include "safety.h"
#include <guacamole/mem.h>
#include <webp/encode.h>
#include <assert.h>
#include <limits.h>
#include <stdlib.h>

static int fail_zalloc;
static int fail_realloc;
static int fail_surface;
static int alloc_before_failure = -1;

void* __real_PRIV_guac_mem_zalloc(size_t count, const size_t* factors);
void* __real_PRIV_guac_mem_alloc(size_t count, const size_t* factors);
void* __real_PRIV_guac_mem_realloc(void* data, size_t count, const size_t* factors);
cairo_surface_t* __real_cairo_image_surface_create_for_data(unsigned char* data,
        cairo_format_t format, int width, int height, int stride);

void* __wrap_PRIV_guac_mem_zalloc(size_t count, const size_t* factors) {
    return fail_zalloc ? NULL : __real_PRIV_guac_mem_zalloc(count, factors);
}

void* __wrap_PRIV_guac_mem_alloc(size_t count, const size_t* factors) {
    if (alloc_before_failure == 0) return NULL;
    if (alloc_before_failure > 0) alloc_before_failure--;
    return __real_PRIV_guac_mem_alloc(count, factors);
}

void* __wrap_PRIV_guac_mem_realloc(void* data, size_t count, const size_t* factors) {
    return fail_realloc ? NULL : __real_PRIV_guac_mem_realloc(data, count, factors);
}

cairo_surface_t* __wrap_cairo_image_surface_create_for_data(unsigned char* data,
        cairo_format_t format, int width, int height, int stride) {
    if (fail_surface) return cairo_image_surface_create(CAIRO_FORMAT_INVALID, 1, 1);
    return __real_cairo_image_surface_create_for_data(data, format, width, height, stride);
}

/* 此隔离测试不绘制图像，只验证 image-stream 的边界和内存生命周期。 */
cairo_operator_t guacenc_display_cairo_operator(guac_composite_mode mask) {
    (void) mask;
    return CAIRO_OPERATOR_OVER;
}

int main(void) {
    guacenc_buffer* buffer = guacenc_buffer_alloc();
    assert(buffer != NULL && !guacenc_buffer_resize(buffer, 64, 64));
    unsigned char* original = buffer->image;
    fail_zalloc = 1;
    assert(guacenc_buffer_resize(buffer, 128, 128));
    assert(buffer->image == original && buffer->width == 64);
    fail_zalloc = 0;
    fail_surface = 1;
    assert(guacenc_buffer_resize(buffer, 128, 128));
    assert(buffer->image == original && buffer->width == 64);
    fail_surface = 0;
    assert(!guacenc_buffer_resize(buffer, 128, 128));
    assert(guacenc_buffer_fit(buffer, INT64_MAX, INT64_MAX));
    cairo_surface_t* retained = cairo_surface_reference(buffer->surface);
    cairo_surface_flush(retained);
    original = cairo_image_surface_get_data(retained);
    guacenc_buffer_free(buffer);
    /* surface 引用释放前，预算和像素都必须仍有效。 */
    assert(original[0] == 0 && cairo_surface_status(retained) == CAIRO_STATUS_SUCCESS);
    buffer = guacenc_buffer_alloc();
    assert(buffer != NULL);
    assert(!guacenc_buffer_resize(buffer, 4096, 4096));
    guacenc_buffer* other = guacenc_buffer_alloc();
    assert(other != NULL && !guacenc_buffer_resize(other, 4096, 4096));
    guacenc_buffer* last = guacenc_buffer_alloc();
    assert(last != NULL && guacenc_buffer_resize(last, 4096, 4096));
    cairo_surface_destroy(retained);
    assert(!guacenc_buffer_resize(last, 4096, 4096));
    guacenc_buffer_free(buffer);
    guacenc_buffer_free(other);
    guacenc_buffer_free(last);

    alloc_before_failure = 1;
    assert(guacenc_image_stream_alloc(12, 0, "image/png", 0, 0) == NULL);
    alloc_before_failure = -1;
    guacenc_image_stream* stream = guacenc_image_stream_alloc(12, 0, "image/png", 0, 0);
    assert(stream != NULL);
    unsigned char data[5000] = {0};
    assert(guacenc_image_stream_receive(stream, data, -1));
    assert(guacenc_image_stream_receive(stream, data, INT_MAX));
    assert(guacenc_image_stream_receive(stream, NULL, 1));
    fail_realloc = 1;
    assert(guacenc_image_stream_receive(stream, data, sizeof(data)));
    assert(stream->length == 0 && stream->max_length == GUACENC_IMAGE_STREAM_INITIAL_LENGTH);
    fail_realloc = 0;
    assert(!guacenc_image_stream_receive(stream, data, sizeof(data)));
    assert(stream->length == sizeof(data));
    guacenc_image_stream_free(stream);

    unsigned char* large = guac_mem_zalloc(GUACENC_MAX_IMAGE_BYTES);
    assert(large != NULL);
    guacenc_image_stream* first = guacenc_image_stream_alloc(12, 0, "image/png", 0, 0);
    guacenc_image_stream* second = guacenc_image_stream_alloc(12, 0, "image/png", 0, 0);
    assert(first != NULL && second != NULL);
    assert(!guacenc_image_stream_receive(first, large, GUACENC_MAX_IMAGE_BYTES));
    assert(!guacenc_image_stream_receive(second, large, GUACENC_MAX_IMAGE_BYTES));
    assert(guacenc_image_stream_alloc(12, 0, "image/png", 0, 0) == NULL);
    guacenc_image_stream_free(first);
    guacenc_image_stream_free(second);
    guac_mem_free(large);

    unsigned char pixel[] = {0, 0, 255, 128};
    uint8_t* webp;
    size_t length = WebPEncodeLosslessBGRA(pixel, 1, 1, 4, &webp);
    assert(length > 0 && length < INT_MAX);
    cairo_surface_t* surface = guacenc_webp_decoder(webp, (int) length);
    assert(surface != NULL && cairo_surface_status(surface) == CAIRO_STATUS_SUCCESS);
    assert(cairo_image_surface_get_width(surface) == 1 && cairo_image_surface_get_height(surface) == 1);
    assert(*(uint32_t*) cairo_image_surface_get_data(surface) == 0x80800000U);
    cairo_surface_destroy(surface);
    WebPFree(webp);
    return 0;
}
