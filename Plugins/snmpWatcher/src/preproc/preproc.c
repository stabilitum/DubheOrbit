#include "preproc.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Scratch capacity mirrors snmp_poll.c's SW_VALUE_TEXT; the pipeline never
 * produces output longer than its input, so this is always sufficient. */
#define SW_PREPROC_SCRATCH 2048

/* Returns the value of a single hex nibble, or -1 if `c` is not a hex digit. */
static int sw_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void sw_preproc_trim(char* value, size_t size) {
    if (!value || size == 0) return;
    size_t start = 0;
    while (value[start] && isspace((unsigned char)value[start])) start++;
    size_t end = strlen(value + start);
    while (end > 0 && isspace((unsigned char)value[start + end - 1])) end--;
    memmove(value, value + start, end);
    value[end] = 0;
}

/* Collects hex octets from `value` into `bytes` (up to `max_bytes`), ignoring
 * ASCII whitespace between octets. Each octet must be exactly two contiguous hex
 * digits. Returns the octet count, or -1 if any malformed token is encountered
 * (odd nibble count, non-hex character) so callers can leave the value intact. */
static int sw_collect_hex_octets(const char* value, unsigned char* bytes, size_t max_bytes) {
    size_t count = 0;
    const char* cursor = value;
    while (*cursor) {
        if (isspace((unsigned char)*cursor)) { cursor++; continue; }
        int high = sw_hex_nibble(cursor[0]);
        int low = cursor[1] ? sw_hex_nibble(cursor[1]) : -1;
        if (high < 0 || low < 0) return -1;
        if (count >= max_bytes) return -1;
        bytes[count++] = (unsigned char)((high << 4) | low);
        cursor += 2;
    }
    return (int)count;
}

void sw_preproc_hex_to_mac(char* value, size_t size) {
    if (!value || size == 0) return;
    unsigned char bytes[64];
    int count = sw_collect_hex_octets(value, bytes, sizeof(bytes));
    if (count <= 0) return; /* malformed or empty: leave unchanged */
    size_t pos = 0;
    for (int index = 0; index < count && pos + 3 < size; index++) {
        int written = snprintf(value + pos, size - pos, "%s%02X",
                               index == 0 ? "" : ":", bytes[index]);
        if (written <= 0) break;
        pos += (size_t)written;
    }
    value[pos < size ? pos : size - 1] = 0;
}

/* Validates `bytes[0..len)` as UTF-8, copying it into `out` (capacity `out_size`,
 * always NUL-terminated). Invalid or truncated sequences are replaced with a
 * single '?' each, matching Zabbix's replace-invalid-utf8 behavior. */
static void sw_utf8_sanitize(const unsigned char* bytes, size_t len,
                             char* out, size_t out_size) {
    size_t in = 0, pos = 0;
    while (in < len && pos + 1 < out_size) {
        unsigned char b = bytes[in];
        size_t seq = 0;
        if (b < 0x80) seq = 1;
        else if ((b & 0xE0) == 0xC0 && b >= 0xC2) seq = 2;
        else if ((b & 0xF0) == 0xE0) seq = 3;
        else if ((b & 0xF8) == 0xF0 && b <= 0xF4) seq = 4;
        int valid = seq > 0 && in + seq <= len;
        for (size_t k = 1; valid && k < seq; k++) {
            if ((bytes[in + k] & 0xC0) != 0x80) valid = 0;
        }
        if (!valid) { out[pos++] = '?'; in++; continue; }
        for (size_t k = 0; k < seq && pos + 1 < out_size; k++) out[pos++] = (char)bytes[in + k];
        in += seq;
    }
    out[pos] = 0;
}

void sw_preproc_hex_to_utf8(char* value, size_t size) {
    if (!value || size == 0) return;
    unsigned char bytes[SW_PREPROC_SCRATCH];
    int count = sw_collect_hex_octets(value, bytes, sizeof(bytes));
    if (count <= 0) return; /* malformed or empty: leave unchanged */
    char decoded[SW_PREPROC_SCRATCH];
    sw_utf8_sanitize(bytes, (size_t)count, decoded, sizeof(decoded));
    snprintf(value, size, "%s", decoded);
}

void sw_preproc_bits_to_uint(char* value, size_t size) {
    if (!value || size == 0) return;
    unsigned char bytes[64];
    int count = sw_collect_hex_octets(value, bytes, sizeof(bytes));
    if (count <= 0) return; /* malformed or empty: leave unchanged */
    uint64_t accum = 0;
    int saturated = 0;
    for (int index = 0; index < count; index++) {
        if (accum > (UINT64_MAX >> 8)) { saturated = 1; break; }
        accum = (accum << 8) | bytes[index];
    }
    if (saturated) accum = UINT64_MAX;
    snprintf(value, size, "%llu", (unsigned long long)accum);
}

/* Trims surrounding whitespace from `token` in place and lowercases it, so token
 * matching is tolerant of "  Trim " and "HEX2MAC" alike. */
static void sw_preproc_canonicalize(char* token) {
    sw_preproc_trim(token, strlen(token) + 1);
    for (char* p = token; *p; p++) *p = (char)tolower((unsigned char)*p);
}

int sw_preproc_token_is_known(const char* token) {
    if (!token) return 0;
    char canon[64];
    snprintf(canon, sizeof(canon), "%s", token);
    sw_preproc_canonicalize(canon);
    return strcmp(canon, "trim") == 0 || strcmp(canon, "hex2mac") == 0 ||
           strcmp(canon, "hex2utf8") == 0 || strcmp(canon, "bits2uint") == 0;
}

/* Dispatches a single canonical token to its transform. Unknown tokens are a
 * no-op (defensive: the daemon rejects them at write time). */
static void sw_preproc_apply_token(const char* canon, char* value, size_t value_size) {
    if (strcmp(canon, "trim") == 0) sw_preproc_trim(value, value_size);
    else if (strcmp(canon, "hex2mac") == 0) sw_preproc_hex_to_mac(value, value_size);
    else if (strcmp(canon, "hex2utf8") == 0) sw_preproc_hex_to_utf8(value, value_size);
    else if (strcmp(canon, "bits2uint") == 0) sw_preproc_bits_to_uint(value, value_size);
}

void sw_preproc_apply(const char* steps, char* value, size_t value_size) {
    if (!steps || !value || value_size == 0) return;
    const char* cursor = steps;
    while (*cursor) {
        const char* start = cursor;
        while (*cursor && *cursor != ';') cursor++;
        size_t len = (size_t)(cursor - start);
        if (*cursor == ';') cursor++;
        char token[64];
        if (len == 0 || len >= sizeof(token)) continue;
        memcpy(token, start, len);
        token[len] = 0;
        sw_preproc_canonicalize(token);
        if (token[0]) sw_preproc_apply_token(token, value, value_size);
    }
}
