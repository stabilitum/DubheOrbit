#define _POSIX_C_SOURCE 200809L
#include "string_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void sw_trim(char* text) {
    if (!text) return;
    size_t len = strlen(text);
    while (len && (text[len - 1] == '\n' || text[len - 1] == '\r' || text[len - 1] == ' ' || text[len - 1] == '\t' || text[len - 1] == '"' || text[len - 1] == '\'')) text[--len] = 0;
    char* start = text;
    while (*start == ' ' || *start == '\t' || *start == '"' || *start == '\'') start++;
    if (start != text) memmove(text, start, strlen(start) + 1);
}

int sw_indent_of(const char* text) {
    int count = 0;
    while (text && text[count] == ' ') count++;
    return count;
}

bool sw_split_yaml(char* line, char* key, size_t key_size, char* value, size_t value_size) {
    char* colon = strchr(line, ':');
    if (!colon) return false;
    *colon = 0;
    snprintf(key, key_size, "%s", line);
    snprintf(value, value_size, "%s", colon + 1);
    sw_trim(key);
    sw_trim(value);
    return key[0] != 0;
}

int sw_parse_int(const char* value, int fallback) {
    if (!value || !value[0]) return fallback;
    char* end = NULL;
    long parsed = strtol(value, &end, 10);
    return end == value ? fallback : (int) parsed;
}

bool sw_parse_bool(const char* value, bool fallback) {
    if (!value || value[0] == 0) return fallback;
    return strcmp(value, "true") == 0 || strcmp(value, "yes") == 0 || strcmp(value, "1") == 0;
}

void sw_json_escape(const char* input, char* output, size_t output_size) {
    size_t pos = 0;
    for (size_t i = 0; input && input[i] && pos + 2 < output_size; i++) {
        char c = input[i];
        if (c == '"' || c == '\\') {
            output[pos++] = '\\';
            output[pos++] = c;
        }
        else {
            output[pos++] = (unsigned char)c < 32 ? ' ' : c;
        }
    }
    output[pos] = 0;
}

/* Locate the value region of a top-level "key": in a flat JSON object. Returns a pointer just past
   the opening quote of the string value, or NULL if the key is absent or its value is not a string.
   Only scans at brace depth 1 so nested object keys never shadow a top-level key. */
static const char* sw_json_locate_value(const char* json, const char* key) {
    if (!json || !key) return NULL;
    size_t key_len = strlen(key);
    int depth = 0;
    bool in_string = false;
    for (const char* p = json; *p; p++) {
        char c = *p;
        if (in_string) {
            if (c == '\\' && p[1]) { p++; continue; }
            if (c == '"') in_string = false;
            continue;
        }
        if (c == '"') {
            /* A quote at depth 1 may open a key. Match "key" followed by optional space then ':'. */
            if (depth == 1 && strncmp(p + 1, key, key_len) == 0 && p[1 + key_len] == '"') {
                const char* q = p + 2 + key_len;
                while (*q == ' ' || *q == '\t') q++;
                if (*q != ':') { in_string = true; continue; }
                q++;
                while (*q == ' ' || *q == '\t') q++;
                if (*q != '"') return NULL; /* value is not a string */
                return q + 1;
            }
            in_string = true;
        }
        else if (c == '{' || c == '[') depth++;
        else if (c == '}' || c == ']') depth--;
    }
    return NULL;
}

bool sw_json_find_string(const char* json, const char* key, char* output, size_t output_size) {
    if (output && output_size) output[0] = 0;
    const char* v = sw_json_locate_value(json, key);
    if (!v || !output || output_size == 0) return false;
    size_t pos = 0;
    for (; *v && *v != '"' && pos + 1 < output_size; v++) {
        char c = *v;
        if (c == '\\' && v[1]) {
            v++;
            switch (*v) {
                case 'n': c = '\n'; break;
                case 'r': c = '\r'; break;
                case 't': c = '\t'; break;
                case 'b': c = '\b'; break;
                case 'f': c = '\f'; break;
                case '/': c = '/'; break;
                case '"': c = '"'; break;
                case '\\': c = '\\'; break;
                case 'u':
                    /* Skip 4 hex digits; emit '?' placeholder (trapper fields are ASCII OIDs/IPs). */
                    if (v[1] && v[2] && v[3] && v[4]) v += 4;
                    c = '?';
                    break;
                default: c = *v; break;
            }
        }
        output[pos++] = c;
    }
    output[pos] = 0;
    return true;
}

void sw_now_iso(char* output, size_t output_size) {
    time_t now = time(NULL);
    struct tm tm_value;
    gmtime_r(&now, &tm_value);
    strftime(output, output_size, "%Y-%m-%dT%H:%M:%SZ", &tm_value);
}

const char* sw_env_or(const char* name, const char* fallback) {
    const char* value = getenv(name);
    return value && value[0] ? value : fallback;
}
