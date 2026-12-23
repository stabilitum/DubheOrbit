#include "storage.h"
#include "../util/log.h"
#include "../util/string_util.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define SW_STORAGE_LINE_MAX 8192
#define SW_STORAGE_MAX_LATEST 1000

/* Reads the "seq" field of a sample line. Returns 0 when absent (a line written by an older worker),
   which is below every issued sequence and therefore never hides a sample from a cursor query. */
static unsigned long sw_storage_line_seq(const char* line) {
    const char* marker = strstr(line, "\"seq\":");
    if (!marker) return 0;
    return strtoul(marker + 6, NULL, 10);
}

void sw_storage_init(sw_storage_t* storage, const char* runtime_dir) {
    snprintf(storage->runtime_dir, sizeof(storage->runtime_dir), "%s", runtime_dir);
    pthread_mutex_init(&storage->lock, NULL);
    storage->next_seq = 1;
    if (mkdir(storage->runtime_dir, 0755) != 0 && errno != EEXIST) {
        sw_log_errno("warn", "storage", "runtime directory may already exist or cannot be created");
    }
    /* Continue the sequence past whatever survived a restart, so the daemon's cursor (which it does
       not persist, but which may outlive a worker restart within one daemon lifetime) never sees the
       series go backwards and skip fresh samples. */
    char path[768], line[SW_STORAGE_LINE_MAX];
    snprintf(path, sizeof(path), "%s/snmp-watcher-samples.jsonl", storage->runtime_dir);
    FILE* file = fopen(path, "r");
    if (!file) return;
    while (fgets(line, sizeof(line), file)) {
        unsigned long seq = sw_storage_line_seq(line);
        if (seq >= storage->next_seq) storage->next_seq = seq + 1;
    }
    fclose(file);
}

void sw_storage_write_state(sw_storage_t* storage, const char* status, const sw_config_t* config, int running) {
    char path[768], time_text[64];
    pthread_mutex_lock(&storage->lock);
    snprintf(path, sizeof(path), "%s/snmp-watcher.state", storage->runtime_dir);
    sw_now_iso(time_text, sizeof(time_text));
    FILE* file = fopen(path, "w");
    if (!file) {
        sw_log_errno("error", "storage", "failed to write runtime state");
        pthread_mutex_unlock(&storage->lock);
        return;
    }
    /* Report the only control API endpoint. The worker cannot start without its Unix socket. */
    char api_endpoint[320];
    snprintf(api_endpoint, sizeof(api_endpoint), "unix:%s", config->api_socket_path);
    char escaped_api[384];
    sw_json_escape(api_endpoint, escaped_api, sizeof(escaped_api));
    fprintf(file, "{\"running\":%s,\"status\":\"%s\",\"updatedAt\":\"%s\",\"targets\":%d,\"oids\":%d,\"api\":\"%s\"}\n",
        running ? "true" : "false", status, time_text, config->target_count, config->oid_count, escaped_api);
    fclose(file);
    pthread_mutex_unlock(&storage->lock);
}

void sw_storage_append_sample(sw_storage_t* storage,
                              const char* source,
                              const char* host,
                              const char* device_id,
                              const char* device_name,
                              const char* profile_id,
                              const char* profile_name,
                              const char* item_id,
                              const char* metric,
                              const char* value,
                              const char* status,
                              const char* oid,
                              const char* raw_value,
                              const char* mapped_value,
                              const char* trap_type) {
    char path[768], time_text[64], escaped_value[SW_STORAGE_LINE_MAX], escaped_metric[512];
    char escaped_host[512], escaped_device_id[512], escaped_device_name[512];
    char escaped_profile_id[512], escaped_profile_name[512], escaped_item_id[512], escaped_source[128], escaped_status[128];
    char escaped_oid[512], escaped_raw_value[SW_STORAGE_LINE_MAX], escaped_mapped_value[SW_STORAGE_LINE_MAX], escaped_trap_type[256];
    snprintf(path, sizeof(path), "%s/snmp-watcher-samples.jsonl", storage->runtime_dir);
    pthread_mutex_lock(&storage->lock);
    sw_now_iso(time_text, sizeof(time_text));
    sw_json_escape(value, escaped_value, sizeof(escaped_value));
    sw_json_escape(metric, escaped_metric, sizeof(escaped_metric));
    sw_json_escape(source ? source : "unknown", escaped_source, sizeof(escaped_source));
    sw_json_escape(status ? status : "unknown", escaped_status, sizeof(escaped_status));
    sw_json_escape(host ? host : "", escaped_host, sizeof(escaped_host));
    sw_json_escape(device_id ? device_id : "", escaped_device_id, sizeof(escaped_device_id));
    sw_json_escape(device_name ? device_name : "", escaped_device_name, sizeof(escaped_device_name));
    sw_json_escape(profile_id ? profile_id : "", escaped_profile_id, sizeof(escaped_profile_id));
    sw_json_escape(profile_name ? profile_name : "", escaped_profile_name, sizeof(escaped_profile_name));
    sw_json_escape(item_id ? item_id : "", escaped_item_id, sizeof(escaped_item_id));
    sw_json_escape(oid ? oid : "", escaped_oid, sizeof(escaped_oid));
    sw_json_escape(raw_value ? raw_value : value, escaped_raw_value, sizeof(escaped_raw_value));
    sw_json_escape(mapped_value ? mapped_value : value, escaped_mapped_value, sizeof(escaped_mapped_value));
    sw_json_escape(trap_type ? trap_type : "", escaped_trap_type, sizeof(escaped_trap_type));
    FILE* file = fopen(path, "a");
    if (!file) {
        sw_log_errno("error", "storage", "failed to append sample");
        pthread_mutex_unlock(&storage->lock);
        return;
    }
    /* "seq" is the cursor the daemon pulls by; it must be the first field so a line can be filtered
       without parsing the whole object. Assigned under `lock`, so concurrent poller threads and the
       trap handler can never share a sequence number. */
    unsigned long seq = storage->next_seq++;
    fprintf(file, "{\"seq\":%lu,\"source\":\"%s\",\"device\":\"%s\",\"host\":\"%s\",\"deviceId\":\"%s\",\"deviceName\":\"%s\",\"profileId\":\"%s\",\"profileName\":\"%s\",\"itemId\":\"%s\",\"metric\":\"%s\",\"value\":\"%s\",\"status\":\"%s\",\"time\":\"%s\",\"raw\":{\"host\":\"%s\",\"deviceId\":\"%s\",\"deviceName\":\"%s\",\"profileId\":\"%s\",\"profileName\":\"%s\",\"itemId\":\"%s\",\"oid\":\"%s\",\"rawValue\":\"%s\",\"mappedValue\":\"%s\",\"trapType\":\"%s\"}}\n",
        seq,
        escaped_source,
        escaped_host,
        escaped_host,
        escaped_device_id,
        escaped_device_name,
        escaped_profile_id,
        escaped_profile_name,
        escaped_item_id,
        escaped_metric,
        escaped_value,
        escaped_status,
        time_text,
        escaped_host,
        escaped_device_id,
        escaped_device_name,
        escaped_profile_id,
        escaped_profile_name,
        escaped_item_id,
        escaped_oid,
        escaped_raw_value,
        escaped_mapped_value,
        escaped_trap_type);
    fclose(file);
    pthread_mutex_unlock(&storage->lock);
}

int sw_storage_latest_samples(sw_storage_t* storage, int limit, char* output, size_t output_size) {
    char path[768];
    snprintf(path, sizeof(path), "%s/snmp-watcher-samples.jsonl", storage->runtime_dir);
    pthread_mutex_lock(&storage->lock);
    FILE* file = fopen(path, "r");
    if (!file) {
        snprintf(output, output_size, "[]");
        pthread_mutex_unlock(&storage->lock);
        return 0;
    }
    if (limit <= 0) limit = 100;
    if (limit > SW_STORAGE_MAX_LATEST) limit = SW_STORAGE_MAX_LATEST;
    char (*lines)[SW_STORAGE_LINE_MAX] = calloc((size_t) limit, SW_STORAGE_LINE_MAX);
    if (!lines) {
        fclose(file);
        snprintf(output, output_size, "[]");
        pthread_mutex_unlock(&storage->lock);
        return 0;
    }
    int count = 0;
    char line[SW_STORAGE_LINE_MAX];
    while (fgets(line, sizeof(line), file)) {
        snprintf(lines[count % limit], SW_STORAGE_LINE_MAX, "%s", line);
        count++;
    }
    fclose(file);
    int available = count < limit ? count : limit;
    size_t pos = 0;
    output[pos++] = '[';
    for (int i = 0; i < available && pos + 4 < output_size; i++) {
        int index = (count >= limit) ? ((count + i) % limit) : i;
        char* sample = lines[index];
        sw_trim(sample);
        if (i > 0) output[pos++] = ',';
        size_t len = strlen(sample);
        if (pos + len + 2 >= output_size) break;
        memcpy(output + pos, sample, len);
        pos += len;
    }
    output[pos++] = ']';
    output[pos] = 0;
    free(lines);
    pthread_mutex_unlock(&storage->lock);
    return available;
}

/* Appends `text` to a growing heap buffer, doubling capacity as needed. Returns 0 on success; on
   allocation failure frees the buffer, sets it to NULL and returns -1 (so callers cannot leak or
   emit a half-built response). */
static int sw_storage_buffer_append(char** buffer, size_t* length, size_t* capacity, const char* text) {
    size_t text_length = strlen(text);
    size_t required = *length + text_length + 1;
    if (required > *capacity) {
        size_t next = *capacity ? *capacity : 8192;
        while (next < required) {
            if (next > (size_t) -1 / 2) {
                free(*buffer);
                *buffer = NULL;
                return -1;
            }
            next *= 2;
        }
        char* grown = realloc(*buffer, next);
        if (!grown) {
            free(*buffer);
            *buffer = NULL;
            return -1;
        }
        *buffer = grown;
        *capacity = next;
    }
    memcpy(*buffer + *length, text, text_length);
    *length += text_length;
    (*buffer)[*length] = 0;
    return 0;
}

char* sw_storage_samples_since(sw_storage_t* storage, unsigned long cursor, int limit) {
    if (limit <= 0) limit = 100;
    if (limit > SW_STORAGE_MAX_LATEST) limit = SW_STORAGE_MAX_LATEST;

    char* buffer = NULL;
    size_t length = 0, capacity = 0;
    if (sw_storage_buffer_append(&buffer, &length, &capacity, "{\"samples\":[") != 0) return NULL;

    char path[768];
    snprintf(path, sizeof(path), "%s/snmp-watcher-samples.jsonl", storage->runtime_dir);
    pthread_mutex_lock(&storage->lock);
    FILE* file = fopen(path, "r");
    unsigned long next_cursor = cursor;
    int included = 0;
    int has_more = 0;
    if (file) {
        char line[SW_STORAGE_LINE_MAX];
        while (fgets(line, sizeof(line), file)) {
            unsigned long seq = sw_storage_line_seq(line);
            /* Samples at or below the cursor were already delivered. Lines written by an older
               worker report seq 0 and are therefore treated as already-seen rather than replayed
               on every poll. */
            if (seq <= cursor) continue;
            if (included >= limit) {
                /* Stop at the page boundary and tell the caller to come back with nextCursor,
                   rather than truncating the JSON array mid-element. */
                has_more = 1;
                break;
            }
            sw_trim(line);
            if (line[0] == 0) continue;
            if ((included > 0 && sw_storage_buffer_append(&buffer, &length, &capacity, ",") != 0)
                || sw_storage_buffer_append(&buffer, &length, &capacity, line) != 0) {
                fclose(file);
                pthread_mutex_unlock(&storage->lock);
                return NULL;
            }
            if (seq > next_cursor) next_cursor = seq;
            included++;
        }
        fclose(file);
    }
    pthread_mutex_unlock(&storage->lock);

    char tail[128];
    snprintf(tail, sizeof(tail), "],\"nextCursor\":%lu,\"hasMore\":%s}",
        next_cursor, has_more ? "true" : "false");
    if (sw_storage_buffer_append(&buffer, &length, &capacity, tail) != 0) return NULL;
    return buffer;
}

/* Unlocked line-count helper. Callers must already hold storage->lock (trim holds it across
   count+rewrite so the count stays consistent with the file it then rewrites). */
static int sw_storage_count_samples_unlocked(sw_storage_t* storage) {
    char path[768], line[SW_STORAGE_LINE_MAX];
    int count = 0;
    snprintf(path, sizeof(path), "%s/snmp-watcher-samples.jsonl", storage->runtime_dir);
    FILE* file = fopen(path, "r");
    if (!file) return 0;
    while (fgets(line, sizeof(line), file)) count++;
    fclose(file);
    return count;
}

int sw_storage_count_samples(sw_storage_t* storage) {
    pthread_mutex_lock(&storage->lock);
    int count = sw_storage_count_samples_unlocked(storage);
    pthread_mutex_unlock(&storage->lock);
    return count;
}

void sw_storage_trim_samples(sw_storage_t* storage, int max_samples) {
    char path[768], temp_path[800], line[SW_STORAGE_LINE_MAX];
    int count;
    if (max_samples <= 0) return;
    pthread_mutex_lock(&storage->lock);
    count = sw_storage_count_samples_unlocked(storage);
    if (count <= max_samples) {
        pthread_mutex_unlock(&storage->lock);
        return;
    }
    snprintf(path, sizeof(path), "%s/snmp-watcher-samples.jsonl", storage->runtime_dir);
    snprintf(temp_path, sizeof(temp_path), "%s/snmp-watcher-samples.tmp", storage->runtime_dir);
    FILE* input = fopen(path, "r");
    if (!input) {
        pthread_mutex_unlock(&storage->lock);
        return;
    }
    FILE* output = fopen(temp_path, "w");
    if (!output) {
        fclose(input);
        pthread_mutex_unlock(&storage->lock);
        return;
    }
    int skip = count - max_samples;
    int index = 0;
    while (fgets(line, sizeof(line), input)) {
        if (index++ >= skip) fputs(line, output);
    }
    fclose(input);
    fclose(output);
    if (rename(temp_path, path) != 0) {
        remove(temp_path);
    }
    pthread_mutex_unlock(&storage->lock);
}
