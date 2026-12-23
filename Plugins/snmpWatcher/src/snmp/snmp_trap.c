#include "snmp_trap.h"
#include "../util/log.h"
#include "../util/string_util.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Match a trap's source address to a configured, enabled target by host string. Returns NULL when
   no target owns the address; such traps are still stored (source recorded) but without device
   attribution, mirroring Zabbix fallback behaviour. */
static const sw_target_t* find_target_by_host(const sw_config_t* config, const char* host) {
    if (!config || !host || host[0] == 0) return NULL;
    for (int index = 0; index < config->target_count; index++) {
        const sw_target_t* target = &config->targets[index];
        if (!target->enabled || target->host[0] == 0) continue;
        if (strcmp(target->host, host) == 0) return target;
    }
    return NULL;
}

void sw_trap_reader_open(sw_trap_reader_t* reader, const sw_config_t* config) {
    if (!reader) return;
    memset(reader, 0, sizeof(*reader));
    if (!config || !config->trap_enabled || config->trap_file[0] == 0) {
        reader->enabled = 0;
        return;
    }
    snprintf(reader->file_path, sizeof(reader->file_path), "%s", config->trap_file);
    reader->enabled = 1;
    /* Start at end of any existing file so a restart does not replay historical traps. */
    struct stat st;
    reader->offset = (stat(reader->file_path, &st) == 0) ? st.st_size : 0;
    sw_log("info", "snmp_trap", "trap file reader started");
}

void sw_trap_reader_close(sw_trap_reader_t* reader) {
    if (!reader) return;
    reader->enabled = 0;
    reader->partial_len = 0;
}

/* Translate one complete JSONL trap line into a stored sample. `line` is NUL-terminated and does
   not include the newline. Returns 1 if a sample was stored, 0 otherwise (blank/garbage line). */
static int sw_trap_store_line(const char* line, const sw_config_t* config, sw_storage_t* storage) {
    if (!line || line[0] == 0) return 0;
    char source[128], trap_oid[512], metric[128];
    if (!sw_json_find_string(line, "source", source, sizeof(source)) || source[0] == 0) {
        /* No source field: not a well-formed receiver line, skip. */
        return 0;
    }
    sw_json_find_string(line, "trapOid", trap_oid, sizeof(trap_oid));
    if (trap_oid[0] == 0) snprintf(trap_oid, sizeof(trap_oid), "%s", "unknown");
    snprintf(metric, sizeof(metric), "%s", "trap");
    const sw_target_t* target = find_target_by_host(config, source);
    /* Store the whole receiver line as the raw value so downstream (preprocessing/RDaemon) can
       recover varbinds without this trapper needing to parse the nested array. */
    sw_storage_append_sample(storage,
        "trap",
        source,
        target ? target->device_id : "",
        target ? target->device_name : "",
        target ? target->profile_id : "",
        target ? target->profile_name : "",
        "",
        metric,       /* metric */
        trap_oid,     /* value = trap OID (human-facing summary) */
        "received",   /* status */
        trap_oid,     /* oid */
        line,         /* raw_value = full JSONL record */
        trap_oid,     /* mapped_value */
        trap_oid);    /* trap_type */
    return 1;
}

/* Split `chunk` (length n) into lines, prepending any buffered partial line from a prior read.
   Complete lines are stored; a trailing fragment without a newline is retained in reader->partial
   for the next call. An over-long line (no newline within SW_TRAP_LINE_MAX) is dropped with a
   warning and the overflow discarded until the next newline resynchronises the stream. */
static int sw_trap_consume_chunk(sw_trap_reader_t* reader, const char* chunk, size_t n,
                                 const sw_config_t* config, sw_storage_t* storage) {
    int stored = 0;
    for (size_t i = 0; i < n; i++) {
        char c = chunk[i];
        if (c == '\n') {
            reader->partial[reader->partial_len] = 0;
            stored += sw_trap_store_line(reader->partial, config, storage);
            reader->partial_len = 0;
        }
        else if (reader->partial_len + 1 < sizeof(reader->partial)) {
            reader->partial[reader->partial_len++] = c;
        }
        else {
            /* Line exceeds buffer: drop it, resync at next newline. */
            sw_log("warn", "snmp_trap", "trap line exceeds maximum length, dropped");
            reader->partial_len = 0;
            while (i < n && chunk[i] != '\n') i++;
        }
    }
    return stored;
}

int sw_trap_reader_poll(sw_trap_reader_t* reader, const sw_config_t* config, sw_storage_t* storage) {
    if (!reader || !reader->enabled || reader->file_path[0] == 0) return 0;
    struct stat st;
    if (stat(reader->file_path, &st) != 0) return 0; /* file not created yet */
    if (st.st_size < reader->offset) {
        /* Truncated or rotated: restart from the beginning, discard any partial. */
        reader->offset = 0;
        reader->partial_len = 0;
    }
    if (st.st_size == reader->offset) return 0; /* nothing new */
    FILE* fp = fopen(reader->file_path, "rb");
    if (!fp) {
        sw_log_errno("error", "snmp_trap", "failed to open trap file");
        return 0;
    }
    if (fseeko(fp, reader->offset, SEEK_SET) != 0) {
        fclose(fp);
        return 0;
    }
    int stored = 0;
    char buffer[4096];
    size_t bytes;
    while ((bytes = fread(buffer, 1, sizeof(buffer), fp)) > 0) {
        stored += sw_trap_consume_chunk(reader, buffer, bytes, config, storage);
        reader->offset += (off_t) bytes;
    }
    fclose(fp);
    if (stored > 0) sw_storage_trim_samples(storage, config->max_samples);
    return stored;
}
