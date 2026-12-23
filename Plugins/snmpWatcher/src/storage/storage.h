#ifndef SNMP_WATCHER_STORAGE_H
#define SNMP_WATCHER_STORAGE_H

#include "../config/config.h"
#include <pthread.h>
#include <stddef.h>

typedef struct {
    char runtime_dir[512];
    /* Serialises all sample-file operations (append/trim/latest/count) and the state-file write.
       Concurrent poller worker threads and the main-loop trap handler both write samples; without
       this lock their fprintf() streams would interleave and corrupt JSONL lines. Initialised in
       sw_storage_init and held for the duration of each file operation only. */
    pthread_mutex_t lock;
    /* Monotonic sequence stamped onto every appended sample ("seq" field), so the daemon can pull
       samples by cursor instead of asking for "the last N lines" and silently missing whatever was
       produced in between. Seeded in sw_storage_init from the highest seq already in the file, so
       a worker restart continues the series rather than replaying old numbers. Guarded by `lock`. */
    unsigned long next_seq;
} sw_storage_t;

void sw_storage_init(sw_storage_t* storage, const char* runtime_dir);
void sw_storage_write_state(sw_storage_t* storage, const char* status, const sw_config_t* config, int running);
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
                              const char* trap_type);
int sw_storage_latest_samples(sw_storage_t* storage, int limit, char* output, size_t output_size);
/* Returns samples whose "seq" is greater than `cursor`, at most `limit` of them, as a malloc'd JSON
   envelope: {"samples":[...],"nextCursor":N,"hasMore":bool}. The caller owns the buffer and must
   free() it; returns NULL only on allocation failure.

   This exists because sw_storage_latest_samples answers "the last N lines" into a fixed caller
   buffer and stops mid-array when that buffer fills — silently handing back truncated JSON while
   anything produced between two polls is simply missed. Here the buffer grows to fit whatever
   `limit` selects, and `hasMore` tells the caller to come back with `nextCursor` instead of
   guessing. Complexity: O(lines in the sample file). */
char* sw_storage_samples_since(sw_storage_t* storage, unsigned long cursor, int limit);
int sw_storage_count_samples(sw_storage_t* storage);
void sw_storage_trim_samples(sw_storage_t* storage, int max_samples);

#endif
