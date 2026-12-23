#ifndef SNMP_WATCHER_POLL_POOL_H
#define SNMP_WATCHER_POLL_POOL_H

#include <time.h>

#include "../config/config.h"
#include "../storage/storage.h"

/* Bounded pthread poller pool.
 *
 * Rationale: the legacy design polled every target serially and synchronously on the main select()
 * loop, so a single slow or timing-out target (SNMP timeout is timeout_ms x retries) stalled the
 * whole loop — dropping traps and freezing the control API for that whole window. This pool moves
 * per-target polling onto a fixed set of worker threads. The main thread only *submits* a cycle
 * (non-blocking) and later observes idleness (non-blocking), staying free to service traps and the
 * control socket the entire time.
 *
 * Concurrency contract:
 *  - The target array (config->targets) is read-only for the whole duration of a submitted cycle.
 *    The main loop MUST NOT reload config (which rewrites that array) while a cycle is in flight;
 *    it waits for sw_poll_pool_is_busy()==0 first. This keeps every worker's target pointer valid.
 *  - Each worker polls a distinct target via its own net-snmp single-session handle; there is no
 *    shared SNMP state between workers.
 *  - Sample writes go through sw_storage_*, which serialises file access with its own mutex.
 *  - Exactly one target is handed to at most one worker per cycle, so per-item next_due scheduling
 *    state is written by a single thread and never races.
 */

struct sw_poll_pool;
typedef struct sw_poll_pool sw_poll_pool_t;

/* Creates and starts a pool of `worker_count` threads (clamped to >=1). Returns NULL on failure. */
sw_poll_pool_t* sw_poll_pool_create(int worker_count);

/* Stops all workers, joins them, and frees the pool. Safe with NULL. */
void sw_poll_pool_destroy(sw_poll_pool_t* pool);

/* Submits a full polling cycle: fans every target in config out across the workers. Non-blocking —
 * returns immediately after enqueuing. `now` is the shared cycle timestamp; `force` bypasses
 * per-item next_due gating. Returns 0 on success, -1 if a cycle is already in flight (caller should
 * not submit again until sw_poll_pool_is_busy()==0). config/storage must outlive the cycle. */
int sw_poll_pool_submit(sw_poll_pool_t* pool, sw_config_t* config, sw_storage_t* storage, int force, time_t now);

/* Non-blocking: 1 while a submitted cycle still has unfinished work, 0 when idle. */
int sw_poll_pool_is_busy(sw_poll_pool_t* pool);

/* Blocks until the in-flight cycle (if any) completes. Used before a config reload or a forced
 * serial poll so target memory is not mutated / double-polled under the workers. */
void sw_poll_pool_wait_idle(sw_poll_pool_t* pool);

/* Number of samples produced by the most recently completed cycle (for status reporting). */
long sw_poll_pool_last_samples(sw_poll_pool_t* pool);

#endif
