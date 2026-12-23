#ifndef SNMP_WATCHER_SNMP_POLL_H
#define SNMP_WATCHER_SNMP_POLL_H

#include <time.h>

#include "../config/config.h"
#include "../storage/storage.h"

enum {
    SW_SNMP_PROBE_OK = 0,
    SW_SNMP_PROBE_TARGET_NOT_FOUND = -1,
    SW_SNMP_PROBE_OID_NOT_ALLOWED = -2,
    SW_SNMP_PROBE_LEASE_UNAVAILABLE = -3,
    SW_SNMP_PROBE_TIMEOUT = -4,
    SW_SNMP_PROBE_UNREACHABLE = -5,
    SW_SNMP_PROBE_NOT_SUPPORTED = -6
};

/* Serial polling entry points (main-loop / poll-now path and the worker-count<=1 fallback). */
int sw_snmp_poll_once(sw_config_t* config, sw_storage_t* storage);
int sw_snmp_poll_force(sw_config_t* config, sw_storage_t* storage);

/* Idempotent, thread-safe one-time net-snmp library initialisation (pthread_once). MUST be called
   once from the main thread before any poller worker thread runs, because init_snmp/netsnmp_init_mib
   mutate net-snmp global state and are not safe to race. Safe to call repeatedly. */
void sw_snmp_init_global(void);

/* Polls a single target and appends its samples to storage. This is the concurrency unit used by
   the poller pool: each call opens its own net-snmp single-session handle (snmp_sess_*), so distinct
   targets can be polled from distinct threads with no shared SNMP state. Storage appends are
   serialised inside sw_storage_* by its own lock. `now` is the cycle timestamp (shared across the
   whole cycle so per-item next_due scheduling stays consistent); `force` ignores next_due gating.
   Returns the number of samples produced for the target. */
int sw_snmp_poll_target_public(sw_config_t* config, sw_storage_t* storage, sw_target_t* target, int force, time_t now);

/* 对活动内存快照中已启用的目标和 OID 执行一次 GET。调用方不提供主机或凭据材料；
   打开会话前重新校验租约，且 WALK 表达式始终不可用。 */
int sw_snmp_probe(sw_config_t* config, const char* device_id, const char* requested_oid,
                  int timeout_ms, char* value, size_t value_size, char* type, size_t type_size);

#endif
