#include "app.h"
#include "../http/http_server.h"
#include "../snmp/snmp_poll.h"
#include "../snmp/snmp_trap.h"
#include "../snapshot/snapshot_client.h"
#include "../util/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <time.h>
#include <unistd.h>

static int sw_app_lease_degraded_target_count(const sw_config_t* config) {
    int count = 0;
    for (int index = 0; index < config->target_count; index++) {
        if (config->targets[index].enabled && config->targets[index].lease_degraded) count++;
    }
    return count;
}

void sw_app_init(sw_app_t* app, const char* executor_socket_path, const char* runtime_dir) {
    memset(app, 0, sizeof(*app));
    snprintf(app->executor_socket_path, sizeof(app->executor_socket_path), "%s", executor_socket_path);
    snprintf(app->runtime_dir, sizeof(app->runtime_dir), "%s", runtime_dir);
    app->running = 1;
    sw_trap_reader_close(&app->trap_reader);
    app->http_fd = -1;
    snprintf(app->last_poll_status, sizeof(app->last_poll_status), "%s", "unknown");
    snprintf(app->last_poll_message, sizeof(app->last_poll_message), "%s", "not polled yet");
    sw_storage_init(&app->storage, app->runtime_dir);
}

int sw_app_load(sw_app_t* app) {
    /* 先在临时配置中完成解析，全部校验成功后再替换活动配置。sw_config_t 内嵌
       targets[64] x items[128]，约 16 MiB，超过常见线程栈，因此必须在堆上分配。 */
    sw_config_t* candidate = calloc(1, sizeof(*candidate));
    if (!candidate) {
        sw_log("error", "core", "failed to allocate configuration buffer");
        return -1;
    }
    char* plugin_text = NULL;
    char* oid_profiles_text = NULL;
    char snapshot_revision[65] = {0};
    size_t plugin_size = 0;
    size_t oid_profiles_size = 0;
    if (sw_snapshot_fetch(app->executor_socket_path, snapshot_revision, sizeof(snapshot_revision),
                          &plugin_text, &plugin_size,
                          &oid_profiles_text, &oid_profiles_size) != 0) {
        sw_log("error", "core", "executor worker snapshot unavailable; keeping previous configuration");
        free(candidate);
        return -1;
    }
    int loaded = sw_config_load_text(plugin_text, plugin_size, oid_profiles_text, oid_profiles_size, candidate);
    sw_snapshot_free(plugin_text, plugin_size);
    sw_snapshot_free(oid_profiles_text, oid_profiles_size);
    if (loaded != 0 || strcmp(candidate->desired_revision, snapshot_revision) != 0 ||
        strcmp(candidate->executor_socket_path, app->executor_socket_path) != 0 ||
        candidate->desired_revision[0] == 0) {
        sw_log("error", "core", "executor worker snapshot is invalid; keeping previous configuration");
        free(candidate);
        return -1;
    }

    int candidate_http_fd = -1;
    if (app->http_fd < 0) {
        candidate_http_fd = sw_http_open(candidate);
        if (candidate_http_fd < 0) {
            sw_log("error", "core", "candidate control socket unavailable; keeping previous configuration");
            free(candidate);
            return -1;
        }
    } else if (strcmp(candidate->api_socket_path, app->config.api_socket_path) != 0) {
        sw_log("error", "core", "control endpoint cannot change during reload");
        free(candidate);
        return -1;
    }

    sw_trap_reader_close(&app->trap_reader);
    app->config = *candidate;
    free(candidate);
    sw_oid_store_build(&app->oid_store, &app->config);
    sw_trap_reader_open(&app->trap_reader, &app->config);
    if (candidate_http_fd >= 0) app->http_fd = candidate_http_fd;
    sw_storage_write_state(&app->storage, "loaded", &app->config, app->running);
    return app->http_fd >= 0 ? 0 : -1;
}

void sw_app_request_stop(sw_app_t* app) {
    app->running = 0;
}

int sw_app_poll(sw_app_t* app, int force) {
    /* Forced/serial poll: the poll-now control endpoint and the serial-fallback main loop. In pool
       mode, first drain any in-flight cycle so the same targets are never polled concurrently from
       both the pool and this inline call (poll-now is a rare manual action; briefly blocking the
       control socket is acceptable), then poll inline to preserve the synchronous sample count. */
    if (app->poll_pool) {
        sw_poll_pool_wait_idle(app->poll_pool);
        app->cycle_in_flight = 0;
    }
    int samples = force
        ? sw_snmp_poll_force(&app->config, &app->storage)
        : sw_snmp_poll_once(&app->config, &app->storage);
    app->last_poll_epoch = (long) time(NULL);
    app->lease_degraded_targets = sw_app_lease_degraded_target_count(&app->config);
    snprintf(app->last_poll_status, sizeof(app->last_poll_status), "%s", app->lease_degraded_targets > 0 ? "degraded" : (samples >= 0 ? "ok" : "failed"));
    if (app->lease_degraded_targets > 0) {
        snprintf(app->last_poll_message, sizeof(app->last_poll_message), "credential lease unavailable for %d target(s)", app->lease_degraded_targets);
    } else {
        snprintf(app->last_poll_message, sizeof(app->last_poll_message), "sampled %d value(s)", samples < 0 ? 0 : samples);
    }
    sw_storage_write_state(&app->storage, app->last_poll_status, &app->config, app->running);
    return samples;
}

/* Publishes bookkeeping for a pool cycle once it transitions busy->idle. Runs on the main thread,
   so it never races the workers (which have already finalised and gone back to waiting). */
static void sw_app_finalize_cycle(sw_app_t* app) {
    long samples = sw_poll_pool_last_samples(app->poll_pool);
    app->last_poll_epoch = (long) time(NULL);
    app->lease_degraded_targets = sw_app_lease_degraded_target_count(&app->config);
    snprintf(app->last_poll_status, sizeof(app->last_poll_status), "%s", app->lease_degraded_targets > 0 ? "degraded" : "ok");
    if (app->lease_degraded_targets > 0) {
        snprintf(app->last_poll_message, sizeof(app->last_poll_message), "credential lease unavailable for %d target(s)", app->lease_degraded_targets);
    } else {
        snprintf(app->last_poll_message, sizeof(app->last_poll_message), "sampled %ld value(s)", samples);
    }
    sw_storage_write_state(&app->storage, app->last_poll_status, &app->config, app->running);
    app->cycle_in_flight = 0;
}

int sw_app_reload_now(sw_app_t* app) {
    /* reload 与轮询线程共享活动配置。轮询池繁忙时明确拒绝，而不是长时间阻塞控制请求：
       调用方可安全重试，且不会出现超时后无法判断候选是否已加载的状态。 */
    if (app->poll_pool && sw_poll_pool_is_busy(app->poll_pool)) {
        return 1;
    }
    if (app->poll_pool && app->cycle_in_flight) {
        sw_app_finalize_cycle(app);
    }
    sw_log("info", "core", "reloading configuration");
    if (sw_app_load(app) != 0) {
        sw_log("error", "core", "reload failed; continuing with previous configuration");
        sw_storage_write_state(&app->storage, "reload-failed", &app->config, app->running);
        return -1;
    }
    return 0;
}

int sw_app_probe(sw_app_t* app, const char* device_id, const char* oid, int timeout_ms,
                 char* value, size_t value_size, char* type, size_t type_size) {
    return sw_snmp_probe(&app->config, device_id, oid, timeout_ms,
                         value, value_size, type, type_size);
}

int sw_app_run(sw_app_t* app) {
    time_t next_poll = 0;

    /* Stand up the concurrent poller pool for the process lifetime. worker_count<=1 keeps the
       legacy serial path (poll_pool stays NULL). Failure to spawn also degrades to serial rather
       than aborting the worker. The pool survives config reloads (targets/items change, thread
       count does not); changing worker count requires a process restart. */
    if (app->config.poll_worker_count > 1) {
        app->poll_pool = sw_poll_pool_create(app->config.poll_worker_count);
        if (app->poll_pool) {
            sw_log("info", "core", "poller pool started (concurrent polling enabled)");
        } else {
            sw_log("warn", "core", "poller pool unavailable, falling back to serial polling");
        }
    } else {
        sw_log("info", "core", "serial polling (poll worker count <= 1)");
    }
    /* Ensure net-snmp global init even on the serial path (the pool path inits inside create). */
    if (!app->poll_pool) sw_snmp_init_global();

    sw_storage_write_state(&app->storage, "started", &app->config, 1);
    while (app->running) {
        /* A pool cycle just finished: publish its bookkeeping before anything else. */
        if (app->cycle_in_flight && app->poll_pool && !sw_poll_pool_is_busy(app->poll_pool)) {
            sw_app_finalize_cycle(app);
        }
        time_t now = time(NULL);
        if (app->config.polling_enabled && now >= next_poll) {
            if (app->poll_pool) {
                /* Non-blocking fan-out; the main loop stays free for traps and the control API. */
                if (!app->cycle_in_flight && sw_poll_pool_submit(app->poll_pool, &app->config, &app->storage, 0, now) == 0) {
                    app->cycle_in_flight = 1;
                }
            } else {
                sw_app_poll(app, 0);
            }
            next_poll = now + (app->config.interval_seconds > 0 ? app->config.interval_seconds : 60);
        }
        /* Ingest any trap lines appended by snmptrapd's receiver since the last tick. A regular
           file is always "readable" to select(), so the trap reader is polled here rather than
           via the fd set; the 1s select timeout below bounds trap latency. */
        sw_trap_reader_poll(&app->trap_reader, &app->config, &app->storage);
        fd_set readfds;
        FD_ZERO(&readfds);
        int max_fd = -1;
        if (app->http_fd >= 0) {
            FD_SET(app->http_fd, &readfds);
            if (app->http_fd > max_fd) max_fd = app->http_fd;
        }
        struct timeval timeout = {1, 0};
        int ready = (max_fd >= 0) ? select(max_fd + 1, &readfds, NULL, NULL, &timeout) : (select(0, NULL, NULL, NULL, &timeout), 0);
        if (ready > 0) {
            if (app->http_fd >= 0 && FD_ISSET(app->http_fd, &readfds)) sw_http_handle(app, app->http_fd);
        }
    }
    /* Drain and tear down the pool before closing sockets/state so no worker touches storage after
       we report "stopped". destroy joins all workers (they finish their current target first). */
    if (app->poll_pool) {
        sw_poll_pool_wait_idle(app->poll_pool);
        sw_poll_pool_destroy(app->poll_pool);
        app->poll_pool = NULL;
    }
    sw_trap_reader_close(&app->trap_reader);
    if (app->http_fd >= 0) sw_http_close(app->http_fd);
    sw_storage_write_state(&app->storage, "stopped", &app->config, 0);
    return 0;
}
