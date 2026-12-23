#include "poll_pool.h"

#include <pthread.h>
#include <stdlib.h>

#include "../snmp/snmp_poll.h"
#include "../util/log.h"

struct sw_poll_pool {
    pthread_t threads[SNMP_WATCHER_MAX_POLL_WORKERS];
    int worker_count;

    pthread_mutex_t lock;
    pthread_cond_t work_available; /* signalled when a cycle is submitted */
    pthread_cond_t cycle_done;     /* signalled when the in-flight cycle finishes */

    int shutting_down;

    /* Cycle state, all protected by lock. */
    sw_config_t* config;
    sw_storage_t* storage;
    int force;
    time_t now;
    int target_count; /* targets in the current cycle (snapshot of config->target_count) */
    int next_index;   /* next target index a worker will claim */
    int active_workers;
    int busy; /* 1 while a submitted cycle still has unclaimed or in-progress work */
    long cycle_samples;      /* accumulated samples for the in-flight cycle */
    long last_cycle_samples; /* samples produced by the most recently completed cycle */
};

/* Predicate: is there an unclaimed target for a worker to pick up? Caller holds lock. */
static int sw_poll_has_claimable(const sw_poll_pool_t* pool) {
    return pool->busy && pool->next_index < pool->target_count;
}

static void* sw_poll_worker_main(void* arg) {
    sw_poll_pool_t* pool = (sw_poll_pool_t*) arg;
    for (;;) {
        pthread_mutex_lock(&pool->lock);
        while (!pool->shutting_down && !sw_poll_has_claimable(pool)) {
            pthread_cond_wait(&pool->work_available, &pool->lock);
        }
        if (pool->shutting_down) {
            pthread_mutex_unlock(&pool->lock);
            break;
        }
        int index = pool->next_index++;
        sw_config_t* config = pool->config;
        sw_storage_t* storage = pool->storage;
        int force = pool->force;
        time_t now = pool->now;
        pool->active_workers++;
        pthread_mutex_unlock(&pool->lock);

        /* The heavy, potentially-blocking work runs with NO pool lock held: distinct workers poll
           distinct targets concurrently, each on its own net-snmp session. */
        int produced = sw_snmp_poll_target_public(config, storage, &config->targets[index], force, now);

        pthread_mutex_lock(&pool->lock);
        pool->cycle_samples += produced;
        pool->active_workers--;
        /* The worker that drains the last claim AND is the last one still active finalises the
           cycle: trim once, publish the sample count, clear busy, wake wait_idle waiters. Exactly
           one worker satisfies this because only one decrement brings active_workers to 0 while all
           indices are already claimed. */
        if (pool->busy && pool->active_workers == 0 && pool->next_index >= pool->target_count) {
            sw_storage_trim_samples(storage, config->max_samples);
            pool->last_cycle_samples = pool->cycle_samples;
            pool->busy = 0;
            pthread_cond_broadcast(&pool->cycle_done);
        }
        pthread_mutex_unlock(&pool->lock);
    }
    return NULL;
}

sw_poll_pool_t* sw_poll_pool_create(int worker_count) {
    if (worker_count < 1) worker_count = 1;
    if (worker_count > SNMP_WATCHER_MAX_POLL_WORKERS) worker_count = SNMP_WATCHER_MAX_POLL_WORKERS;
    sw_poll_pool_t* pool = calloc(1, sizeof(*pool));
    if (!pool) return NULL;
    pthread_mutex_init(&pool->lock, NULL);
    pthread_cond_init(&pool->work_available, NULL);
    pthread_cond_init(&pool->cycle_done, NULL);
    pool->worker_count = 0;
    /* net-snmp global init must complete before any worker opens a session. */
    sw_snmp_init_global();
    for (int index = 0; index < worker_count; index++) {
        if (pthread_create(&pool->threads[index], NULL, sw_poll_worker_main, pool) != 0) {
            sw_log("error", "poll_pool", "failed to spawn poller worker thread");
            break;
        }
        pool->worker_count++;
    }
    if (pool->worker_count == 0) {
        sw_poll_pool_destroy(pool);
        return NULL;
    }
    return pool;
}

void sw_poll_pool_destroy(sw_poll_pool_t* pool) {
    if (!pool) return;
    pthread_mutex_lock(&pool->lock);
    pool->shutting_down = 1;
    pthread_cond_broadcast(&pool->work_available);
    pthread_mutex_unlock(&pool->lock);
    for (int index = 0; index < pool->worker_count; index++) {
        pthread_join(pool->threads[index], NULL);
    }
    pthread_mutex_destroy(&pool->lock);
    pthread_cond_destroy(&pool->work_available);
    pthread_cond_destroy(&pool->cycle_done);
    free(pool);
}

int sw_poll_pool_submit(sw_poll_pool_t* pool, sw_config_t* config, sw_storage_t* storage, int force, time_t now) {
    if (!pool || !config || !storage) return -1;
    pthread_mutex_lock(&pool->lock);
    if (pool->busy) {
        pthread_mutex_unlock(&pool->lock);
        return -1;
    }
    pool->config = config;
    pool->storage = storage;
    pool->force = force;
    pool->now = now;
    pool->target_count = config->target_count;
    pool->next_index = 0;
    pool->active_workers = 0;
    pool->cycle_samples = 0;
    /* With no targets there is nothing to fan out and no worker would ever finalise the cycle, so
       leave busy=0 and publish a zero-sample cycle immediately. */
    pool->busy = config->target_count > 0 ? 1 : 0;
    if (pool->busy) {
        pthread_cond_broadcast(&pool->work_available);
    } else {
        pool->last_cycle_samples = 0;
    }
    pthread_mutex_unlock(&pool->lock);
    return 0;
}

int sw_poll_pool_is_busy(sw_poll_pool_t* pool) {
    if (!pool) return 0;
    pthread_mutex_lock(&pool->lock);
    int busy = pool->busy;
    pthread_mutex_unlock(&pool->lock);
    return busy;
}

void sw_poll_pool_wait_idle(sw_poll_pool_t* pool) {
    if (!pool) return;
    pthread_mutex_lock(&pool->lock);
    while (pool->busy) {
        pthread_cond_wait(&pool->cycle_done, &pool->lock);
    }
    pthread_mutex_unlock(&pool->lock);
}

long sw_poll_pool_last_samples(sw_poll_pool_t* pool) {
    if (!pool) return 0;
    pthread_mutex_lock(&pool->lock);
    long samples = pool->last_cycle_samples;
    pthread_mutex_unlock(&pool->lock);
    return samples;
}
