#ifndef SNMP_WATCHER_CORE_APP_H
#define SNMP_WATCHER_CORE_APP_H

#include "../config/config.h"
#include "../oid/oid_store.h"
#include "../poll/poll_pool.h"
#include "../snmp/snmp_trap.h"
#include "../storage/storage.h"
#include <signal.h>

typedef struct {
    /* 仅用于启动的执行面路径。load/reload 时从此 socket 将完整 worker 配置读入临时内存
       缓冲区，不在磁盘保留 YAML 快照。 */
    char executor_socket_path[256];
    char runtime_dir[512];
    volatile sig_atomic_t running;
    sw_config_t config;
    sw_storage_t storage;
    /* 内存 OID 库副本；每次加载配置时重建，提供 O(1) 名称查询。 */
    sw_oid_store_t oid_store;
    /* Trap 读取器消费 snmptrapd 写入的 JSONL 文件，替代旧 UDP trap_fd。 */
    sw_trap_reader_t trap_reader;
    int http_fd;
    long last_poll_epoch;
    char last_poll_status[32];
    char last_poll_message[256];
    /* 只在串行轮询或完整线程池周期结束后更新，避免控制 API 与轮询线程并发读取 target。 */
    int lease_degraded_targets;
    /* 并发轮询线程池；worker 数量不大于 1 时为 NULL 并由主循环串行执行。
       cycle_in_flight 标记已提交但尚未完成收尾的轮询周期。 */
    sw_poll_pool_t* poll_pool;
    int cycle_in_flight;
} sw_app_t;

void sw_app_init(sw_app_t* app, const char* executor_socket_path, const char* runtime_dir);
int sw_app_load(sw_app_t* app);
int sw_app_run(sw_app_t* app);
int sw_app_poll(sw_app_t* app, int force);
int sw_app_reload_now(sw_app_t* app);
int sw_app_probe(sw_app_t* app, const char* device_id, const char* oid, int timeout_ms,
                 char* value, size_t value_size, char* type, size_t type_size);
void sw_app_request_stop(sw_app_t* app);

#endif
