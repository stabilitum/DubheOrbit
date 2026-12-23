#ifndef SNMP_WATCHER_CONFIG_H
#define SNMP_WATCHER_CONFIG_H

#include <stdbool.h>
#include <stddef.h>

#define SNMP_WATCHER_MAX_OIDS 128
#define SNMP_WATCHER_MAX_TARGETS 64
#define SNMP_WATCHER_MAX_ITEMS 128
#define SNMP_WATCHER_TEXT 256
/* Upper bound on concurrent poller worker threads (see poll_worker_count). Bounds thread/stack
   footprint and keeps the fan-out sane relative to SNMP_WATCHER_MAX_TARGETS. */
#define SNMP_WATCHER_MAX_POLL_WORKERS 32
#define SNMP_WATCHER_DEFAULT_POLL_WORKERS 4

typedef struct {
    char name[128];
    char oid[256];
    char mode[16];
    char value_type[32];
    char preprocessing[128];
    char value_map_json[512];
} sw_oid_t;

typedef struct {
    bool enabled;
    char item_id[SNMP_WATCHER_TEXT];
    char name[SNMP_WATCHER_TEXT];
    char key[SNMP_WATCHER_TEXT];
    char snmp_oid[512];
    char value_type[32];
    int delay_seconds;
    int timeout_ms;
    char preprocessing[128];
    char value_map_json[512];
    long next_due_epoch;
} sw_item_t;

typedef struct {
    bool enabled;
    char device_id[SNMP_WATCHER_TEXT];
    char device_name[SNMP_WATCHER_TEXT];
    char profile_id[SNMP_WATCHER_TEXT];
    char profile_name[SNMP_WATCHER_TEXT];
    char host[SNMP_WATCHER_TEXT];
    int port;
    char community[SNMP_WATCHER_TEXT];
    char version[32];
    char security_level[32];
    char security_name[SNMP_WATCHER_TEXT];
    char auth_protocol[64];
    char auth_passphrase[SNMP_WATCHER_TEXT];
    char priv_protocol[64];
    char priv_passphrase[SNMP_WATCHER_TEXT];
    char context_name[SNMP_WATCHER_TEXT];
    /* Opaque short-lived authorization handle. It is validated over the executor Unix socket
       before every target poll; the worker never derives or extends it. */
    char credential_lease_id[64];
    bool lease_degraded;
    bool bulk_enabled;
    int bulk_max_repetitions;
    /* 目标级采集参数（台账 FIX-19）。0 表示"未设置"，调度时回落到全局
       `sw_config_t` 的 interval_seconds / timeout_ms / retries。
       这三个键由 RDaemon 的 worker 快照下发（`RDaemon/src/service/snmp.rs` 的
       `worker_snapshot`），可选范围为前端的设备监控界面所暴露的设置项。
       为什么必须消费：此前目标字段白名单不含这三个键，管理员在界面上设置的值
       **解析阶段即被丢弃**，界面承诺与实际采集行为不符。 */
    int poll_interval_seconds;
    int timeout_ms;
    int retry_count;
    sw_item_t items[SNMP_WATCHER_MAX_ITEMS];
    int item_count;
} sw_target_t;

typedef struct {
    bool polling_enabled;
    int interval_seconds;
    int timeout_ms;
    int retries;
    /* Number of concurrent poller worker threads. When <= 1 the worker polls targets serially on
       the main loop (legacy behaviour). When > 1, a bounded pthread pool polls targets in parallel
       so a single slow/timing-out target no longer stalls trap reception or the control API.
       Populated from polling.workers in plugin.yml; clamped to [1, SNMP_WATCHER_MAX_POLL_WORKERS]. */
    int poll_worker_count;
    bool trap_enabled;
    /* Path to the trap JSONL file that scripts/trap-receiver.py appends to and this worker reads.
       Must match the SNMP_WATCHER_TRAP_FILE env value handed to snmptrapd's traphandle. */
    char trap_file[512];
    int max_samples;
    /* Unix domain socket path for the local control API. An empty path is invalid; the worker
       never exposes a TCP control endpoint. */
    char api_socket_path[256];
    /* SNMP execution-plane socket used only for fail-closed CredentialLease validation. */
    char executor_socket_path[256];
    /* 控制 API 的允许调用方 UID（RDaemon）。控制 socket 以 0660 + 专用组作为第一道边界，
       本字段提供**每请求**的第二道边界：只有该 UID 可触发 reload / poll-now，并读取
       samples 与 status（`/probe` 另由执行面 UID 校验，见 http_server.c）。
       取值来自 `SNMP_WATCHER_CONTROL_UID`；未设置或非法时回退到 worker 自身 euid，
       即**退化为「仅同 UID 可调用」而非放行**（secure by default）。
       `/health` 不在校验范围内，以保持 systemd 与部署探针可用。 */
    unsigned long control_uid;
    /* true 表示 control_uid 来自环境变量；false 表示由 euid 回退推导。 */
    bool control_uid_from_env;
    /* Immutable configuration snapshot revision requested by the control plane. It is parsed into
       a scratch config and becomes active only after sw_app_load has rebuilt every dependent
       runtime structure, so pollers never observe a partially applied configuration. */
    char desired_revision[64];
    sw_oid_t oids[SNMP_WATCHER_MAX_OIDS];
    int oid_count;
    /* 执行面快照携带的 OID 库内容版本（etag）。通过控制 API 报告，使 RDaemon 能检测主库
       与 worker 已加载快照之间的漂移。 */
    char oid_version[64];
    sw_target_t targets[SNMP_WATCHER_MAX_TARGETS];
    int target_count;
} sw_config_t;

void sw_config_defaults(sw_config_t* config);
/* 加载已从 SNMP executor 收到的一份不可变 worker 快照。缓冲区仍由调用方持有；本函数既不
   写入磁盘，也不在返回后保留引用。 */
int sw_config_load_text(const char* plugin_text, size_t plugin_size,
                        const char* oid_profiles_text, size_t oid_profiles_size,
                        sw_config_t* config);

#endif
