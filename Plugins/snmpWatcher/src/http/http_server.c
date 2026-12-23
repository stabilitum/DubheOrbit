#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "http_server.h"
#include "../snmp/snmp_poll.h"
#include "../util/log.h"
#include "../util/string_util.h"
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* Opens the local control API listener. The worker has exactly one control transport: an AF_UNIX
   stream socket shared with RDaemon through the fixed IPC group. */
static int sw_http_open_unix(const char* socket_path) {
    struct sockaddr_un address;
    if (strlen(socket_path) >= sizeof(address.sun_path)) {
        sw_log("error", "http", "unix socket path is too long");
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        sw_log_errno("error", "http", "failed to create unix socket");
        return -1;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", socket_path);
    /* Remove any stale socket file from a previous run before binding. */
    unlink(socket_path);
    if (bind(fd, (struct sockaddr*) &address, sizeof(address)) != 0 || listen(fd, 16) != 0) {
        sw_log_errno("error", "http", "failed to bind/listen unix socket");
        close(fd);
        return -1;
    }
    /* RDaemon and the worker use separate UIDs. The fixed IPC group is the transport-level
       allowlist; application handlers still reject unknown actions and malformed requests. */
    if (chmod(socket_path, 0660) != 0) {
        sw_log_errno("error", "http", "failed to set unix socket permissions");
        unlink(socket_path);
        close(fd);
        return -1;
    }
    struct group* ipc_group = getgrnam("adms-rdaemon-snmp");
    if (!ipc_group || chown(socket_path, (uid_t)-1, ipc_group->gr_gid) != 0) {
        sw_log_errno("error", "http", "failed to set unix socket IPC group");
        unlink(socket_path);
        close(fd);
        return -1;
    }
    sw_log("info", "http", "control api started on unix socket");
    return fd;
}

int sw_http_open(const sw_config_t* config) {
    if (config->api_socket_path[0] == 0) {
        sw_log("error", "http", "worker control socket path is required");
        return -1;
    }
    return sw_http_open_unix(config->api_socket_path);
}

void sw_http_close(int fd) {
    if (fd >= 0) close(fd);
}

static int query_limit(const char* request, int fallback) {
    const char* marker = strstr(request, "limit=");
    if (!marker) return fallback;
    return atoi(marker + 6);
}

/* Reads the `cursor=` query parameter (highest sample sequence the caller already ingested).
   Absent or unparsable means "start from the beginning", which only costs a re-read: the daemon's
   (item_id, checked_at) unique key collapses anything it has already stored. */
static unsigned long query_cursor(const char* request, unsigned long fallback) {
    const char* marker = strstr(request, "cursor=");
    if (!marker) return fallback;
    return strtoul(marker + 7, NULL, 10);
}

static int enabled_target_count(const sw_config_t* config) {
    int count = 0;
    for (int index = 0; index < config->target_count; index++) {
        if (config->targets[index].enabled && config->targets[index].host[0] != 0) {
            count++;
        }
    }
    return count;
}

static int enabled_item_count(const sw_config_t* config) {
    int count = 0;
    for (int target_index = 0; target_index < config->target_count; target_index++) {
        const sw_target_t* target = &config->targets[target_index];
        if (!target->enabled || target->host[0] == 0) continue;
        for (int item_index = 0; item_index < target->item_count; item_index++) {
            if (target->items[item_index].enabled && target->items[item_index].snmp_oid[0] != 0) count++;
        }
    }
    return count;
}

static const char* primary_host(const sw_config_t* config) {
    for (int index = 0; index < config->target_count; index++) {
        if (config->targets[index].enabled && config->targets[index].host[0] != 0) {
            return config->targets[index].host;
        }
    }
    return "";
}

static void write_response(int client, const char* status, const char* body) {
    char header[256];
    int header_size = snprintf(header, sizeof(header), "HTTP/1.1 %s\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n", status, strlen(body));
    if (header_size > 0) write(client, header, (size_t) header_size < sizeof(header) ? (size_t) header_size : sizeof(header));
    write(client, body, strlen(body));
}

/* 读取 SO_PEERCRED 的调用方 UID。失败返回 -1，调用方必须 fail-closed。 */
static int peer_uid(int client) {
    struct ucred credential;
    socklen_t size = sizeof(credential);
    if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &credential, &size) != 0
        || size != sizeof(credential)) {
        return -1;
    }
    return (int) credential.uid;
}

/* 执行面专用边界：仅允许与 worker 自身同 UID（即 SNMP 执行面）调用。
   用于 `/probe?` —— 该端点会以调用方指定的目标发起真实 SNMP 探测。 */
static int probe_caller_is_executor(int client) {
    int uid = peer_uid(client);
    return uid >= 0 && (unsigned long) uid == (unsigned long) geteuid();
}

/* 控制面边界：仅允许配置的调用方 UID 调用。
   `config->control_uid` 来自 `SNMP_WATCHER_CONTROL_UID`，未配置时回退到 euid，
   因此未显式配置时本检查退化为"仅同 UID 可调用"，绝不会放行任意调用方。

   为什么不复用 `probe_caller_is_executor`：RDaemon 以独立的 `adms-rdaemon` 用户运行，
   而 worker 的 euid 是 `adms-snmp`；套用同 UID 比较会**打断生产调用路径**。 */
static int control_caller_is_allowed(const sw_config_t* config, int client) {
    int uid = peer_uid(client);
    return uid >= 0 && (unsigned long) uid == config->control_uid;
}

/* 读取端点的调用方边界：控制面与执行面都可读（status/samples 供 RDaemon 采集，
   `/probe` 路径下执行面也可能读取状态），但组内其他进程一律拒绝。 */
static int read_caller_is_allowed(const sw_config_t* config, int client) {
    return control_caller_is_allowed(config, client) || probe_caller_is_executor(client);
}

static int parse_probe_request(const char* request, char* device_id, size_t device_id_size,
                               char* oid, size_t oid_size, int* timeout_ms) {
    char parsed_device[256];
    char parsed_oid[512];
    int parsed_timeout = 0;
    int consumed = 0;
    int fields = sscanf(request,
        "POST /probe?device_id=%255[A-Za-z0-9_.:-]&oid=%511[0-9.]&timeout_ms=%d HTTP/1.1%n",
        parsed_device, parsed_oid, &parsed_timeout, &consumed);
    if (fields != 3 || consumed <= 0 || request[consumed] != '\r' || request[consumed + 1] != '\n'
        || strlen(parsed_device) > 64 || strlen(parsed_device) + 1 > device_id_size
        || strlen(parsed_oid) > 510 || strlen(parsed_oid) + 1 > oid_size
        || parsed_timeout < 100 || parsed_timeout > 5000) {
        return -1;
    }
    snprintf(device_id, device_id_size, "%s", parsed_device);
    snprintf(oid, oid_size, "%s", parsed_oid);
    *timeout_ms = parsed_timeout;
    return 0;
}

static void handle_probe(sw_app_t* app, int client, const char* request) {
    char device_id[65];
    char oid[512];
    char value[1024];
    char type[64];
    int timeout_ms = 0;
    if (!probe_caller_is_executor(client)) {
        write_response(client, "403 Forbidden", "{\"error\":\"forbidden\"}");
        return;
    }
    if (parse_probe_request(request, device_id, sizeof(device_id), oid, sizeof(oid), &timeout_ms) != 0) {
        write_response(client, "400 Bad Request", "{\"error\":\"invalid_probe\"}");
        return;
    }
    int result = sw_app_probe(app, device_id, oid, timeout_ms,
                              value, sizeof(value), type, sizeof(type));
    if (result == SW_SNMP_PROBE_LEASE_UNAVAILABLE) {
        write_response(client, "409 Conflict", "{\"error\":\"lease_not_active\"}");
        return;
    }
    if (result == SW_SNMP_PROBE_TARGET_NOT_FOUND || result == SW_SNMP_PROBE_OID_NOT_ALLOWED) {
        write_response(client, "403 Forbidden", "{\"error\":\"probe_not_allowed\"}");
        return;
    }
    const char* status = result == SW_SNMP_PROBE_OK ? "ok"
        : result == SW_SNMP_PROBE_TIMEOUT ? "timeout"
        : result == SW_SNMP_PROBE_NOT_SUPPORTED ? "not_supported"
        : "unreachable";
    char escaped_oid[1024];
    char escaped_value[6144];
    char escaped_type[128];
    char body[7680];
    sw_json_escape(oid, escaped_oid, sizeof(escaped_oid));
    sw_json_escape(result == SW_SNMP_PROBE_OK ? value : "", escaped_value, sizeof(escaped_value));
    sw_json_escape(result == SW_SNMP_PROBE_OK ? type : "", escaped_type, sizeof(escaped_type));
    snprintf(body, sizeof(body),
        "{\"ok\":true,\"status\":\"%s\",\"oid\":\"%s\",\"value\":\"%s\",\"type\":\"%s\"}",
        status, escaped_oid, escaped_value, escaped_type);
    write_response(client, "200 OK", body);
}

void sw_http_handle(sw_app_t* app, int fd) {
    int client = accept(fd, NULL, NULL);
    if (client < 0) return;
    char request[2048];
    ssize_t size = read(client, request, sizeof(request) - 1);
    if (size <= 0) {
        close(client);
        return;
    }
    request[size] = 0;
    if (strncmp(request, "POST /reload", 12) == 0) {
        if (!control_caller_is_allowed(&app->config, client)) {
            write_response(client, "403 Forbidden", "{\"error\":\"forbidden\"}");
            close(client);
            return;
        }
        int reload_result = sw_app_reload_now(app);
        if (reload_result == 0) {
            char revision[128];
            char body[192];
            sw_json_escape(app->config.desired_revision, revision, sizeof(revision));
            snprintf(body, sizeof(body),
                "{\"reloaded\":true,\"desiredRevision\":\"%s\"}", revision);
            write_response(client, "200 OK", body);
        } else if (reload_result > 0) {
            write_response(client, "409 Conflict", "{\"error\":\"reload_busy\"}");
        } else {
            write_response(client, "500 Internal Server Error", "{\"error\":\"reload_failed\"}");
        }
    }
    else if (strncmp(request, "POST /probe?", 12) == 0) {
        handle_probe(app, client, request);
    }
    else if (strncmp(request, "POST /poll-now", 14) == 0) {
        if (!control_caller_is_allowed(&app->config, client)) {
            write_response(client, "403 Forbidden", "{\"error\":\"forbidden\"}");
            close(client);
            return;
        }
        char body[256];
        int samples = sw_app_poll(app, 1);
        snprintf(body, sizeof(body), "{\"polled\":true,\"samples\":%d}", samples);
        write_response(client, "200 OK", body);
    }
    else if (strncmp(request, "GET /samples/since", 18) == 0) {
        if (!read_caller_is_allowed(&app->config, client)) {
            write_response(client, "403 Forbidden", "{\"error\":\"forbidden\"}");
            close(client);
            return;
        }
        /* Cursor-paged ingestion endpoint. The response is heap-allocated and grows to fit the page,
           so it never truncates mid-array the way the fixed 256 KiB /samples/latest buffer does
           (which could hold only ~32 worst-case lines while one poll cycle can produce thousands). */
        char* body = sw_storage_samples_since(&app->storage,
            query_cursor(request, 0), query_limit(request, 100));
        if (body) {
            write_response(client, "200 OK", body);
            free(body);
        } else {
            write_response(client, "500 Internal Server Error", "{\"error\":\"out_of_memory\"}");
        }
    }
    else if (strncmp(request, "GET /samples/latest", 19) == 0) {
        if (!read_caller_is_allowed(&app->config, client)) {
            write_response(client, "403 Forbidden", "{\"error\":\"forbidden\"}");
            close(client);
            return;
        }
        char body[262144];
        sw_storage_latest_samples(&app->storage, query_limit(request, 100), body, sizeof(body));
        write_response(client, "200 OK", body);
    }
    else if (strncmp(request, "GET /status", 11) == 0) {
        if (!read_caller_is_allowed(&app->config, client)) {
            write_response(client, "403 Forbidden", "{\"error\":\"forbidden\"}");
            close(client);
            return;
        }
        char body[1536], last_poll_at[64] = "";
        if (app->last_poll_epoch > 0) {
            time_t value = (time_t) app->last_poll_epoch;
            struct tm tm_value;
            gmtime_r(&value, &tm_value);
            strftime(last_poll_at, sizeof(last_poll_at), "%Y-%m-%dT%H:%M:%SZ", &tm_value);
        }
        char escaped_version[128];
        sw_json_escape(app->oid_store.version, escaped_version, sizeof(escaped_version));
        char escaped_revision[128];
        sw_json_escape(app->config.desired_revision, escaped_revision, sizeof(escaped_revision));
        snprintf(body, sizeof(body), "{\"running\":true,\"targets\":%d,\"items\":%d,\"oids\":%d,\"oidVersion\":\"%s\",\"desiredRevision\":\"%s\",\"activeRevision\":\"%s\",\"leaseDegradedTargets\":%d,\"samples\":%d,\"primaryHost\":\"%s\",\"lastPollAt\":\"%s\",\"lastPollStatus\":\"%s\",\"message\":\"%s\"}",
            enabled_target_count(&app->config),
            enabled_item_count(&app->config),
            app->config.oid_count,
            escaped_version,
            escaped_revision,
            escaped_revision,
            app->lease_degraded_targets,
            sw_storage_count_samples(&app->storage),
            primary_host(&app->config),
            last_poll_at,
            app->last_poll_status,
            app->last_poll_message);
        write_response(client, "200 OK", body);
    }
    else if (strncmp(request, "GET /health", 11) == 0) {
        write_response(client, "200 OK", "{\"ok\":true}");
    }
    else {
        write_response(client, "404 Not Found", "{\"error\":\"not_found\"}");
    }
    close(client);
}
