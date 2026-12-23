#define _GNU_SOURCE
#include "config.h"
#include "../util/string_util.h"
#include "../util/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void sw_copy_text(char* destination, size_t destination_size, const char* source) {
    if (!destination || destination_size == 0) return;
    if (!source) source = "";
    size_t length = strlen(source);
    if (length >= destination_size) length = destination_size - 1;
    memcpy(destination, source, length);
    destination[length] = 0;
}

static void sw_init_target(sw_target_t* target) {
    memset(target, 0, sizeof(*target));
    target->enabled = true;
    target->port = 161;
    /* 目标级重试次数用 -1 表示"未设置"（回落全局）。0 是**合法且有意义的**值
       （不重试），不能用 0 当哨兵，否则管理员显式设为 0 会被静默忽略（FIX-19）。 */
    target->retry_count = -1;
    sw_copy_text(target->version, sizeof(target->version), "v2c");
    sw_copy_text(target->security_level, sizeof(target->security_level), "noAuthNoPriv");
    target->bulk_enabled = true;
    target->bulk_max_repetitions = 10;
}

static void sw_init_item(sw_item_t* item) {
    memset(item, 0, sizeof(*item));
    item->enabled = true;
    item->delay_seconds = 60;
    item->timeout_ms = 3000;
    sw_copy_text(item->value_type, sizeof(item->value_type), "text");
}

static void sw_assign_target_field(sw_target_t* target, const char* field, const char* value) {
    if (!strcmp(field, "enabled")) target->enabled = sw_parse_bool(value, true);
    else if (!strcmp(field, "deviceId")) sw_copy_text(target->device_id, sizeof(target->device_id), value);
    else if (!strcmp(field, "deviceName")) sw_copy_text(target->device_name, sizeof(target->device_name), value);
    else if (!strcmp(field, "profileId")) sw_copy_text(target->profile_id, sizeof(target->profile_id), value);
    else if (!strcmp(field, "profileName")) sw_copy_text(target->profile_name, sizeof(target->profile_name), value);
    else if (!strcmp(field, "host")) sw_copy_text(target->host, sizeof(target->host), value);
    else if (!strcmp(field, "port")) target->port = sw_parse_int(value, 161);
    else if (!strcmp(field, "community")) sw_copy_text(target->community, sizeof(target->community), value);
    else if (!strcmp(field, "version")) sw_copy_text(target->version, sizeof(target->version), value);
    else if (!strcmp(field, "securityLevel")) sw_copy_text(target->security_level, sizeof(target->security_level), value);
    else if (!strcmp(field, "securityName")) sw_copy_text(target->security_name, sizeof(target->security_name), value);
    else if (!strcmp(field, "authProtocol")) sw_copy_text(target->auth_protocol, sizeof(target->auth_protocol), value);
    else if (!strcmp(field, "authPassphrase")) sw_copy_text(target->auth_passphrase, sizeof(target->auth_passphrase), value);
    else if (!strcmp(field, "privProtocol")) sw_copy_text(target->priv_protocol, sizeof(target->priv_protocol), value);
    else if (!strcmp(field, "privPassphrase")) sw_copy_text(target->priv_passphrase, sizeof(target->priv_passphrase), value);
    else if (!strcmp(field, "contextName")) sw_copy_text(target->context_name, sizeof(target->context_name), value);
    else if (!strcmp(field, "credentialLeaseId")) sw_copy_text(target->credential_lease_id, sizeof(target->credential_lease_id), value);
    else if (!strcmp(field, "bulkEnabled")) target->bulk_enabled = sw_parse_bool(value, true);
    else if (!strcmp(field, "maxRepetitions")) target->bulk_max_repetitions = sw_parse_int(value, 10);
    /* 目标级采集参数（FIX-19）。越界或非正值一律保持 0（=未设置），
       由调度层回落到全局配置；这样坏数据不会把采集带进非法状态。
       合法区间与 SNMP executor 的权威校验一致
       （`Plugins/snmpWatcher/src/authority.rs`：interval 5..86400、retry 0..10）。 */
    else if (!strcmp(field, "pollIntervalSeconds")) {
        int parsed = sw_parse_int(value, 0);
        target->poll_interval_seconds = (parsed >= 5 && parsed <= 86400) ? parsed : 0;
    }
    else if (!strcmp(field, "timeoutMs")) {
        int parsed = sw_parse_int(value, 0);
        target->timeout_ms = (parsed >= 100 && parsed <= 60000) ? parsed : 0;
    }
    else if (!strcmp(field, "retryCount")) {
        int parsed = sw_parse_int(value, -1);
        /* 越界保持 -1（未设置）；0 合法（不重试）。 */
        target->retry_count = (parsed >= 0 && parsed <= 10) ? parsed : -1;
    }
}

static void sw_assign_item_field(sw_item_t* item, const char* field, const char* value) {
    if (!strcmp(field, "enabled")) item->enabled = sw_parse_bool(value, true);
    else if (!strcmp(field, "itemId")) sw_copy_text(item->item_id, sizeof(item->item_id), value);
    else if (!strcmp(field, "name")) sw_copy_text(item->name, sizeof(item->name), value);
    else if (!strcmp(field, "key")) sw_copy_text(item->key, sizeof(item->key), value);
    else if (!strcmp(field, "snmpOid")) sw_copy_text(item->snmp_oid, sizeof(item->snmp_oid), value);
    else if (!strcmp(field, "valueType")) sw_copy_text(item->value_type, sizeof(item->value_type), value);
    else if (!strcmp(field, "delaySeconds")) item->delay_seconds = sw_parse_int(value, 60);
    else if (!strcmp(field, "timeoutMs")) item->timeout_ms = sw_parse_int(value, 3000);
    else if (!strcmp(field, "preprocessing")) sw_copy_text(item->preprocessing, sizeof(item->preprocessing), value);
    else if (!strcmp(field, "valueMapJson")) sw_copy_text(item->value_map_json, sizeof(item->value_map_json), value);
}

void sw_config_defaults(sw_config_t* c) {
    memset(c, 0, sizeof(*c));
    c->polling_enabled = true;
    c->interval_seconds = 60;
    c->timeout_ms = 3000;
    c->retries = 2;
    c->poll_worker_count = SNMP_WATCHER_DEFAULT_POLL_WORKERS;
    c->trap_enabled = true;
    sw_copy_text(c->trap_file, sizeof(c->trap_file),
                 sw_env_or("SNMP_WATCHER_TRAP_FILE", "/var/lib/devicemanage/snmp-watcher/traps.jsonl"));
    c->max_samples = 5000;
    sw_copy_text(c->api_socket_path, sizeof(c->api_socket_path), sw_env_or("SNMP_WATCHER_API_SOCKET", ""));
    sw_copy_text(c->executor_socket_path, sizeof(c->executor_socket_path),
                 sw_env_or("SNMP_WATCHER_EXECUTOR_SOCKET", "/run/devicemanage/snmp-watcher/executor.sock"));
    /* 控制 API 调用方 UID：未配置或非法时回退到自身 euid（secure by default，绝不放行全部）。 */
    {
        const char* raw_uid = getenv("SNMP_WATCHER_CONTROL_UID");
        long parsed_uid = raw_uid ? strtol(raw_uid, NULL, 10) : -1;
        if (raw_uid && raw_uid[0] != '\0' && parsed_uid >= 0) {
            c->control_uid = (unsigned long) parsed_uid;
            c->control_uid_from_env = true;
        } else {
            c->control_uid = (unsigned long) geteuid();
            c->control_uid_from_env = false;
        }
    }
    sw_copy_text(c->desired_revision, sizeof(c->desired_revision), "unassigned");
    sw_init_target(&c->targets[0]);
    c->target_count = 0;
}

/* 解析由调用方持有的不可变流。解析与传输分离，使 worker 可以消费执行面快照，且无需将
   凭据物化到文件。 */
static bool parse_plugin_stream(FILE* file, sw_config_t* c) {
    if (!file) return false;
    char line[1024], section[64] = "", target_field[64] = "", item_field[64] = "";
    int target_index = -1;
    int item_index = -1;
    bool in_items = false;
    int items_indent = 0;
    while (fgets(line, sizeof(line), file)) {
        char raw[1024], key[128], value[512];
        sw_copy_text(raw, sizeof(raw), line);
        char* hash = strchr(raw, '#');
        if (hash) *hash = 0;
        if (!strchr(raw, ':')) continue;
        int indent = sw_indent_of(raw);
        if (!sw_split_yaml(raw, key, sizeof(key), value, sizeof(value))) continue;
        if (indent == 2 && value[0] == 0) {
            sw_copy_text(section, sizeof(section), key);
            target_index = -1;
            item_index = -1;
            in_items = false;
            items_indent = 0;
            continue;
        }
        if (indent == 2 && !strcmp(key, "desiredRevision")) {
            sw_copy_text(c->desired_revision, sizeof(c->desired_revision), value);
            continue;
        }
        if (strcmp(section, "targets") == 0) {
            if (target_index >= 0 && in_items && indent >= items_indent && key[0] == '-' && c->targets[target_index].item_count < SNMP_WATCHER_MAX_ITEMS) {
                item_index = c->targets[target_index].item_count++;
                sw_init_item(&c->targets[target_index].items[item_index]);
                sw_copy_text(item_field, sizeof(item_field), key + 1);
                sw_trim(item_field);
                sw_assign_item_field(&c->targets[target_index].items[item_index], item_field, value);
            }
            else if (target_index >= 0 && in_items && item_index >= 0 && indent >= items_indent) {
                sw_copy_text(item_field, sizeof(item_field), key[0] == '-' ? key + 1 : key);
                sw_trim(item_field);
                sw_assign_item_field(&c->targets[target_index].items[item_index], item_field, value);
            }
            else if (key[0] == '-' && c->target_count < SNMP_WATCHER_MAX_TARGETS) {
                target_index = c->target_count++;
                sw_init_target(&c->targets[target_index]);
                item_index = -1;
                in_items = false;
                items_indent = 0;
                sw_copy_text(target_field, sizeof(target_field), key + 1);
                sw_trim(target_field);
                sw_assign_target_field(&c->targets[target_index], target_field, value);
            }
            else if (target_index >= 0 && !strcmp(key, "items")) {
                in_items = true;
                item_index = -1;
                items_indent = indent;
            }
            else if (target_index >= 0) {
                in_items = false;
                item_index = -1;
                items_indent = 0;
                sw_copy_text(target_field, sizeof(target_field), key[0] == '-' ? key + 1 : key);
                sw_trim(target_field);
                sw_assign_target_field(&c->targets[target_index], target_field, value);
            }
            continue;
        }
        if (indent != 4) continue;
        if (!strcmp(section, "polling")) {
            if (!strcmp(key, "enabled")) c->polling_enabled = sw_parse_bool(value, c->polling_enabled);
            else if (!strcmp(key, "intervalSeconds")) c->interval_seconds = sw_parse_int(value, c->interval_seconds);
            else if (!strcmp(key, "timeoutMs")) c->timeout_ms = sw_parse_int(value, c->timeout_ms);
            else if (!strcmp(key, "retries")) c->retries = sw_parse_int(value, c->retries);
            else if (!strcmp(key, "workers")) {
                int workers = sw_parse_int(value, c->poll_worker_count);
                if (workers < 1) workers = 1;
                if (workers > SNMP_WATCHER_MAX_POLL_WORKERS) workers = SNMP_WATCHER_MAX_POLL_WORKERS;
                c->poll_worker_count = workers;
            }
        }
        else if (!strcmp(section, "trap")) {
            if (!strcmp(key, "enabled")) c->trap_enabled = sw_parse_bool(value, c->trap_enabled);
            else if (!strcmp(key, "file")) sw_copy_text(c->trap_file, sizeof(c->trap_file), value);
        }
        else if (!strcmp(section, "storage") && !strcmp(key, "maxSamples")) c->max_samples = sw_parse_int(value, c->max_samples);
        else if (!strcmp(section, "api")) {
            if (!strcmp(key, "socketPath")) sw_copy_text(c->api_socket_path, sizeof(c->api_socket_path), value);
            else if (!strcmp(key, "executorSocketPath")) sw_copy_text(c->executor_socket_path, sizeof(c->executor_socket_path), value);
        }
        else if (!strcmp(section, "defaults")) {
            if (!strcmp(key, "targetHost")) sw_copy_text(c->targets[0].host, sizeof(c->targets[0].host), value);
            else if (!strcmp(key, "port")) c->targets[0].port = sw_parse_int(value, c->targets[0].port);
            else if (!strcmp(key, "version")) sw_copy_text(c->targets[0].version, sizeof(c->targets[0].version), value);
        }
    }
    if (c->target_count == 0 && c->targets[0].host[0]) c->target_count = 1;
    return true;
}

static void parse_oid_profiles_stream(FILE* file, sw_config_t* c) {
    if (!file) return;
    char line[1024];
    bool in_default = false;
    bool in_meta = false;
    int current_oid = -1;
    c->oid_count = 0;
    c->oid_version[0] = 0;
    while (fgets(line, sizeof(line), file)) {
        char raw[1024], key[128], value[512];
        sw_copy_text(raw, sizeof(raw), line);
        char* hash = strchr(raw, '#');
        if (hash) *hash = 0;
        if (!strchr(raw, ':')) continue;
        int indent = sw_indent_of(raw);
        if (!sw_split_yaml(raw, key, sizeof(key), value, sizeof(value))) continue;
        /* Top-level section switch: meta: (version/count) vs profiles: -> default:. */
        if (indent == 0 && !strcmp(key, "meta")) {
            in_meta = true;
            in_default = false;
            continue;
        }
        if (indent == 0 && !strcmp(key, "profiles")) {
            in_meta = false;
            continue;
        }
        if (in_meta && indent == 2 && !strcmp(key, "version")) {
            sw_copy_text(c->oid_version, sizeof(c->oid_version), value);
            continue;
        }
        if (indent == 2 && !strcmp(key, "default")) {
            in_default = true;
            in_meta = false;
            current_oid = -1;
            continue;
        }
        if (in_default && indent == 4 && c->oid_count < SNMP_WATCHER_MAX_OIDS) {
            current_oid = c->oid_count++;
            sw_copy_text(c->oids[current_oid].name, sizeof(c->oids[current_oid].name), key);
            if (value[0]) {
                sw_copy_text(c->oids[current_oid].oid, sizeof(c->oids[current_oid].oid), value);
                sw_copy_text(c->oids[current_oid].mode, sizeof(c->oids[current_oid].mode), "get");
            }
            continue;
        }
        if (in_default && indent >= 6 && current_oid >= 0) {
            sw_oid_t* oid = &c->oids[current_oid];
            if (!strcmp(key, "oid")) sw_copy_text(oid->oid, sizeof(oid->oid), value);
            else if (!strcmp(key, "mode")) sw_copy_text(oid->mode, sizeof(oid->mode), value);
            else if (!strcmp(key, "valueType")) sw_copy_text(oid->value_type, sizeof(oid->value_type), value);
            else if (!strcmp(key, "preprocessing")) sw_copy_text(oid->preprocessing, sizeof(oid->preprocessing), value);
            else if (!strcmp(key, "valueMapJson")) sw_copy_text(oid->value_map_json, sizeof(oid->value_map_json), value);
        }
    }
}

static bool sw_target_has_pollable_items(const sw_config_t* config) {
    for (int target_index = 0; target_index < config->target_count; target_index++) {
        const sw_target_t* target = &config->targets[target_index];
        for (int item_index = 0; item_index < target->item_count; item_index++) {
            const sw_item_t* item = &target->items[item_index];
            if (item->enabled && item->snmp_oid[0] != 0) {
                return true;
            }
        }
    }
    return false;
}

static void sw_fill_target_items_from_oids(sw_config_t* config) {
    if (config->oid_count <= 0) {
        return;
    }
    for (int target_index = 0; target_index < config->target_count; target_index++) {
        sw_target_t* target = &config->targets[target_index];
        if (target->item_count > 0) {
            continue;
        }
        for (int oid_index = 0; oid_index < config->oid_count && target->item_count < SNMP_WATCHER_MAX_ITEMS; oid_index++) {
            sw_item_t* item = &target->items[target->item_count++];
            sw_init_item(item);
            sw_copy_text(item->name, sizeof(item->name), config->oids[oid_index].name);
            sw_copy_text(item->key, sizeof(item->key), config->oids[oid_index].name);
            const char* mode = config->oids[oid_index].mode[0] ? config->oids[oid_index].mode : "get";
            snprintf(item->snmp_oid, sizeof(item->snmp_oid), "%s[%s]", mode, config->oids[oid_index].oid);
            if (config->oids[oid_index].value_type[0]) {
                sw_copy_text(item->value_type, sizeof(item->value_type), config->oids[oid_index].value_type);
            }
            if (config->oids[oid_index].preprocessing[0]) {
                sw_copy_text(item->preprocessing, sizeof(item->preprocessing), config->oids[oid_index].preprocessing);
            }
            if (config->oids[oid_index].value_map_json[0]) {
                sw_copy_text(item->value_map_json, sizeof(item->value_map_json), config->oids[oid_index].value_map_json);
            }
            item->delay_seconds = config->interval_seconds > 0 ? config->interval_seconds : 60;
            item->timeout_ms = config->timeout_ms > 0 ? config->timeout_ms : 3000;
        }
    }
}

static int sw_config_load_streams(FILE* plugin_file, FILE* oid_profiles_file, sw_config_t* config) {
    sw_config_defaults(config);
    if (!parse_plugin_stream(plugin_file, config)) {
        sw_log("error", "config", "worker snapshot configuration is unreadable; refusing to load");
        return -1;
    }
    parse_oid_profiles_stream(oid_profiles_file, config);
    sw_fill_target_items_from_oids(config);
    if (config->oid_count <= 0 && !sw_target_has_pollable_items(config)) {
        sw_log("error", "config", "no SNMP monitor items or OID profiles loaded");
        return -1;
    }
    return 0;
}

int sw_config_load_text(const char* plugin_text, size_t plugin_size,
                        const char* oid_profiles_text, size_t oid_profiles_size,
                        sw_config_t* config) {
    if (!plugin_text || plugin_size == 0 || !oid_profiles_text || oid_profiles_size == 0) {
        sw_log("error", "config", "executor returned an empty worker snapshot");
        return -1;
    }
    FILE* plugin_file = fmemopen((void*) plugin_text, plugin_size, "r");
    FILE* oid_profiles_file = fmemopen((void*) oid_profiles_text, oid_profiles_size, "r");
    if (!plugin_file || !oid_profiles_file) {
        if (plugin_file) fclose(plugin_file);
        if (oid_profiles_file) fclose(oid_profiles_file);
        sw_log_errno("error", "config", "failed to open in-memory worker snapshot");
        return -1;
    }
    int result = sw_config_load_streams(plugin_file, oid_profiles_file, config);
    fclose(plugin_file);
    fclose(oid_profiles_file);
    return result;
}
