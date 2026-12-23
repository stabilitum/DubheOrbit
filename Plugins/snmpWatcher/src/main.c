#include "core/app.h"
#include "util/log.h"
#include "util/string_util.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static sw_app_t* global_app = NULL;

static void handle_signal(int signal_number) {
    (void) signal_number;
    if (global_app) sw_app_request_stop(global_app);
}

int main(int argc, char** argv) {
    const char* executor_socket_path = sw_env_or("SNMP_WATCHER_EXECUTOR_SOCKET", "/run/devicemanage/snmp-watcher/executor.sock");
    const char* runtime_dir = sw_env_or("SNMP_WATCHER_RUNTIME_DIR", "../runtime");
    if (argc > 1 && strcmp(argv[1], "--validate") == 0) {
        sw_app_t* app = calloc(1, sizeof(*app));
        if (!app) {
            sw_log("error", "main", "failed to allocate SNMP-Watcher app state");
            return 1;
        }
        sw_app_init(app, executor_socket_path, runtime_dir);
        const char* plugin_fixture =
            "snmpWatcher:\n"
            "  desiredRevision: validate\n"
            "  api:\n"
            "    socketPath: /run/devicemanage/snmp-watcher/worker.sock\n"
            "    executorSocketPath: /run/devicemanage/snmp-watcher/executor.sock\n";
        const char* oid_fixture =
            "meta:\n"
            "  version: validate\n"
            "  count: 1\n"
            "profiles:\n"
            "  default:\n"
            "    sysDescr: \"1.3.6.1.2.1.1.1.0\"\n";
        int result = sw_config_load_text(
            plugin_fixture, strlen(plugin_fixture), oid_fixture, strlen(oid_fixture), &app->config) == 0 ? 0 : 1;
        free(app);
        return result;
    }
    signal(SIGTERM, handle_signal);
    signal(SIGINT, handle_signal);
    sw_app_t* app = calloc(1, sizeof(*app));
    if (!app) {
        sw_log("error", "main", "failed to allocate SNMP-Watcher app state");
        return 1;
    }
    sw_app_init(app, executor_socket_path, runtime_dir);
    global_app = app;
    if (sw_app_load(app) != 0) {
        sw_log("error", "main", "failed to initialize SNMP-Watcher worker");
        free(app);
        return 1;
    }
    sw_log("info", "main", "SNMP-Watcher C worker started");
    int result = sw_app_run(app);
    global_app = NULL;
    free(app);
    return result;
}
