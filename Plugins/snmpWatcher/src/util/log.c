#include "log.h"
#include "string_util.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

void sw_log(const char* level, const char* module, const char* message) {
    char time_text[64];
    char escaped[1024];
    sw_now_iso(time_text, sizeof(time_text));
    sw_json_escape(message, escaped, sizeof(escaped));
    fprintf(stderr, "{\"plugin\":\"snmp-watcher\",\"level\":\"%s\",\"module\":\"%s\",\"time\":\"%s\",\"message\":\"%s\"}\n", level, module, time_text, escaped);
    fflush(stderr);
}

void sw_log_errno(const char* level, const char* module, const char* message) {
    char buffer[1024];
    snprintf(buffer, sizeof(buffer), "%s: %s", message, strerror(errno));
    sw_log(level, module, buffer);
}
