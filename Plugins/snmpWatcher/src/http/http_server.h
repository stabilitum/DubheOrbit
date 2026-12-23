#ifndef SNMP_WATCHER_HTTP_SERVER_H
#define SNMP_WATCHER_HTTP_SERVER_H

#include "../core/app.h"

int sw_http_open(const sw_config_t* config);
void sw_http_close(int fd);
void sw_http_handle(sw_app_t* app, int fd);

#endif
