#ifndef SNMP_WATCHER_LOG_H
#define SNMP_WATCHER_LOG_H

void sw_log(const char* level, const char* module, const char* message);
void sw_log_errno(const char* level, const char* module, const char* message);

#endif
