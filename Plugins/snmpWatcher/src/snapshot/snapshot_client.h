#ifndef SNMP_WATCHER_SNAPSHOT_CLIENT_H
#define SNMP_WATCHER_SNAPSHOT_CLIENT_H

#include <stddef.h>

/* 通过 Unix socket 读取执行面当前暂存的不可变 worker 快照。为兼容现有 YAML parser，两个
   返回缓冲区均以 NUL 结尾，但长度不含终止符；包括错误路径在内，每个成功分配的缓冲区都
   必须调用 sw_snapshot_free。 */
int sw_snapshot_fetch(const char* socket_path,
                      char* revision, size_t revision_capacity,
                      char** plugin_text, size_t* plugin_size,
                      char** oid_profiles_text, size_t* oid_profiles_size);
void sw_snapshot_free(char* text, size_t size);

#endif
