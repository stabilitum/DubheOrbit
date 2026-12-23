#ifndef SNMP_WATCHER_OID_STORE_H
#define SNMP_WATCHER_OID_STORE_H

#include "../config/config.h"
#include <stdbool.h>

/* 内存 OID 库副本。RDaemon 生成版本化 JSON 快照，Executor 通过 Unix socket 将一次性内存
   快照交给 worker，config.c 解析到 sw_config_t.oids[]。本存储在数组上建立开放寻址哈希表，
   提供 O(1) 的名称到 OID 解析，避免预处理和触发阶段使用 O(n) 线性扫描。每次配置加载都会
   重建；值被复制，不借用 config，因此后续 reload 不会留下悬空引用。只在主循环单线程使用，
   内部不提供同步。 */

/* 容量为不小于 2 * SNMP_WATCHER_MAX_OIDS 的二次幂，使负载因子不超过 0.5。 */
#define SW_OID_STORE_CAPACITY 256

typedef struct {
    bool occupied;
    char name[128];
    char oid[256];
} sw_oid_slot_t;

typedef struct {
    sw_oid_slot_t slots[SW_OID_STORE_CAPACITY];
    int count;
    /* 已加载执行面快照的内容版本（etag），通过控制 API 报告以检测配置漂移。 */
    char version[64];
} sw_oid_store_t;

/* 从 config->oids[0..oid_count) 和 config->oid_version 重建存储并清除旧状态。重复名称保留
   首次出现的值，与原线性扫描语义一致。 */
void sw_oid_store_build(sw_oid_store_t* store, const sw_config_t* config);

/* 按名称查找 OID。成功时返回由存储持有、下次重建前有效的字符串；不存在时返回 NULL。 */
const char* sw_oid_store_lookup(const sw_oid_store_t* store, const char* name);

#endif
