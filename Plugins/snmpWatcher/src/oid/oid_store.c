#include "oid_store.h"
#include <stdio.h>
#include <string.h>

/* FNV-1a 32-bit: fast, good distribution for short ASCII keys (OID names). */
static unsigned int sw_oid_hash(const char* key) {
    unsigned int h = 2166136261u;
    for (const unsigned char* p = (const unsigned char*) key; *p; p++) {
        h ^= *p;
        h *= 16777619u;
    }
    return h;
}

/* Insert one name->oid pair via linear probing. Skips empty names, over-capacity inserts, and
   duplicate names (first occurrence wins). Caller guarantees capacity is a power of two. */
static void sw_oid_store_insert(sw_oid_store_t* store, const char* name, const char* oid) {
    if (!name || name[0] == 0) return;
    if (store->count >= SW_OID_STORE_CAPACITY) return;
    unsigned int mask = SW_OID_STORE_CAPACITY - 1;
    unsigned int index = sw_oid_hash(name) & mask;
    for (unsigned int probe = 0; probe < SW_OID_STORE_CAPACITY; probe++) {
        sw_oid_slot_t* slot = &store->slots[index];
        if (!slot->occupied) {
            slot->occupied = true;
            snprintf(slot->name, sizeof(slot->name), "%s", name);
            snprintf(slot->oid, sizeof(slot->oid), "%s", oid ? oid : "");
            store->count++;
            return;
        }
        if (strcmp(slot->name, name) == 0) return; /* duplicate: keep first */
        index = (index + 1) & mask;
    }
}

void sw_oid_store_build(sw_oid_store_t* store, const sw_config_t* config) {
    if (!store) return;
    memset(store, 0, sizeof(*store));
    if (!config) return;
    snprintf(store->version, sizeof(store->version), "%s", config->oid_version);
    for (int i = 0; i < config->oid_count && i < SNMP_WATCHER_MAX_OIDS; i++) {
        sw_oid_store_insert(store, config->oids[i].name, config->oids[i].oid);
    }
}

const char* sw_oid_store_lookup(const sw_oid_store_t* store, const char* name) {
    if (!store || !name || name[0] == 0) return NULL;
    unsigned int mask = SW_OID_STORE_CAPACITY - 1;
    unsigned int index = sw_oid_hash(name) & mask;
    for (unsigned int probe = 0; probe < SW_OID_STORE_CAPACITY; probe++) {
        const sw_oid_slot_t* slot = &store->slots[index];
        if (!slot->occupied) return NULL; /* empty slot ends the probe chain */
        if (strcmp(slot->name, name) == 0) return slot->oid;
        index = (index + 1) & mask;
    }
    return NULL;
}
