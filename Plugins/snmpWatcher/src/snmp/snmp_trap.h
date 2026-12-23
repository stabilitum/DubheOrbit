#ifndef SNMP_WATCHER_SNMP_TRAP_H
#define SNMP_WATCHER_SNMP_TRAP_H

#include "../config/config.h"
#include "../storage/storage.h"
#include <stddef.h>
#include <sys/types.h>

/* Trap ingestion model (Zabbix-style): the system snmptrapd listens on UDP/162 and, per received
   trap, forks scripts/trap-receiver.py which appends one JSON line to the trap file. This trapper
   incrementally reads newly-appended lines from that file, matches each by source address to a
   configured target, and stores it as a "trap" sample. The plugin no longer binds a UDP socket
   itself. See wiki: SNMP-Watcher trap pipeline. */

/* Longest single trap line we will process; longer lines are skipped with a warning to bound the
   read buffer and reject malformed/oversized input (defence-in-depth). */
#define SW_TRAP_LINE_MAX 8192

typedef struct {
    char file_path[512]; /* resolved trap file; empty when trap ingestion is disabled */
    off_t offset;        /* byte offset already consumed from file_path */
    int enabled;         /* mirrors config.trap_enabled at reader-open time */
    char partial[SW_TRAP_LINE_MAX]; /* buffer for a line split across reads */
    size_t partial_len;
} sw_trap_reader_t;

/* Initialise a reader from config. When trap is disabled or no file is resolvable, the reader is
   left disabled and sw_trap_reader_poll() becomes a no-op. Starts reading from END of an existing
   file (offset = current size) so a restart does not re-ingest historical traps. */
void sw_trap_reader_open(sw_trap_reader_t* reader, const sw_config_t* config);

/* Consume any lines appended since the last poll and store them. Handles truncation/rotation
   (file shrank below offset -> reset to 0). Non-blocking; safe to call every main-loop tick.
   Returns the number of trap samples stored this call. */
int sw_trap_reader_poll(sw_trap_reader_t* reader, const sw_config_t* config, sw_storage_t* storage);

/* Release reader state. Currently a no-op (no owned fd); provided for symmetry and future use. */
void sw_trap_reader_close(sw_trap_reader_t* reader);

#endif
