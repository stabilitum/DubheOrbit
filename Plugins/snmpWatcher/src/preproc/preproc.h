#ifndef SNMP_WATCHER_PREPROC_H
#define SNMP_WATCHER_PREPROC_H

#include <stddef.h>

/* Preprocessing pipeline for polled SNMP values.
 *
 * Contract: the item `preprocessing` field is a ';'-separated, ordered list of
 * step tokens applied left-to-right to the raw value. Recognized tokens:
 *   trim       - strip leading/trailing whitespace
 *   hex2mac    - space-separated hex octets ("AA BB CC") -> MAC ("AA:BB:CC")
 *   hex2utf8   - hex octet pairs (spaces ignored) -> decoded UTF-8 text;
 *                invalid UTF-8 bytes are replaced with '?'
 *   bits2uint  - Net-SNMP BITS octet string ("80 00" / "FF ...") -> unsigned int
 *                (big-endian bit accumulation, saturates at UINT64_MAX)
 * Unknown tokens are skipped defensively (forward-compat with snapshot drift);
 * the daemon rejects unknown tokens at write time, so the worker never fabricates
 * behavior for them. Empty/whitespace-only preprocessing is a no-op.
 *
 * All functions are total: on malformed input they leave the value unchanged
 * rather than crashing. */

/* Applies the ';'-separated pipeline in `steps` to `value` in place.
 * `value` is a NUL-terminated buffer of capacity `value_size`. Safe with a NULL
 * or empty `steps` (no-op). */
void sw_preproc_apply(const char* steps, char* value, size_t value_size);

/* Returns 1 if `token` (already trimmed, case-insensitive) is a recognized
 * pipeline step, 0 otherwise. Shared source of truth for daemon-side validation
 * parity documentation and tests. */
int sw_preproc_token_is_known(const char* token);

/* --- Individual transforms, exposed for unit testing. Each operates in place on
 *     a NUL-terminated buffer of capacity `size` and never overflows it. --- */
void sw_preproc_trim(char* value, size_t size);
void sw_preproc_hex_to_mac(char* value, size_t size);
void sw_preproc_hex_to_utf8(char* value, size_t size);
void sw_preproc_bits_to_uint(char* value, size_t size);

#endif /* SNMP_WATCHER_PREPROC_H */
