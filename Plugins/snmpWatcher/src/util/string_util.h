#ifndef SNMP_WATCHER_STRING_UTIL_H
#define SNMP_WATCHER_STRING_UTIL_H

#include <stdbool.h>
#include <stddef.h>

void sw_trim(char* text);
int sw_indent_of(const char* text);
bool sw_split_yaml(char* line, char* key, size_t key_size, char* value, size_t value_size);
int sw_parse_int(const char* value, int fallback);
bool sw_parse_bool(const char* value, bool fallback);
void sw_json_escape(const char* input, char* output, size_t output_size);
/* Extract the string value of a top-level JSON key from `json`, unescaping standard JSON escape
   sequences (\" \\ \/ \n \r \t \b \f and \uXXXX -> '?' placeholder for non-ASCII). Writes the
   NUL-terminated value into `output`. Returns true if the key was found and a string value read;
   false otherwise (output set to empty string). Intended for flat, machine-generated JSONL lines
   (e.g. the trap-receiver output), NOT a general-purpose parser: it does not descend into nested
   objects/arrays and matches the first occurrence of "key". */
bool sw_json_find_string(const char* json, const char* key, char* output, size_t output_size);
void sw_now_iso(char* output, size_t output_size);
const char* sw_env_or(const char* name, const char* fallback);

#endif
