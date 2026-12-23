#define _POSIX_C_SOURCE 200809L
#include "snmp_poll.h"
#include "../lease/lease_client.h"
#include "../preproc/preproc.h"
#include "../util/log.h"
#include "../util/string_util.h"
#include <ctype.h>
#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define SW_GET_BATCH_SIZE 64
#define SW_VALUE_TEXT 2048
#define SW_ERROR_TEXT 1024
#define SW_WALK_JSON_SIZE 8192
#define SW_WALK_MAX_ROWS 512

typedef struct {
    sw_target_t* target;
    sw_item_t* item;
    char oid[512];
} sw_poll_task_t;

/* net-snmp one-time global initialisation. Guarded by pthread_once so that concurrent poller
   worker threads can never race init_snmp/netsnmp_init_mib (which mutate net-snmp global state). */
static pthread_once_t snmp_init_once = PTHREAD_ONCE_INIT;

static void sw_copy_text(char* destination, size_t destination_size, const char* source) {
    if (!destination || destination_size == 0) return;
    if (!source) source = "";
    size_t length = strlen(source);
    if (length >= destination_size) length = destination_size - 1;
    memcpy(destination, source, length);
    destination[length] = 0;
}

static int sw_case_equal(const char* left, const char* right) {
    if (!left || !right) return 0;
    while (*left && *right) {
        if (tolower((unsigned char)*left) != tolower((unsigned char)*right)) return 0;
        left++;
        right++;
    }
    return *left == 0 && *right == 0;
}

static int sw_case_starts_with(const char* value, const char* prefix) {
    if (!value || !prefix) return 0;
    while (*prefix) {
        if (tolower((unsigned char)*value) != tolower((unsigned char)*prefix)) return 0;
        value++;
        prefix++;
    }
    return 1;
}

static const char* sw_metric_name(const sw_item_t* item) {
    if (item->key[0]) return item->key;
    if (item->name[0]) return item->name;
    return item->snmp_oid;
}

static void sw_snmp_do_init(void) {
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD, 1);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DISABLE_PERSISTENT_SAVE, 1);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_PRINT_NUMERIC_OIDS, 1);
    netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_OID_OUTPUT_FORMAT, NETSNMP_OID_OUTPUT_NUMERIC);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DONT_CHECK_RANGE, 1);
    init_snmp("snmp-watcher");
    netsnmp_init_mib();
}

static void sw_snmp_init_once(void) {
    pthread_once(&snmp_init_once, sw_snmp_do_init);
}

void sw_snmp_init_global(void) {
    sw_snmp_init_once();
}

static int sw_snmp_version(const sw_target_t* target) {
    if (sw_case_equal(target->version, "v1") || sw_case_equal(target->version, "1")) return SNMP_VERSION_1;
    if (sw_case_equal(target->version, "v3") || sw_case_equal(target->version, "3")) return SNMP_VERSION_3;
    return SNMP_VERSION_2c;
}

static int sw_snmp_auth_protocol(const char* value, struct snmp_session* session) {
    if (sw_case_equal(value, "md5")) {
        session->securityAuthProto = usmHMACMD5AuthProtocol;
        session->securityAuthProtoLen = USM_AUTH_PROTO_MD5_LEN;
        return 0;
    }
    if (sw_case_equal(value, "sha") || sw_case_equal(value, "sha1") || sw_case_equal(value, "none") || value == NULL || value[0] == 0) {
        session->securityAuthProto = usmHMACSHA1AuthProtocol;
        session->securityAuthProtoLen = USM_AUTH_PROTO_SHA_LEN;
        return 0;
    }
    return -1;
}

static int sw_snmp_priv_protocol(const char* value, struct snmp_session* session) {
#ifdef HAVE_NETSNMP_SESSION_DES
    if (sw_case_equal(value, "des")) {
        session->securityPrivProto = usmDESPrivProtocol;
        session->securityPrivProtoLen = USM_PRIV_PROTO_DES_LEN;
        return 0;
    }
#endif
    if (sw_case_equal(value, "aes") || sw_case_equal(value, "aes128") || sw_case_equal(value, "none") || value == NULL || value[0] == 0) {
        session->securityPrivProto = usmAESPrivProtocol;
        session->securityPrivProtoLen = USM_PRIV_PROTO_AES_LEN;
        return 0;
    }
    return -1;
}

static void* sw_snmp_open_session(const sw_target_t* target, int timeout_ms, int retries, char* error, size_t error_size) {
    struct snmp_session session;
    char peer[384];
    void* handle;
    int version = sw_snmp_version(target);

    sw_snmp_init_once();
    snmp_sess_init(&session);
    session.version = version;
    session.timeout = (timeout_ms > 0 ? timeout_ms : 3000) * 1000L;
    session.retries = retries >= 0 ? retries : 2;
    snprintf(peer, sizeof(peer), "%s:%d", target->host, target->port > 0 ? target->port : 161);
    session.peername = peer;

    if (version == SNMP_VERSION_1 || version == SNMP_VERSION_2c) {
        if (target->community[0] == 0) {
            snprintf(error, error_size, "SNMP v1/v2c community is required");
            return NULL;
        }
        session.community = (u_char*) target->community;
        session.community_len = strlen((const char*) session.community);
    }
    else {
        if (target->security_name[0] == 0) {
            snprintf(error, error_size, "SNMPv3 securityName is required");
            return NULL;
        }
        session.securityName = (char*) target->security_name;
        session.securityNameLen = strlen(session.securityName);
        if (target->context_name[0]) {
            session.contextName = (char*) target->context_name;
            session.contextNameLen = strlen(session.contextName);
        }
        if (sw_case_equal(target->security_level, "authPriv")) {
            session.securityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
        }
        else if (sw_case_equal(target->security_level, "authNoPriv")) {
            session.securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
        }
        else {
            session.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        }
        if (session.securityLevel == SNMP_SEC_LEVEL_AUTHNOPRIV || session.securityLevel == SNMP_SEC_LEVEL_AUTHPRIV) {
            if (target->auth_passphrase[0] == 0) {
                snprintf(error, error_size, "SNMPv3 authPassphrase is required for %s", target->security_level);
                return NULL;
            }
            if (sw_snmp_auth_protocol(target->auth_protocol, &session) != 0) {
                snprintf(error, error_size, "Unsupported SNMPv3 auth protocol: %s", target->auth_protocol);
                return NULL;
            }
            session.securityAuthKeyLen = USM_AUTH_KU_LEN;
            if (SNMPERR_SUCCESS != generate_Ku(session.securityAuthProto,
                    session.securityAuthProtoLen,
                    (u_char*) target->auth_passphrase,
                    strlen(target->auth_passphrase),
                    session.securityAuthKey,
                    &session.securityAuthKeyLen)) {
                snprintf(error, error_size, "Failed to generate SNMPv3 auth key");
                return NULL;
            }
        }
        if (session.securityLevel == SNMP_SEC_LEVEL_AUTHPRIV) {
            if (target->priv_passphrase[0] == 0) {
                snprintf(error, error_size, "SNMPv3 privPassphrase is required for authPriv");
                return NULL;
            }
            if (sw_snmp_priv_protocol(target->priv_protocol, &session) != 0) {
                snprintf(error, error_size, "Unsupported SNMPv3 privacy protocol: %s", target->priv_protocol);
                return NULL;
            }
            session.securityPrivKeyLen = USM_PRIV_KU_LEN;
            if (SNMPERR_SUCCESS != generate_Ku(session.securityAuthProto,
                    session.securityAuthProtoLen,
                    (u_char*) target->priv_passphrase,
                    strlen(target->priv_passphrase),
                    session.securityPrivKey,
                    &session.securityPrivKeyLen)) {
                snprintf(error, error_size, "Failed to generate SNMPv3 privacy key");
                return NULL;
            }
        }
    }

    SOCK_STARTUP;
    handle = snmp_sess_open(&session);
    if (!handle) {
        int snmp_errno_code = 0;
        char* snmp_error_text = NULL;
        snmp_error(&session, NULL, &snmp_errno_code, &snmp_error_text);
        snprintf(error, error_size, "Cannot open SNMP session to %s: %s", peer, snmp_error_text ? snmp_error_text : "unknown error");
        if (snmp_error_text) free(snmp_error_text);
        SOCK_CLEANUP;
    }
    return handle;
}

static void sw_snmp_close_session(void* session) {
    if (session) snmp_sess_close(session);
    SOCK_CLEANUP;
}

static int sw_extract_oid(const char* expression, char* oid_text, size_t oid_size, int* is_walk) {
    char value[512];
    sw_copy_text(value, sizeof(value), expression);
    sw_trim(value);
    *is_walk = 0;
    if (sw_case_starts_with(value, "walk[")) {
        size_t length = strlen(value);
        if (length < 7 || value[length - 1] != ']') return -1;
        value[length - 1] = 0;
        sw_copy_text(oid_text, oid_size, value + 5);
        sw_trim(oid_text);
        *is_walk = 1;
        return oid_text[0] ? 0 : -1;
    }
    if (sw_case_starts_with(value, "get[")) {
        size_t length = strlen(value);
        if (length < 6 || value[length - 1] != ']') return -1;
        value[length - 1] = 0;
        sw_copy_text(oid_text, oid_size, value + 4);
        sw_trim(oid_text);
        return oid_text[0] ? 0 : -1;
    }
    if (strchr(value, '[') || strchr(value, ']')) return -1;
    sw_copy_text(oid_text, oid_size, value);
    return oid_text[0] ? 0 : -1;
}

static const char* sw_asn_type_name(u_char type) {
    switch (type) {
        case ASN_INTEGER: return "INTEGER";
        case ASN_OCTET_STR: return "OCTET_STR";
        case ASN_OBJECT_ID: return "OBJECT_ID";
        case ASN_TIMETICKS: return "TIMETICKS";
        case ASN_GAUGE: return "GAUGE";
        case ASN_COUNTER: return "COUNTER";
        case ASN_COUNTER64: return "COUNTER64";
        case ASN_UINTEGER: return "UINTEGER";
        case ASN_IPADDRESS: return "IPADDRESS";
        case SNMP_NOSUCHOBJECT: return "NOSUCHOBJECT";
        case SNMP_NOSUCHINSTANCE: return "NOSUCHINSTANCE";
        case SNMP_ENDOFMIBVIEW: return "ENDOFMIBVIEW";
        default: return "UNKNOWN";
    }
}

static int sw_hex_text(const u_char* bytes, size_t length, char* output, size_t output_size) {
    size_t position = 0;
    for (size_t index = 0; index < length && position + 4 < output_size; index++) {
        int written = snprintf(output + position, output_size - position, "%s%02X", index == 0 ? "" : " ", bytes[index]);
        if (written <= 0) break;
        position += (size_t) written;
    }
    output[position] = 0;
    return 0;
}

static int sw_octet_string_text(const struct variable_list* var, char* output, size_t output_size) {
    int printable = 1;
    for (size_t index = 0; index < var->val_len; index++) {
        unsigned char byte = var->val.string[index];
        if (byte == 0 || (byte < 32 && byte != '\t' && byte != '\n' && byte != '\r')) {
            printable = 0;
            break;
        }
    }
    if (printable && var->val_len + 1 < output_size) {
        memcpy(output, var->val.string, var->val_len);
        output[var->val_len] = 0;
        return 0;
    }
    return sw_hex_text(var->val.string, var->val_len, output, output_size);
}

static int sw_value_to_text(const struct variable_list* var, char* output, size_t output_size, const char** status) {
    *status = "normal";
    switch (var->type) {
        case SNMP_NOSUCHOBJECT:
            snprintf(output, output_size, "No Such Object available on this agent at this OID");
            *status = "not_supported";
            return -1;
        case SNMP_NOSUCHINSTANCE:
            snprintf(output, output_size, "No Such Instance currently exists at this OID");
            *status = "not_supported";
            return -1;
        case SNMP_ENDOFMIBVIEW:
            snprintf(output, output_size, "No more variables left in this MIB View");
            *status = "not_supported";
            return -1;
        case ASN_OCTET_STR:
            return sw_octet_string_text(var, output, output_size);
        case ASN_OBJECT_ID:
            snprint_objid(output, output_size, var->val.objid, var->val_len / sizeof(oid));
            return 0;
        case ASN_INTEGER:
            snprintf(output, output_size, "%ld", *var->val.integer);
            return 0;
        case ASN_UINTEGER:
        case ASN_COUNTER:
        case ASN_TIMETICKS:
        case ASN_GAUGE:
            snprintf(output, output_size, "%lu", (unsigned long)*var->val.integer);
            return 0;
        case ASN_COUNTER64:
            snprintf(output, output_size, "%llu",
                (unsigned long long)((((uint64_t)var->val.counter64->high) << 32) + (uint64_t)var->val.counter64->low));
            return 0;
        case ASN_IPADDRESS:
            snprintf(output, output_size, "%u.%u.%u.%u",
                var->val.string[0], var->val.string[1], var->val.string[2], var->val.string[3]);
            return 0;
        default:
            if (snprint_value(output, output_size, var->name, var->name_length, var) >= 0) return 0;
            snprintf(output, output_size, "Unsupported SNMP value type 0x%02X", (unsigned int)var->type);
            *status = "not_supported";
            return -1;
    }
}

/* Looks up `key` in a flat JSON object string of the form {"k1":"v1","k2":"v2"} and copies the
   matching value into `output`. Returns 1 on a hit, 0 otherwise. This is a purpose-built, minimal
   scanner for the value-map contract (a single-level string->string object, validated as JSON by
   the daemon before it reaches the worker); it deliberately does not implement general JSON. Keys
   and values may contain \" and \\ escapes, which are unescaped on comparison/output. Nested
   objects/arrays are not part of the contract and cause no match.

   Complexity: O(n) over the map text; called once per polled scalar value. */
static int sw_json_map_lookup(const char* map, const char* key, char* output, size_t output_size) {
    if (!map || !key || !output || output_size == 0) return 0;
    const char* cursor = map;
    /* Skip to the opening brace. */
    while (*cursor && *cursor != '{') cursor++;
    if (*cursor != '{') return 0;
    cursor++;

    while (*cursor) {
        char token[512];
        /* --- parse a JSON string (key or value) into `token`, honoring \" and \\ escapes --- */
        while (*cursor && *cursor != '"' && *cursor != '}') cursor++;
        if (*cursor != '"') return 0; /* no more pairs */
        cursor++;
        size_t pos = 0;
        while (*cursor && *cursor != '"') {
            char c = *cursor;
            if (c == '\\' && cursor[1]) {
                cursor++;
                c = *cursor;
            }
            if (pos + 1 < sizeof(token)) token[pos++] = c;
            cursor++;
        }
        token[pos] = 0;
        if (*cursor != '"') return 0;
        cursor++;
        int key_matches = strcmp(token, key) == 0;

        /* --- expect ':' then the value string --- */
        while (*cursor && *cursor != ':' && *cursor != '}') cursor++;
        if (*cursor != ':') return 0;
        cursor++;
        while (*cursor && *cursor != '"' && *cursor != '}') cursor++;
        if (*cursor != '"') return 0;
        cursor++;
        size_t value_pos = 0;
        while (*cursor && *cursor != '"') {
            char c = *cursor;
            if (c == '\\' && cursor[1]) {
                cursor++;
                c = *cursor;
            }
            if (key_matches && value_pos + 1 < output_size) output[value_pos++] = c;
            cursor++;
        }
        if (*cursor != '"') return 0;
        cursor++;
        if (key_matches) {
            output[value_pos] = 0;
            return 1;
        }
    }
    return 0;
}

static void sw_apply_preprocessing(const sw_item_t* item, const char* raw_value, char* mapped_value, size_t mapped_size) {
    sw_copy_text(mapped_value, mapped_size, raw_value);
    /* Ordered preprocessing pipeline (';'-separated tokens): trim / hex2mac /
       hex2utf8 / bits2uint. See preproc.h for the contract. */
    sw_preproc_apply(item->preprocessing, mapped_value, mapped_size);
    /* Value mapping: when the item carries a value map, translate the (post-preprocessing) value
       through it. A hit replaces the value with its mapped form (e.g. "1" -> "up"); a miss leaves
       the value unchanged. Only applied to plain scalar values; WALK arrays and error texts never
       reach here with a value map because they are appended directly. */
    if (item->value_map_json[0]) {
        char translated[SW_VALUE_TEXT];
        if (sw_json_map_lookup(item->value_map_json, mapped_value, translated, sizeof(translated))) {
            sw_copy_text(mapped_value, mapped_size, translated);
        }
    }
}

static void sw_append_item_sample(sw_storage_t* storage,
                                  const sw_target_t* target,
                                  const sw_item_t* item,
                                  const char* value,
                                  const char* status,
                                  const char* oid_text,
                                  const char* raw_value,
                                  const char* mapped_value) {
    sw_storage_append_sample(storage,
        "poll",
        target->host,
        target->device_id,
        target->device_name,
        target->profile_id,
        target->profile_name,
        item->item_id,
        sw_metric_name(item),
        value,
        status,
        oid_text,
        raw_value,
        mapped_value,
        "");
}

static const char* sw_response_status_text(int status) {
    if (status == STAT_TIMEOUT) return "timeout";
    if (status == STAT_ERROR) return "failed";
    return "not_supported";
}

static void sw_response_error(void* session,
                              const sw_target_t* target,
                              int status,
                              const struct snmp_pdu* response,
                              char* error,
                              size_t error_size) {
    if (status == STAT_TIMEOUT) {
        snprintf(error, error_size, "SNMP timeout from %s:%d", target->host, target->port);
        return;
    }
    if (status == STAT_ERROR) {
        int snmp_errno_code = 0;
        char* snmp_error_text = NULL;
        snmp_sess_error(session, NULL, &snmp_errno_code, &snmp_error_text);
        snprintf(error, error_size, "Cannot connect to %s:%d: %s", target->host, target->port, snmp_error_text ? snmp_error_text : "SNMP session error");
        if (snmp_error_text) free(snmp_error_text);
        return;
    }
    if (response) {
        snprintf(error, error_size, "SNMP error: %s", snmp_errstring((int) response->errstat));
        return;
    }
    snprintf(error, error_size, "SNMP error: no response");
}

static void sw_mark_tasks_error(sw_storage_t* storage,
                                sw_poll_task_t* tasks,
                                int task_count,
                                const char* status,
                                const char* error) {
    for (int index = 0; index < task_count; index++) {
        sw_append_item_sample(storage, tasks[index].target, tasks[index].item, error, status, tasks[index].oid, error, error);
    }
}

static void sw_poll_get_tasks(void* session,
                              sw_storage_t* storage,
                              sw_poll_task_t* tasks,
                              int task_count,
                              int level) {
    struct snmp_pdu* pdu;
    struct snmp_pdu* response = NULL;
    oid parsed_oids[SW_GET_BATCH_SIZE][MAX_OID_LEN];
    size_t parsed_oid_lens[SW_GET_BATCH_SIZE];
    int mapping[SW_GET_BATCH_SIZE];
    int mapping_count = 0;
    int status;
    char error[SW_ERROR_TEXT];

    if (task_count <= 0) return;
    if (task_count > SW_GET_BATCH_SIZE) task_count = SW_GET_BATCH_SIZE;

    pdu = snmp_pdu_create(SNMP_MSG_GET);
    if (!pdu) {
        sw_mark_tasks_error(storage, tasks, task_count, "failed", "snmp_pdu_create(): cannot create GET PDU");
        return;
    }

    for (int index = 0; index < task_count; index++) {
        parsed_oid_lens[index] = MAX_OID_LEN;
        if (NULL == snmp_parse_oid(tasks[index].oid, parsed_oids[index], &parsed_oid_lens[index])) {
            snprintf(error, sizeof(error), "snmp_parse_oid(): cannot parse OID \"%s\"", tasks[index].oid);
            sw_append_item_sample(storage, tasks[index].target, tasks[index].item, error, "not_supported", tasks[index].oid, error, error);
            continue;
        }
        if (NULL == snmp_add_null_var(pdu, parsed_oids[index], parsed_oid_lens[index])) {
            snprintf(error, sizeof(error), "snmp_add_null_var(): cannot add OID \"%s\"", tasks[index].oid);
            sw_append_item_sample(storage, tasks[index].target, tasks[index].item, error, "failed", tasks[index].oid, error, error);
            continue;
        }
        mapping[mapping_count++] = index;
    }

    if (mapping_count == 0) {
        snmp_free_pdu(pdu);
        return;
    }

    status = snmp_sess_synch_response(session, pdu, &response);
    if (status == STAT_SUCCESS && response && response->errstat == SNMP_ERR_NOERROR) {
        struct variable_list* var = response->variables;
        for (int index = 0; index < mapping_count; index++) {
            int task_index = mapping[index];
            char raw_value[SW_VALUE_TEXT];
            char mapped_value[SW_VALUE_TEXT];
            const char* value_status = "normal";

            if (!var) {
                if (mapping_count > 1) goto split;
                sw_append_item_sample(storage, tasks[task_index].target, tasks[task_index].item,
                    "Invalid SNMP response: too few variable bindings", "failed", tasks[task_index].oid,
                    "too few variable bindings", "too few variable bindings");
                continue;
            }

            if (parsed_oid_lens[task_index] != var->name_length ||
                memcmp(parsed_oids[task_index], var->name, parsed_oid_lens[task_index] * sizeof(oid)) != 0) {
                if (mapping_count > 1) goto split;
                char received_oid[512];
                snprint_objid(received_oid, sizeof(received_oid), var->name, var->name_length);
                snprintf(raw_value, sizeof(raw_value), "Invalid SNMP response: expected %s, got %s", tasks[task_index].oid, received_oid);
                sw_append_item_sample(storage, tasks[task_index].target, tasks[task_index].item,
                    raw_value, "not_supported", tasks[task_index].oid, raw_value, raw_value);
                var = var->next_variable;
                continue;
            }

            sw_value_to_text(var, raw_value, sizeof(raw_value), &value_status);
            sw_apply_preprocessing(tasks[task_index].item, raw_value, mapped_value, sizeof(mapped_value));
            sw_append_item_sample(storage, tasks[task_index].target, tasks[task_index].item,
                mapped_value, value_status, tasks[task_index].oid, raw_value, mapped_value);
            var = var->next_variable;
        }
        if (var && mapping_count > 1) goto split;
        goto out;
    }

    if (mapping_count > 1 &&
        (status == STAT_TIMEOUT ||
         (status == STAT_SUCCESS && response && (response->errstat == SNMP_ERR_TOOBIG || response->errstat == SNMP_ERR_NOSUCHNAME)))) {
        goto split;
    }

    sw_response_error(session, tasks[0].target, status, response, error, sizeof(error));
    sw_mark_tasks_error(storage, tasks, task_count, sw_response_status_text(status), error);
    goto out;

split:
    if (response) {
        snmp_free_pdu(response);
        response = NULL;
    }
    if (task_count <= 1) {
        sw_response_error(session, tasks[0].target, status, response, error, sizeof(error));
        sw_mark_tasks_error(storage, tasks, task_count, sw_response_status_text(status), error);
        return;
    }
    {
        int half = task_count / 2;
        sw_poll_get_tasks(session, storage, tasks, half, level + 1);
        sw_poll_get_tasks(session, storage, tasks + half, task_count - half, level + 1);
    }
    return;

out:
    if (response) snmp_free_pdu(response);
}

static int sw_oid_in_subtree(const oid* root_oid, size_t root_len, const oid* candidate, size_t candidate_len) {
    return candidate_len >= root_len && memcmp(root_oid, candidate, root_len * sizeof(oid)) == 0;
}

static void sw_json_append(char* output, size_t output_size, size_t* position, const char* text) {
    size_t length = strlen(text);
    if (*position + length + 1 >= output_size) return;
    memcpy(output + *position, text, length);
    *position += length;
    output[*position] = 0;
}

static void sw_json_append_walk_row(char* output,
                                    size_t output_size,
                                    size_t* position,
                                    int row_index,
                                    const char* oid_text,
                                    const char* value_text,
                                    const char* type_text) {
    char escaped_oid[1024];
    char escaped_value[SW_VALUE_TEXT];
    char row[4096];
    sw_json_escape(oid_text, escaped_oid, sizeof(escaped_oid));
    sw_json_escape(value_text, escaped_value, sizeof(escaped_value));
    snprintf(row, sizeof(row), "%s{\"oid\":\"%s\",\"value\":\"%s\",\"type\":\"%s\"}",
        row_index > 0 ? "," : "", escaped_oid, escaped_value, type_text);
    sw_json_append(output, output_size, position, row);
}

static void sw_poll_walk_task(void* session, sw_storage_t* storage, sw_poll_task_t* task) {
    oid root_oid[MAX_OID_LEN], current_oid[MAX_OID_LEN], previous_oid[MAX_OID_LEN];
    size_t root_len = MAX_OID_LEN, current_len, previous_len = 0;
    int pdu_type = (sw_snmp_version(task->target) == SNMP_VERSION_1 || !task->target->bulk_enabled)
        ? SNMP_MSG_GETNEXT
        : SNMP_MSG_GETBULK;
    int row_count = 0;
    int truncated = 0;
    int failed = 0;
    char value_json[SW_WALK_JSON_SIZE];
    size_t value_position = 0;
    char error[SW_ERROR_TEXT] = "";

    if (NULL == snmp_parse_oid(task->oid, root_oid, &root_len)) {
        snprintf(error, sizeof(error), "snmp_parse_oid(): cannot parse OID \"%s\"", task->oid);
        sw_append_item_sample(storage, task->target, task->item, error, "not_supported", task->oid, error, error);
        return;
    }

    memcpy(current_oid, root_oid, root_len * sizeof(oid));
    current_len = root_len;
    value_json[0] = 0;
    sw_json_append(value_json, sizeof(value_json), &value_position, "[");

    while (!failed && row_count < SW_WALK_MAX_ROWS) {
        struct snmp_pdu* pdu = snmp_pdu_create(pdu_type);
        struct snmp_pdu* response = NULL;
        int status;
        if (!pdu) {
            snprintf(error, sizeof(error), "snmp_pdu_create(): cannot create WALK PDU");
            failed = 1;
            break;
        }
        if (NULL == snmp_add_null_var(pdu, current_oid, current_len)) {
            snprintf(error, sizeof(error), "snmp_add_null_var(): cannot add WALK root");
            snmp_free_pdu(pdu);
            failed = 1;
            break;
        }
        if (pdu_type == SNMP_MSG_GETBULK) {
            pdu->non_repeaters = 0;
            pdu->max_repetitions = task->target->bulk_max_repetitions > 0 ? task->target->bulk_max_repetitions : 10;
        }

        status = snmp_sess_synch_response(session, pdu, &response);
        if (status != STAT_SUCCESS || !response || response->errstat != SNMP_ERR_NOERROR) {
            sw_response_error(session, task->target, status, response, error, sizeof(error));
            if (response) snmp_free_pdu(response);
            failed = 1;
            break;
        }

        int saw_row = 0;
        for (struct variable_list* var = response->variables; var; var = var->next_variable) {
            char oid_text[512];
            char raw_value[SW_VALUE_TEXT];
            const char* value_status = "normal";

            if (var->type == SNMP_ENDOFMIBVIEW || var->type == SNMP_NOSUCHOBJECT || var->type == SNMP_NOSUCHINSTANCE ||
                !sw_oid_in_subtree(root_oid, root_len, var->name, var->name_length)) {
                saw_row = 0;
                break;
            }
            if (previous_len > 0 && snmp_oid_compare(previous_oid, previous_len, var->name, var->name_length) >= 0) {
                snprintf(error, sizeof(error), "OID not increasing while walking \"%s\"", task->oid);
                failed = 1;
                break;
            }
            snprint_objid(oid_text, sizeof(oid_text), var->name, var->name_length);
            sw_value_to_text(var, raw_value, sizeof(raw_value), &value_status);
            if (strcmp(value_status, "normal") == 0) {
                if (value_position + strlen(raw_value) + 256 >= sizeof(value_json)) {
                    truncated = 1;
                    saw_row = 0;
                    break;
                }
                sw_json_append_walk_row(value_json, sizeof(value_json), &value_position, row_count, oid_text, raw_value, sw_asn_type_name(var->type));
                row_count++;
            }
            memcpy(previous_oid, var->name, var->name_length * sizeof(oid));
            previous_len = var->name_length;
            memcpy(current_oid, var->name, var->name_length * sizeof(oid));
            current_len = var->name_length;
            saw_row = 1;
            if (row_count >= SW_WALK_MAX_ROWS) {
                truncated = 1;
                break;
            }
        }
        snmp_free_pdu(response);
        if (!saw_row || truncated) break;
    }

    if (!failed && row_count >= SW_WALK_MAX_ROWS) truncated = 1;
    sw_json_append(value_json, sizeof(value_json), &value_position, truncated ? ",{\"truncated\":true}]" : "]");

    if (failed) {
        sw_append_item_sample(storage, task->target, task->item, error, "failed", task->oid, error, error);
        return;
    }
    if (row_count == 0) {
        snprintf(error, sizeof(error), "No values received while walking \"%s\"", task->oid);
        sw_append_item_sample(storage, task->target, task->item, error, "not_supported", task->oid, error, error);
        return;
    }
    sw_append_item_sample(storage, task->target, task->item, value_json, "normal", task->oid, value_json, value_json);
}

static int sw_target_session_timeout(const sw_config_t* config, const sw_target_t* target) {
    /* 优先级（台账 FIX-19）：目标级 > item 级 > 全局。
       目标级由管理员在设备监控界面显式设置，故必须能覆盖全局；
       未设置（0）时才回落到原有的"全局与 item 取较大者"逻辑。 */
    int timeout_ms = config->timeout_ms > 0 ? config->timeout_ms : 3000;
    for (int index = 0; index < target->item_count; index++) {
        if (target->items[index].timeout_ms > timeout_ms) timeout_ms = target->items[index].timeout_ms;
    }
    if (target->timeout_ms > 0) timeout_ms = target->timeout_ms;
    return timeout_ms;
}

/* 目标级重试次数；-1 表示未设置，回落到全局 `config->retries`（FIX-19）。
   `retryCount = 0` 是合法值（不重试），必须被尊重。 */
static int sw_target_session_retries(const sw_config_t* config, const sw_target_t* target) {
    return target->retry_count >= 0 ? target->retry_count : config->retries;
}

static const char* sw_skip_leading_dot(const char* value) {
    return value && value[0] == '.' ? value + 1 : value;
}

int sw_snmp_probe(sw_config_t* config, const char* device_id, const char* requested_oid,
                  int timeout_ms, char* value, size_t value_size, char* type, size_t type_size) {
    sw_target_t* target = NULL;
    sw_item_t* item = NULL;
    char allowed_oid[512];
    int is_walk = 0;
    void* session = NULL;
    struct snmp_pdu* pdu = NULL;
    struct snmp_pdu* response = NULL;
    oid parsed_oid[MAX_OID_LEN];
    size_t parsed_oid_len = MAX_OID_LEN;
    int status;
    const char* value_status = "normal";
    char ignored_error[SW_ERROR_TEXT];

    if (!config || !device_id || !requested_oid || !value || value_size == 0 || !type || type_size == 0) {
        return SW_SNMP_PROBE_NOT_SUPPORTED;
    }
    value[0] = 0;
    type[0] = 0;
    for (int target_index = 0; target_index < config->target_count; target_index++) {
        sw_target_t* candidate = &config->targets[target_index];
        if (candidate->enabled && strcmp(candidate->device_id, device_id) == 0) {
            target = candidate;
            break;
        }
    }
    if (!target) return SW_SNMP_PROBE_TARGET_NOT_FOUND;
    for (int item_index = 0; item_index < target->item_count; item_index++) {
        sw_item_t* candidate = &target->items[item_index];
        if (!candidate->enabled || candidate->snmp_oid[0] == 0) continue;
        if (sw_extract_oid(candidate->snmp_oid, allowed_oid, sizeof(allowed_oid), &is_walk) == 0
            && !is_walk
            && strcmp(sw_skip_leading_dot(allowed_oid), sw_skip_leading_dot(requested_oid)) == 0) {
            item = candidate;
            break;
        }
    }
    if (!item) return SW_SNMP_PROBE_OID_NOT_ALLOWED;
    if (sw_lease_validate_target(config, target) != 0) return SW_SNMP_PROBE_LEASE_UNAVAILABLE;

    session = sw_snmp_open_session(target, timeout_ms, 0, ignored_error, sizeof(ignored_error));
    if (!session) return SW_SNMP_PROBE_UNREACHABLE;
    pdu = snmp_pdu_create(SNMP_MSG_GET);
    if (!pdu || NULL == snmp_parse_oid(requested_oid, parsed_oid, &parsed_oid_len)
        || NULL == snmp_add_null_var(pdu, parsed_oid, parsed_oid_len)) {
        if (pdu) snmp_free_pdu(pdu);
        sw_snmp_close_session(session);
        return SW_SNMP_PROBE_NOT_SUPPORTED;
    }
    status = snmp_sess_synch_response(session, pdu, &response);
    if (status == STAT_TIMEOUT) {
        if (response) snmp_free_pdu(response);
        sw_snmp_close_session(session);
        return SW_SNMP_PROBE_TIMEOUT;
    }
    if (status != STAT_SUCCESS || !response || response->errstat != SNMP_ERR_NOERROR
        || !response->variables || response->variables->next_variable
        || response->variables->name_length != parsed_oid_len
        || memcmp(response->variables->name, parsed_oid, parsed_oid_len * sizeof(oid)) != 0) {
        if (response) snmp_free_pdu(response);
        sw_snmp_close_session(session);
        return SW_SNMP_PROBE_UNREACHABLE;
    }
    sw_value_to_text(response->variables, value, value_size, &value_status);
    sw_copy_text(type, type_size, sw_asn_type_name(response->variables->type));
    snmp_free_pdu(response);
    sw_snmp_close_session(session);
    return strcmp(value_status, "normal") == 0 ? SW_SNMP_PROBE_OK : SW_SNMP_PROBE_NOT_SUPPORTED;
}

static int sw_poll_target(sw_config_t* config, sw_storage_t* storage, sw_target_t* target, int force, time_t now) {
    sw_poll_task_t get_tasks[SW_GET_BATCH_SIZE];
    sw_poll_task_t due_tasks[SNMP_WATCHER_MAX_ITEMS];
    int get_count = 0;
    int due_count = 0;
    int sample_count = 0;
    void* session;
    char error[SW_ERROR_TEXT];

    if (!target->enabled || target->host[0] == 0) return 0;

    for (int item_index = 0; item_index < target->item_count && due_count < SNMP_WATCHER_MAX_ITEMS; item_index++) {
        sw_item_t* item = &target->items[item_index];
        int is_walk = 0;
        sw_poll_task_t* task;
        if (!item->enabled || item->snmp_oid[0] == 0) continue;
        if (!force && item->next_due_epoch > now) continue;
        item->next_due_epoch = now + (item->delay_seconds > 0
            ? item->delay_seconds
            : (target->poll_interval_seconds > 0 ? target->poll_interval_seconds : config->interval_seconds));

        task = &due_tasks[due_count++];
        task->target = target;
        task->item = item;
        if (sw_extract_oid(item->snmp_oid, task->oid, sizeof(task->oid), &is_walk) != 0) {
            snprintf(error, sizeof(error), "Invalid SNMP OID expression: %s", item->snmp_oid);
            sw_append_item_sample(storage, target, item, error, "not_supported", item->snmp_oid, error, error);
            sample_count++;
            due_count--;
            continue;
        }
        if (is_walk) {
            task->oid[sizeof(task->oid) - 1] = 0;
        }
    }

    if (due_count == 0) return sample_count;

    if (sw_lease_validate_target(config, target) != 0) {
        target->lease_degraded = true;
        sw_mark_tasks_error(storage, due_tasks, due_count, "degraded",
                            "credential lease unavailable; target polling stopped");
        return due_count;
    }
    target->lease_degraded = false;

    session = sw_snmp_open_session(target, sw_target_session_timeout(config, target),
                                   sw_target_session_retries(config, target), error, sizeof(error));
    if (!session) {
        sw_mark_tasks_error(storage, due_tasks, due_count, "failed", error);
        return due_count;
    }

    for (int index = 0; index < due_count; index++) {
        int is_walk = 0;
        (void) sw_extract_oid(due_tasks[index].item->snmp_oid, due_tasks[index].oid, sizeof(due_tasks[index].oid), &is_walk);
        if (is_walk) {
            if (get_count > 0) {
                sw_poll_get_tasks(session, storage, get_tasks, get_count, 0);
                sample_count += get_count;
                get_count = 0;
            }
            sw_poll_walk_task(session, storage, &due_tasks[index]);
            sample_count++;
            continue;
        }
        get_tasks[get_count++] = due_tasks[index];
        if (get_count == SW_GET_BATCH_SIZE) {
            sw_poll_get_tasks(session, storage, get_tasks, get_count, 0);
            sample_count += get_count;
            get_count = 0;
        }
    }
    if (get_count > 0) {
        sw_poll_get_tasks(session, storage, get_tasks, get_count, 0);
        sample_count += get_count;
    }

    sw_snmp_close_session(session);
    return sample_count;
}

static int sw_snmp_poll_internal(sw_config_t* config, sw_storage_t* storage, int force) {
    int sample_count = 0;
    time_t now = time(NULL);
    if (!config || !storage || !config->polling_enabled) return 0;
    sw_snmp_init_once();
    for (int target_index = 0; target_index < config->target_count; target_index++) {
        sample_count += sw_poll_target(config, storage, &config->targets[target_index], force, now);
    }
    sw_storage_trim_samples(storage, config->max_samples);
    return sample_count;
}

int sw_snmp_poll_once(sw_config_t* config, sw_storage_t* storage) {
    return sw_snmp_poll_internal(config, storage, 0);
}

int sw_snmp_poll_force(sw_config_t* config, sw_storage_t* storage) {
    return sw_snmp_poll_internal(config, storage, 1);
}

int sw_snmp_poll_target_public(sw_config_t* config, sw_storage_t* storage, sw_target_t* target, int force, time_t now) {
    if (!config || !storage || !target) return 0;
    return sw_poll_target(config, storage, target, force, now);
}
