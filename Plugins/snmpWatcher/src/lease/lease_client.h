#ifndef SNMP_WATCHER_LEASE_CLIENT_H
#define SNMP_WATCHER_LEASE_CLIENT_H

#include "../config/config.h"

/* Validates a target's opaque CredentialLease through the local executor socket. No credential
   material crosses this request. Returns 0 only when the executor explicitly reports an active
   lease bound to this target; any malformed response, timeout or transport failure is denied. */
int sw_lease_validate_target(const sw_config_t* config, const sw_target_t* target);

#endif
