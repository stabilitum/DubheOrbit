#define _POSIX_C_SOURCE 200809L
#include "lease_client.h"

#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

enum { SW_LEASE_RESPONSE_MAX = 1024 };

static int sw_write_all(int fd, const char* text) {
    size_t remaining = strlen(text);
    const char* position = text;
    while (remaining > 0) {
        ssize_t written = write(fd, position, remaining);
        if (written <= 0) return -1;
        position += written;
        remaining -= (size_t) written;
    }
    return 0;
}

static int sw_token_valid(const char* value, size_t max_length) {
    size_t length = value ? strlen(value) : 0;
    if (length == 0 || length > max_length) return 0;
    for (size_t index = 0; index < length; index++) {
        unsigned char byte = (unsigned char) value[index];
        if ((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
            (byte >= '0' && byte <= '9') || byte == '-' || byte == '_' || byte == '.' || byte == ':') {
            continue;
        }
        return 0;
    }
    return 1;
}

int sw_lease_validate_target(const sw_config_t* config, const sw_target_t* target) {
    if (!config || !target || config->executor_socket_path[0] == 0 ||
        !sw_token_valid(target->credential_lease_id, 64) || !sw_token_valid(target->device_id, 64)) {
        return -1;
    }

    struct sockaddr_un address;
    if (strlen(config->executor_socket_path) >= sizeof(address.sun_path)) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct timeval timeout = { .tv_sec = 2, .tv_usec = 0 };
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        close(fd);
        return -1;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", config->executor_socket_path);
    if (connect(fd, (struct sockaddr*) &address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }

    char request[512];
    int size = snprintf(request, sizeof(request),
        "{\"action\":\"validate_lease\",\"lease_id\":\"%s\",\"device_id\":\"%s\"}\n",
        target->credential_lease_id, target->device_id);
    if (size <= 0 || (size_t) size >= sizeof(request) || sw_write_all(fd, request) != 0) {
        close(fd);
        return -1;
    }

    char response[SW_LEASE_RESPONSE_MAX];
    ssize_t response_size = read(fd, response, sizeof(response) - 1);
    close(fd);
    if (response_size <= 0) return -1;
    response[response_size] = 0;
    return strstr(response, "\"ok\":true") != NULL && strstr(response, "\"active\":true") != NULL
        ? 0
        : -1;
}
