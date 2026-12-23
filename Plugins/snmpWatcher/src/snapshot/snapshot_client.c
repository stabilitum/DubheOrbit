#define _POSIX_C_SOURCE 200809L
#include "snapshot_client.h"

#include <ctype.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

enum { SW_SNAPSHOT_HEADER_MAX = 256, SW_SNAPSHOT_MAX_BYTES = 1024 * 1024 };

static int sw_read_all(int fd, char* destination, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t received = read(fd, destination + offset, length - offset);
        if (received <= 0) return -1;
        offset += (size_t) received;
    }
    return 0;
}

static int sw_write_all(int fd, const char* source, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t sent = write(fd, source + offset, length - offset);
        if (sent <= 0) return -1;
        offset += (size_t) sent;
    }
    return 0;
}

static int sw_read_header(int fd, char* header, size_t capacity) {
    for (size_t index = 0; index + 1 < capacity; index++) {
        ssize_t received = read(fd, &header[index], 1);
        if (received != 1) return -1;
        if (header[index] == '\n') {
            header[index] = 0;
            return 0;
        }
    }
    return -1;
}

static int sw_parse_size(const char* text, size_t* value) {
    if (!text || !*text || !value) return -1;
    size_t parsed = 0;
    for (const char* cursor = text; *cursor; cursor++) {
        if (!isdigit((unsigned char) *cursor) || parsed > (SIZE_MAX - 9) / 10) return -1;
        parsed = parsed * 10 + (size_t) (*cursor - '0');
    }
    if (parsed == 0 || parsed > SW_SNAPSHOT_MAX_BYTES) return -1;
    *value = parsed;
    return 0;
}

void sw_snapshot_free(char* text, size_t size) {
    if (!text) return;
    volatile char* mutable_text = text;
    for (size_t index = 0; index < size; index++) mutable_text[index] = 0;
    free(text);
}

int sw_snapshot_fetch(const char* socket_path,
                      char* revision, size_t revision_capacity,
                      char** plugin_text, size_t* plugin_size,
                      char** oid_profiles_text, size_t* oid_profiles_size) {
    if (!socket_path || !*socket_path || !revision || revision_capacity < 2 ||
        !plugin_text || !plugin_size || !oid_profiles_text || !oid_profiles_size ||
        strlen(socket_path) >= sizeof(((struct sockaddr_un*) 0)->sun_path)) {
        return -1;
    }
    revision[0] = 0;
    *plugin_text = NULL;
    *oid_profiles_text = NULL;
    *plugin_size = 0;
    *oid_profiles_size = 0;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval timeout = { .tv_sec = 5, .tv_usec = 0 };
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", socket_path);
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        connect(fd, (struct sockaddr*) &address, sizeof(address)) != 0 ||
        sw_write_all(fd, "worker_snapshot\n", sizeof("worker_snapshot\n") - 1) != 0) {
        close(fd);
        return -1;
    }
    char header[SW_SNAPSHOT_HEADER_MAX];
    if (sw_read_header(fd, header, sizeof(header)) != 0) {
        close(fd);
        return -1;
    }
    char status[3] = {0};
    char parsed_revision[65] = {0};
    char plugin_length[32] = {0};
    char oid_length[32] = {0};
    char extra = 0;
    if (sscanf(
            header,
            "%2s %64s %31s %31s %c",
            status,
            parsed_revision,
            plugin_length,
            oid_length,
            &extra) != 4 ||
        strcmp(status, "OK") != 0 || sw_parse_size(plugin_length, plugin_size) != 0 ||
        sw_parse_size(oid_length, oid_profiles_size) != 0) {
        close(fd);
        revision[0] = 0;
        return -1;
    }
    int revision_length = snprintf(revision, revision_capacity, "%s", parsed_revision);
    if (revision_length <= 0 || (size_t) revision_length >= revision_capacity) {
        close(fd);
        revision[0] = 0;
        return -1;
    }
    *plugin_text = calloc(*plugin_size + 1, 1);
    *oid_profiles_text = calloc(*oid_profiles_size + 1, 1);
    if (!*plugin_text || !*oid_profiles_text ||
        sw_read_all(fd, *plugin_text, *plugin_size) != 0 ||
        sw_read_all(fd, *oid_profiles_text, *oid_profiles_size) != 0) {
        close(fd);
        sw_snapshot_free(*plugin_text, *plugin_size);
        sw_snapshot_free(*oid_profiles_text, *oid_profiles_size);
        *plugin_text = NULL;
        *oid_profiles_text = NULL;
        *plugin_size = 0;
        *oid_profiles_size = 0;
        revision[0] = 0;
        return -1;
    }
    close(fd);
    return 0;
}
