#include "svc-packet.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    size_t size = GUAC_RDPDR_MAX_ASSEMBLED_LENGTH;
    unsigned char* input = malloc(size);
    assert(input && size == 1048632);
    for (size_t i = 0; i < size; i++) input[i] = (unsigned char) (i % 251);
    guac_svc_packet packet = {0};
    for (size_t offset = 0; offset < size;) {
        size_t n = size - offset > 1600 ? 1600 : size - offset;
        int last = offset + n == size;
        assert(guac_svc_packet_append(&packet, size, offset == 0, last, size, input + offset, n) == last);
        offset += n;
    }
    assert(Stream_GetRemainingLength(packet.stream) == size);
    assert(memcmp(input, Stream_Pointer(packet.stream), size) == 0);
    assert(guac_svc_packet_append(&packet, size, 1, 0, size + 1, input, 1) == -1);
    assert(guac_svc_packet_append(&packet, size, 0, 1, size + 1, input, 1) == 0);
    assert(guac_svc_packet_append(&packet, size, 1, 1, 5, input, 4) == -1);
    assert(guac_svc_packet_append(&packet, size, 1, 0, 5, input, 4) == 0);
    assert(guac_svc_packet_append(&packet, size, 0, 1, 5, input, 2) == -1);
    assert(guac_svc_packet_append(&packet, size, 1, 1, 1, input, 1) == 1);
    guac_svc_packet_reset(&packet);
    free(input);
    return 0;
}
