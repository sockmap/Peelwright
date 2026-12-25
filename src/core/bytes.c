#include "bytes.h"

#include <math.h>
#include <stdlib.h>

bool view_contains(byte_view view, uint64_t offset, uint64_t length)
{
    return offset <= view.size && length <= view.size - offset;
}

bool read_u8(byte_view view, uint64_t offset, uint8_t *value)
{
    if (!view_contains(view, offset, 1)) {
        return false;
    }
    *value = view.data[offset];
    return true;
}

bool read_u16(byte_view view, uint64_t offset, uint16_t *value)
{
    if (!view_contains(view, offset, 2)) {
        return false;
    }
    const uint8_t *bytes = view.data + offset;
    *value = (uint16_t)(bytes[0] | (bytes[1] << 8));
    return true;
}

bool read_u32(byte_view view, uint64_t offset, uint32_t *value)
{
    if (!view_contains(view, offset, 4)) {
        return false;
    }
    const uint8_t *bytes = view.data + offset;
    *value = (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) | ((uint32_t)bytes[2] << 16) |
             ((uint32_t)bytes[3] << 24);
    return true;
}

bool read_u64(byte_view view, uint64_t offset, uint64_t *value)
{
    uint32_t low = 0;
    uint32_t high = 0;
    if (!view_contains(view, offset, 8)) {
        return false;
    }
    read_u32(view, offset, &low);
    read_u32(view, offset + 4, &high);
    *value = (uint64_t)low | ((uint64_t)high << 32);
    return true;
}

byte_view view_slice(byte_view view, uint64_t offset, uint64_t length)
{
    byte_view slice = {NULL, 0};
    if (offset >= view.size) {
        return slice;
    }
    uint64_t available = view.size - offset;
    slice.data = view.data + offset;
    slice.size = (size_t)(length < available ? length : available);
    return slice;
}

double byte_entropy(byte_view view)
{
    size_t counts[256] = {0};
    double entropy = 0.0;
    if (view.size == 0) {
        return 0.0;
    }
    for (size_t i = 0; i < view.size; i++) {
        counts[view.data[i]]++;
    }
    for (size_t i = 0; i < 256; i++) {
        if (counts[i] != 0) {
            double share = (double)counts[i] / (double)view.size;
            entropy -= share * log2(share);
        }
    }
    return entropy > 0.0 ? entropy : 0.0;
}

uint64_t byte_fingerprint(byte_view view)
{
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < view.size; i++) {
        hash ^= view.data[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

bool grow_array(void **items, size_t *capacity, size_t count, size_t item_size)
{
    if (count < *capacity) {
        return true;
    }
    size_t next = *capacity == 0 ? 16 : *capacity * 2;
    if (next <= *capacity || next > SIZE_MAX / item_size) {
        return false;
    }
    void *grown = realloc(*items, next * item_size);
    if (grown == NULL) {
        return false;
    }
    *items = grown;
    *capacity = next;
    return true;
}
