#ifndef PEELWRIGHT_BYTES_H
#define PEELWRIGHT_BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct byte_view {
    const uint8_t *data;
    size_t size;
} byte_view;

bool view_contains(byte_view view, uint64_t offset, uint64_t length);
bool read_u8(byte_view view, uint64_t offset, uint8_t *value);
bool read_u16(byte_view view, uint64_t offset, uint16_t *value);
bool read_u32(byte_view view, uint64_t offset, uint32_t *value);
bool read_u64(byte_view view, uint64_t offset, uint64_t *value);
byte_view view_slice(byte_view view, uint64_t offset, uint64_t length);
double byte_entropy(byte_view view);
uint64_t byte_fingerprint(byte_view view);
bool grow_array(void **items, size_t *capacity, size_t count, size_t item_size);

#endif
