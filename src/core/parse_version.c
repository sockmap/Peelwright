#include "parse.h"

#include <string.h>

typedef struct version_node {
    byte_view key;
    byte_view value;
    byte_view children;
    uint64_t next;
} version_node;

static uint64_t align_four(uint64_t offset)
{
    return (offset + 3) & ~(uint64_t)3;
}

static bool read_node(byte_view block, uint64_t offset, version_node *node)
{
    uint16_t length = 0;
    uint16_t value_length = 0;
    uint16_t type = 0;
    uint16_t unit = 0;
    if (!read_u16(block, offset, &length) || !read_u16(block, offset + 2, &value_length) ||
        !read_u16(block, offset + 4, &type) || length < 6 || !view_contains(block, offset, length)) {
        return false;
    }
    byte_view body = view_slice(block, 0, offset + length);
    uint64_t key_start = offset + 6;
    uint64_t key_end = key_start;
    while (read_u16(body, key_end, &unit) && unit != 0) {
        key_end += 2;
    }
    uint64_t value_start = align_four(key_end + 2);
    uint64_t value_size = type == 1 ? (uint64_t)value_length * 2 : value_length;
    node->key = view_slice(body, key_start, key_end - key_start);
    node->value = view_slice(body, value_start, value_size);
    node->children = view_slice(body, 0, body.size);
    node->next = align_four(offset + length);
    return true;
}

static uint64_t children_offset(byte_view block, const version_node *node)
{
    uint64_t start = node->value.data != NULL ? (uint64_t)(node->value.data - block.data) + node->value.size
                                              : (uint64_t)(node->key.data == NULL ? block.size : (size_t)(node->key.data - block.data) + node->key.size + 2);
    return align_four(start);
}

static bool key_equals(byte_view key, const char *text)
{
    size_t length = strlen(text);
    if (key.size != length * 2) {
        return false;
    }
    for (size_t i = 0; i < length; i++) {
        if (key.data[i * 2] != (uint8_t)text[i] || key.data[i * 2 + 1] != 0) {
            return false;
        }
    }
    return true;
}

static byte_view trim_terminator(byte_view value)
{
    uint64_t length = 0;
    uint16_t unit = 0;
    while (read_u16(value, length, &unit) && unit != 0) {
        length += 2;
    }
    value.size = (size_t)length;
    return value;
}

static void read_strings(pw_image *image, byte_view block, const version_node *table)
{
    pe_version *version = &image->version;
    version_node entry = {0};
    uint64_t offset = children_offset(block, table);
    while (read_node(table->children, offset, &entry)) {
        if (version->string_count >= MAX_VERSION_STRINGS) {
            add_note(image, "The version resource holds more strings than the supported limit.");
            return;
        }
        if (!grow_array((void **)&version->strings, &version->string_capacity, version->string_count,
                        sizeof(*version->strings))) {
            image->out_of_memory = true;
            return;
        }
        pe_version_string *string = &version->strings[version->string_count++];
        string->key = entry.key;
        string->value = trim_terminator(entry.value);
        offset = entry.next;
    }
}

static void read_fixed(pe_version *version, byte_view value)
{
    uint32_t signature = 0;
    uint16_t words[8] = {0};
    if (!read_u32(value, 0, &signature) || signature != 0xFEEF04BD || !view_contains(value, 0, 52)) {
        return;
    }
    for (size_t i = 0; i < 8; i++) {
        read_u16(value, 8 + i * 2, &words[i ^ 1]);
    }
    memcpy(version->file_version, words, sizeof(version->file_version));
    memcpy(version->product_version, words + 4, sizeof(version->product_version));
    read_u32(value, 28, &version->file_flags);
    version->has_fixed = true;
}

void parse_version(pw_image *image, byte_view content)
{
    version_node root = {0};
    version_node child = {0};
    if (!read_node(content, 0, &root) || !key_equals(root.key, "VS_VERSION_INFO")) {
        add_note(image, "The version resource could not be read.");
        return;
    }
    image->version.present = true;
    read_fixed(&image->version, root.value);
    uint64_t offset = children_offset(content, &root);
    while (read_node(root.children, offset, &child) && !image->out_of_memory) {
        if (key_equals(child.key, "StringFileInfo")) {
            version_node table = {0};
            uint64_t inner = children_offset(content, &child);
            while (read_node(child.children, inner, &table) && !image->out_of_memory) {
                read_strings(image, content, &table);
                inner = table.next;
            }
        }
        offset = child.next;
    }
}
