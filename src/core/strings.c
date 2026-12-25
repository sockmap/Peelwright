#include "strings.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static bool is_printable(uint8_t value)
{
    return (value >= 0x20 && value < 0x7F) || value == '\t';
}

static size_t narrow_run(byte_view file, size_t offset)
{
    size_t length = 0;
    while (offset + length < file.size && is_printable(file.data[offset + length])) {
        length++;
    }
    return length;
}

static size_t wide_run(byte_view file, size_t offset)
{
    size_t length = 0;
    while (view_contains(file, (uint64_t)offset + length * 2, 2) && is_printable(file.data[offset + length * 2]) &&
           file.data[offset + length * 2 + 1] == 0) {
        length++;
    }
    return length;
}

static void add_string(string_list *list, found_string found, size_t maximum_count)
{
    list->total++;
    if (list->count >= maximum_count || list->out_of_memory) {
        return;
    }
    if (!grow_array((void **)&list->items, &list->capacity, list->count, sizeof(found))) {
        list->out_of_memory = true;
        return;
    }
    list->items[list->count++] = found;
}

string_list find_strings(byte_view file, size_t minimum_length, size_t maximum_count)
{
    string_list list = {0};
    size_t offset = 0;
    while (offset < file.size) {
        size_t narrow = narrow_run(file, offset);
        if (narrow >= minimum_length) {
            found_string found = {offset, narrow, false};
            add_string(&list, found, maximum_count);
            offset += narrow;
            continue;
        }
        size_t wide = narrow == 1 ? wide_run(file, offset) : 0;
        if (wide >= minimum_length) {
            found_string found = {offset, wide, true};
            add_string(&list, found, maximum_count);
            offset += wide * 2;
            continue;
        }
        offset += narrow > 1 ? narrow - 1 : 1;
    }
    return list;
}

void string_text(byte_view file, const found_string *found, char *output, size_t output_size)
{
    size_t step = found->wide ? 2 : 1;
    size_t length = found->length < output_size - 1 ? found->length : output_size - 1;
    for (size_t i = 0; i < length; i++) {
        output[i] = (char)file.data[found->offset + i * step];
    }
    output[length] = '\0';
}

static bool has_prefix(const char *text, const char *prefix)
{
    return _strnicmp(text, prefix, strlen(prefix)) == 0;
}

static bool has_suffix(const char *text, const char *suffix)
{
    size_t length = strlen(text);
    size_t suffix_length = strlen(suffix);
    return length > suffix_length && _stricmp(text + length - suffix_length, suffix) == 0;
}

const char *classify_string(const char *text)
{
    if (has_prefix(text, "http://") || has_prefix(text, "https://") || has_prefix(text, "ftp://")) {
        return "url";
    }
    if (has_prefix(text, "HKEY_") || has_prefix(text, "SOFTWARE\\") || has_prefix(text, "SYSTEM\\CurrentControlSet")) {
        return "registry";
    }
    bool drive = isalpha((unsigned char)text[0]) && text[1] == ':' && (text[2] == '\\' || text[2] == '/');
    if (drive || has_prefix(text, "\\\\")) {
        return "path";
    }
    if (has_suffix(text, ".dll") || has_suffix(text, ".exe") || has_suffix(text, ".sys")) {
        return "file";
    }
    return "text";
}

void release_strings(string_list *list)
{
    free(list->items);
    memset(list, 0, sizeof(*list));
}
