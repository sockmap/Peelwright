#ifndef PEELWRIGHT_STRINGS_H
#define PEELWRIGHT_STRINGS_H

#include "model.h"

typedef struct found_string {
    size_t offset;
    size_t length;
    bool wide;
} found_string;

typedef struct string_list {
    found_string *items;
    size_t count;
    size_t capacity;
    size_t total;
    bool out_of_memory;
} string_list;

string_list find_strings(byte_view file, size_t minimum_length, size_t maximum_count);
void string_text(byte_view file, const found_string *found, char *output, size_t output_size);
const char *classify_string(const char *text);
void release_strings(string_list *list);

#endif
