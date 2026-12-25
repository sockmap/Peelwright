#include "parse.h"

#include <stdlib.h>

typedef struct export_tables {
    byte_view functions;
    byte_view names;
    byte_view ordinals;
    uint32_t function_count;
    uint32_t name_count;
    pe_directory directory;
} export_tables;

static void add_export(pw_image *image, const export_tables *tables, uint32_t index, byte_view name)
{
    uint32_t address = 0;
    if (!read_u32(tables->functions, (uint64_t)index * 4, &address) || (address == 0 && name.size == 0)) {
        return;
    }
    if (!grow_array((void **)&image->exports, &image->export_capacity, image->export_count,
                    sizeof(*image->exports))) {
        image->out_of_memory = true;
        return;
    }
    pe_export entry = {0};
    entry.name = name;
    entry.ordinal = image->export_base + index;
    entry.address = address;
    if (address >= tables->directory.address && address - tables->directory.address < tables->directory.size) {
        entry.forwarder = address_string(image, address);
    }
    image->exports[image->export_count++] = entry;
}

static void read_named_exports(pw_image *image, const export_tables *tables, uint8_t *named)
{
    for (uint32_t i = 0; i < tables->name_count && !image->out_of_memory; i++) {
        uint32_t name_address = 0;
        uint16_t index = 0;
        if (!read_u32(tables->names, (uint64_t)i * 4, &name_address) ||
            !read_u16(tables->ordinals, (uint64_t)i * 2, &index)) {
            add_note(image, "The export name table is cut off.");
            return;
        }
        if (index >= tables->function_count) {
            add_note(image, "At least one export name refers to a function that does not exist.");
            continue;
        }
        named[index] = 1;
        add_export(image, tables, index, address_string(image, name_address));
    }
}

void parse_exports(pw_image *image)
{
    byte_view header = directory_view(image, DIRECTORY_EXPORT, "export");
    export_tables tables = {0};
    byte_view unnamed = {NULL, 0};
    uint32_t fields[7] = {0};
    if (header.size == 0) {
        return;
    }
    for (size_t i = 0; i < 7; i++) {
        if (!read_u32(header, 12 + i * 4, &fields[i])) {
            add_note(image, "The export directory is cut off.");
            return;
        }
    }
    image->export_module = address_string(image, fields[0]);
    image->export_base = fields[1];
    tables.function_count = fields[2];
    tables.name_count = fields[3];
    tables.functions = address_view(image, fields[4], UINT32_MAX);
    tables.names = address_view(image, fields[5], UINT32_MAX);
    tables.ordinals = address_view(image, fields[6], UINT32_MAX);
    tables.directory = image->directories[DIRECTORY_EXPORT];
    if (tables.function_count > MAX_EXPORTS || tables.name_count > MAX_EXPORTS) {
        add_note(image, "The export table is larger than the supported limit; the rest was skipped.");
        tables.function_count = tables.function_count > MAX_EXPORTS ? MAX_EXPORTS : tables.function_count;
        tables.name_count = tables.name_count > MAX_EXPORTS ? MAX_EXPORTS : tables.name_count;
    }
    if ((uint64_t)tables.function_count * 4 > tables.functions.size) {
        add_note(image, "The export address table is cut off.");
        tables.function_count = (uint32_t)(tables.functions.size / 4);
    }
    if (tables.function_count == 0) {
        return;
    }
    uint8_t *named = calloc(tables.function_count, 1);
    if (named == NULL) {
        image->out_of_memory = true;
        return;
    }
    read_named_exports(image, &tables, named);
    for (uint32_t i = 0; i < tables.function_count && !image->out_of_memory; i++) {
        if (!named[i]) {
            add_export(image, &tables, i, unnamed);
        }
    }
    free(named);
}
