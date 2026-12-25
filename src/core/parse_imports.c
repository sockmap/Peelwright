#include "parse.h"

#include <stdlib.h>

static bool add_import(pw_image *image, pe_import entry)
{
    if (!grow_array((void **)&image->imports, &image->import_capacity, image->import_count, sizeof(entry))) {
        image->out_of_memory = true;
        return false;
    }
    image->imports[image->import_count++] = entry;
    return true;
}

static pe_library *add_library(pw_image *image)
{
    if (!grow_array((void **)&image->libraries, &image->library_capacity, image->library_count,
                    sizeof(*image->libraries))) {
        image->out_of_memory = true;
        return NULL;
    }
    pe_library *library = &image->libraries[image->library_count++];
    *library = (pe_library){0};
    library->first_import = image->import_count;
    return library;
}

static bool read_thunk(const pw_image *image, byte_view table, uint64_t index, uint64_t *value)
{
    uint32_t narrow = 0;
    if (image->pe32_plus) {
        return read_u64(table, index * 8, value);
    }
    if (!read_u32(table, index * 4, &narrow)) {
        return false;
    }
    *value = narrow;
    return true;
}

static void read_thunks(pw_image *image, pe_library *library, uint32_t table_address, bool pointers)
{
    byte_view table = address_view(image, table_address, UINT32_MAX);
    uint64_t ordinal_flag = image->pe32_plus ? 1ULL << 63 : 1ULL << 31;
    uint64_t value = 0;
    uint64_t index = 0;
    for (;; index++) {
        if (!read_thunk(image, table, index, &value)) {
            add_note(image, "An import name table ends without a terminator.");
            return;
        }
        if (value == 0) {
            return;
        }
        if (image->import_count >= MAX_IMPORTS) {
            add_note(image, "Only the first %u imported functions were read.", MAX_IMPORTS);
            return;
        }
        pe_import entry = {0};
        uint32_t name_address = (uint32_t)value;
        if (value & ordinal_flag) {
            entry.by_ordinal = true;
            entry.ordinal = (uint16_t)value;
        } else {
            if (pointers && !pointer_to_address(image, value, &name_address)) {
                name_address = 0;
            }
            byte_view hint = address_view(image, name_address, 2);
            if ((!pointers && value > UINT32_MAX) || !read_u16(hint, 0, &entry.hint)) {
                add_note(image, "At least one imported function name points outside the file data.");
            } else {
                entry.name = address_string(image, name_address + 2);
            }
        }
        if (!add_import(image, entry)) {
            return;
        }
        library->import_count++;
    }
}

void parse_imports(pw_image *image)
{
    byte_view table = directory_view(image, DIRECTORY_IMPORT, "import");
    if (table.size == 0) {
        return;
    }
    for (uint64_t offset = 0;; offset += 20) {
        uint32_t names = 0;
        uint32_t stamp = 0;
        uint32_t name = 0;
        uint32_t addresses = 0;
        if (!read_u32(table, offset, &names) || !read_u32(table, offset + 4, &stamp) ||
            !read_u32(table, offset + 12, &name) || !read_u32(table, offset + 16, &addresses)) {
            add_note(image, "The import table ends without a terminator.");
            return;
        }
        if (name == 0 || addresses == 0) {
            return;
        }
        if (image->library_count >= MAX_LIBRARIES || image->import_count >= MAX_IMPORTS) {
            add_note(image, "The import table is larger than the supported limit; the rest was skipped.");
            return;
        }
        pe_library *library = add_library(image);
        if (library == NULL) {
            return;
        }
        library->name = address_string(image, name);
        library->bound = stamp != 0;
        read_thunks(image, library, names != 0 ? names : addresses, false);
        if (image->out_of_memory) {
            return;
        }
    }
}

static uint32_t delay_address(const pw_image *image, uint32_t value, bool pointers)
{
    uint32_t address = 0;
    if (!pointers) {
        return value;
    }
    return pointer_to_address(image, value, &address) ? address : 0;
}

void parse_delay_imports(pw_image *image)
{
    byte_view table = directory_view(image, DIRECTORY_DELAY_IMPORT, "delay import");
    if (table.size == 0) {
        return;
    }
    for (uint64_t offset = 0;; offset += 32) {
        uint32_t attributes = 0;
        uint32_t name = 0;
        uint32_t names = 0;
        if (!read_u32(table, offset, &attributes) || !read_u32(table, offset + 4, &name) ||
            !read_u32(table, offset + 16, &names) || !view_contains(table, offset, 32)) {
            add_note(image, "The delay import table ends without a terminator.");
            return;
        }
        if (name == 0) {
            return;
        }
        if (image->library_count >= MAX_LIBRARIES || image->import_count >= MAX_IMPORTS) {
            add_note(image, "The import table is larger than the supported limit; the rest was skipped.");
            return;
        }
        bool pointers = (attributes & 1) == 0;
        pe_library *library = add_library(image);
        if (library == NULL) {
            return;
        }
        library->delayed = true;
        library->name = address_string(image, delay_address(image, name, pointers));
        read_thunks(image, library, delay_address(image, names, pointers), pointers);
        if (image->out_of_memory) {
            return;
        }
    }
}
