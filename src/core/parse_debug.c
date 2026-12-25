#include "parse.h"

#include <string.h>

static byte_view debug_payload(const pw_image *image, uint32_t address, const pe_debug *entry)
{
    if (entry->raw_offset != 0) {
        return view_slice(image->file, entry->raw_offset, entry->size);
    }
    return address_view(image, address, entry->size);
}

static void read_codeview(pw_image *image, pe_debug *entry, byte_view payload)
{
    uint32_t signature = 0;
    size_t length = 0;
    if (!read_u32(payload, 0, &signature) || signature != 0x53445352 || !read_u32(payload, 20, &entry->age)) {
        return;
    }
    memcpy(entry->guid, payload.data + 4, sizeof(entry->guid));
    byte_view path = view_slice(payload, 24, MAX_NAME_LENGTH);
    while (length < path.size && path.data[length] != 0) {
        length++;
    }
    if (length == path.size) {
        add_note(image, "The debug symbol path has no terminator.");
    }
    path.size = length;
    entry->pdb_path = path;
    entry->has_codeview = true;
}

static void read_debug_entry(pw_image *image, byte_view table, uint64_t offset)
{
    pe_debug entry = {0};
    uint32_t address = 0;
    read_u32(table, offset + 4, &entry.timestamp);
    read_u32(table, offset + 12, &entry.type);
    read_u32(table, offset + 16, &entry.size);
    read_u32(table, offset + 20, &address);
    read_u32(table, offset + 24, &entry.raw_offset);
    byte_view payload = debug_payload(image, address, &entry);
    if (payload.size < entry.size) {
        add_note(image, "At least one debug entry points outside the file.");
    }
    if (entry.type == DEBUG_TYPE_CODEVIEW) {
        read_codeview(image, &entry, payload);
    } else if (entry.type == DEBUG_TYPE_REPRO) {
        image->reproducible = true;
    } else if (entry.type == DEBUG_TYPE_EX_CHARACTERISTICS) {
        image->has_ex_characteristics = read_u32(payload, 0, &image->ex_characteristics);
    }
    if (!grow_array((void **)&image->debug, &image->debug_capacity, image->debug_count, sizeof(entry))) {
        image->out_of_memory = true;
        return;
    }
    image->debug[image->debug_count++] = entry;
}

void parse_debug(pw_image *image)
{
    byte_view table = directory_view(image, DIRECTORY_DEBUG, "debug");
    uint32_t count = image->directories[DIRECTORY_DEBUG].size / 28;
    if (table.size == 0) {
        return;
    }
    if (count > MAX_DEBUG_ENTRIES) {
        add_note(image, "The debug directory is larger than the supported limit; the rest was skipped.");
        count = MAX_DEBUG_ENTRIES;
    }
    for (uint32_t i = 0; i < count && !image->out_of_memory; i++) {
        if (!view_contains(table, (uint64_t)i * 28, 28)) {
            add_note(image, "The debug directory is cut off.");
            return;
        }
        read_debug_entry(image, table, (uint64_t)i * 28);
    }
}

static bool read_pointer(const pw_image *image, byte_view view, uint64_t narrow, uint64_t wide, uint64_t *value)
{
    uint32_t low = 0;
    if (image->pe32_plus) {
        return read_u64(view, wide, value);
    }
    if (!read_u32(view, narrow, &low)) {
        return false;
    }
    *value = low;
    return true;
}

void parse_load_config(pw_image *image)
{
    pe_load_config *config = &image->load_config;
    byte_view view = directory_view(image, DIRECTORY_LOAD_CONFIG, "load configuration");
    if (view.size == 0) {
        return;
    }
    if (!read_u32(view, 0, &config->size)) {
        add_note(image, "The load configuration is cut off.");
        return;
    }
    config->present = true;
    if (config->size > view.size) {
        add_note(image, "The load configuration is cut off.");
    }
    view = view_slice(view, 0, config->size);
    config->has_cookie_field = read_pointer(image, view, 0x3C, 0x58, &config->cookie_address);
    config->has_seh_fields = read_pointer(image, view, 0x40, 0x60, &config->seh_table) &&
                             read_pointer(image, view, 0x44, 0x68, &config->seh_count);
    config->has_guard_fields = read_pointer(image, view, 0x48, 0x70, &config->guard_check_function) &&
                               read_pointer(image, view, 0x50, 0x80, &config->guard_table) &&
                               read_pointer(image, view, 0x54, 0x88, &config->guard_count) &&
                               read_u32(view, image->pe32_plus ? 0x90 : 0x58, &config->guard_flags);
}

static void read_callbacks(pw_image *image)
{
    pe_tls *tls = &image->tls;
    uint32_t address = 0;
    if (tls->callbacks_address == 0) {
        return;
    }
    if (!pointer_to_address(image, tls->callbacks_address, &address)) {
        add_note(image, "The TLS callback list points outside the image.");
        return;
    }
    byte_view list = address_view(image, address, UINT32_MAX);
    uint64_t width = image->pe32_plus ? 8 : 4;
    for (uint64_t i = 0;; i++) {
        uint64_t callback = 0;
        if (!read_pointer(image, list, i * width, i * width, &callback)) {
            add_note(image, "The TLS callback list has no terminator in the file data.");
            return;
        }
        if (callback == 0) {
            return;
        }
        if (tls->callback_count == MAX_TLS_CALLBACKS) {
            add_note(image, "Only the first %u TLS callbacks were read.", MAX_TLS_CALLBACKS);
            return;
        }
        tls->callbacks[tls->callback_count++] = callback;
    }
}

void parse_tls(pw_image *image)
{
    pe_tls *tls = &image->tls;
    byte_view view = directory_view(image, DIRECTORY_TLS, "TLS");
    if (view.size == 0) {
        return;
    }
    if (!read_pointer(image, view, 0, 0, &tls->data_start) || !read_pointer(image, view, 4, 8, &tls->data_end) ||
        !read_pointer(image, view, 8, 16, &tls->index_address) ||
        !read_pointer(image, view, 12, 24, &tls->callbacks_address) ||
        !read_u32(view, image->pe32_plus ? 32 : 16, &tls->zero_fill)) {
        add_note(image, "The TLS directory is cut off.");
        return;
    }
    tls->present = true;
    read_callbacks(image);
}
