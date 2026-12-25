#include "checks.h"
#include "render.h"
#include "strings.h"

#include <stdio.h>
#include <time.h>

void format_timestamp(uint32_t timestamp, char output[32])
{
    __time64_t seconds = timestamp;
    struct tm utc = {0};
    _gmtime64_s(&utc, &seconds);
    snprintf(output, 32, "%04d-%02d-%02dT%02d:%02d:%02dZ", utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday, utc.tm_hour,
             utc.tm_min, utc.tm_sec);
}

void format_guid(const uint8_t guid[16], char output[40])
{
    snprintf(output, 40, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", guid[3], guid[2],
             guid[1], guid[0], guid[5], guid[4], guid[7], guid[6], guid[8], guid[9], guid[10], guid[11], guid[12],
             guid[13], guid[14], guid[15]);
}

void put_resource_key(text_buffer *out, const pe_resource_key *key, bool is_type, code_point_sink sink)
{
    const char *known = is_type && !key->named ? resource_type_name(key->id) : NULL;
    if (key->named) {
        text_put_utf16(out, key->name, sink);
    } else if (known != NULL) {
        text_puts(out, known);
    } else {
        text_format(out, "#%u", key->id);
    }
}

void put_permissions(text_buffer *out, uint32_t characteristics)
{
    text_puts(out, (characteristics & SECTION_READ) != 0 ? "R" : "-");
    text_puts(out, (characteristics & SECTION_WRITE) != 0 ? "W" : "-");
    text_puts(out, (characteristics & SECTION_EXECUTE) != 0 ? "X" : "-");
}

void json_flags(json_writer *json, flag_table table, uint32_t value)
{
    json_open(json, '[');
    for (size_t i = 0; i < table.count; i++) {
        if ((value & table.items[i].mask) != 0) {
            json_string(json, table.items[i].name);
        }
    }
    json_close(json, ']');
}

static void number_field(json_writer *json, const char *key, uint64_t value)
{
    json_key(json, key);
    json_unsigned(json, value);
}

static void hex_field(json_writer *json, const char *key, uint64_t value)
{
    json_key(json, key);
    json_hex(json, value);
}

static void text_field(json_writer *json, const char *key, const char *value)
{
    json_key(json, key);
    json_string(json, value);
}

static void bytes_field(json_writer *json, const char *key, byte_view value)
{
    json_key(json, key);
    json_bytes(json, value);
}

static void bool_field(json_writer *json, const char *key, bool value)
{
    json_key(json, key);
    json_bool(json, value);
}

static void version_field(json_writer *json, const char *key, const uint16_t version[2])
{
    char text[16];
    snprintf(text, sizeof(text), "%u.%u", version[0], version[1]);
    text_field(json, key, text);
}

void json_tool(json_writer *json, const char *kind)
{
    number_field(json, "schema", 1);
    text_field(json, "kind", kind);
    json_key(json, "tool");
    json_open(json, '{');
    text_field(json, "name", "Peelwright");
    text_field(json, "version", pw_version());
    json_close(json, '}');
}

void json_checks(json_writer *json, const pw_image *image)
{
    json_open(json, '[');
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        json_open(json, '{');
        text_field(json, "id", check_texts[i].id);
        text_field(json, "title", check_texts[i].title);
        text_field(json, "status", check_status_name(image->checks[i].status));
        text_field(json, "detail", image->checks[i].detail);
        text_field(json, "why", check_texts[i].why);
        text_field(json, "fix", check_texts[i].fix);
        json_close(json, '}');
    }
    json_close(json, ']');
}

static void check_id_list(json_writer *json, const char *key, uint32_t mask)
{
    json_key(json, key);
    json_open(json, '[');
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        if ((mask & (1u << i)) != 0) {
            json_string(json, check_texts[i].id);
        }
    }
    json_close(json, ']');
}

void json_policy(json_writer *json, uint32_t required, uint32_t violations)
{
    json_key(json, "policy");
    if (required == 0) {
        json_null(json);
        return;
    }
    json_open(json, '{');
    check_id_list(json, "required", required);
    check_id_list(json, "violations", violations);
    bool_field(json, "satisfied", violations == 0);
    json_close(json, '}');
}

static void write_file(json_writer *json, const pw_image *image)
{
    json_key(json, "file");
    json_open(json, '{');
    text_field(json, "path", image->label);
    number_field(json, "size", image->file.size);
    text_field(json, "sha256", image->sha256);
    json_close(json, '}');
}

static void write_headers(json_writer *json, const pw_image *image)
{
    char timestamp[32];
    char linker[16];
    format_timestamp(image->timestamp, timestamp);
    snprintf(linker, sizeof(linker), "%u.%02u", image->linker_major, image->linker_minor);
    json_key(json, "headers");
    json_open(json, '{');
    text_field(json, "format", image->pe32_plus ? "PE32+" : "PE32");
    text_field(json, "machine", machine_name(image->machine));
    hex_field(json, "machineValue", image->machine);
    text_field(json, "subsystem", subsystem_name(image->subsystem));
    number_field(json, "subsystemValue", image->subsystem);
    number_field(json, "timestamp", image->timestamp);
    text_field(json, "timestampUtc", timestamp);
    bool_field(json, "reproducible", image->reproducible);
    hex_field(json, "imageBase", image->image_base);
    number_field(json, "entryPoint", image->entry_point);
    number_field(json, "imageSize", image->image_size);
    number_field(json, "headersSize", image->headers_size);
    number_field(json, "sectionAlignment", image->section_alignment);
    number_field(json, "fileAlignment", image->file_alignment);
    text_field(json, "linkerVersion", linker);
    version_field(json, "osVersion", image->os_version);
    version_field(json, "imageVersion", image->image_version);
    version_field(json, "subsystemVersion", image->subsystem_version);
    number_field(json, "storedChecksum", image->stored_checksum);
    number_field(json, "computedChecksum", image->computed_checksum);
    number_field(json, "characteristicsValue", image->characteristics);
    json_key(json, "characteristics");
    json_flags(json, file_flag_names, image->characteristics);
    number_field(json, "dllCharacteristicsValue", image->dll_characteristics);
    json_key(json, "dllCharacteristics");
    json_flags(json, dll_flag_names, image->dll_characteristics);
    json_key(json, "extendedDllCharacteristics");
    json_flags(json, dll_ex_flag_names, image->ex_characteristics);
    json_close(json, '}');
}

static void write_directories(json_writer *json, const pw_image *image)
{
    json_key(json, "directories");
    json_open(json, '[');
    for (unsigned i = 0; i < DIRECTORY_COUNT; i++) {
        if (image->directories[i].address == 0 && image->directories[i].size == 0) {
            continue;
        }
        json_open(json, '{');
        number_field(json, "index", i);
        text_field(json, "name", directory_name(i));
        number_field(json, "address", image->directories[i].address);
        number_field(json, "size", image->directories[i].size);
        json_close(json, '}');
    }
    json_close(json, ']');
}

static void write_sections(json_writer *json, const pw_image *image)
{
    json_key(json, "sections");
    json_open(json, '[');
    for (size_t i = 0; i < image->section_count; i++) {
        const pe_section_entry *section = &image->sections[i];
        json_open(json, '{');
        bytes_field(json, "name", section->name);
        number_field(json, "virtualAddress", section->virtual_address);
        number_field(json, "virtualSize", section->virtual_size);
        number_field(json, "rawOffset", section->raw_offset);
        number_field(json, "rawSize", section->raw_size);
        number_field(json, "characteristicsValue", section->characteristics);
        json_key(json, "characteristics");
        json_flags(json, section_flag_names, section->characteristics);
        json_key(json, "entropy");
        if (section->measured) {
            json_decimal(json, section->entropy);
        } else {
            json_null(json);
        }
        json_close(json, '}');
    }
    json_close(json, ']');
}

static void write_import(json_writer *json, const pe_import *entry)
{
    json_open(json, '{');
    json_key(json, "name");
    if (entry->by_ordinal) {
        json_null(json);
        number_field(json, "ordinal", entry->ordinal);
    } else {
        json_bytes(json, entry->name);
        number_field(json, "hint", entry->hint);
    }
    json_close(json, '}');
}

static void write_imports(json_writer *json, const pw_image *image)
{
    json_key(json, "imports");
    json_open(json, '[');
    for (size_t i = 0; i < image->library_count; i++) {
        const pe_library *library = &image->libraries[i];
        json_open(json, '{');
        bytes_field(json, "library", library->name);
        bool_field(json, "delayed", library->delayed);
        bool_field(json, "bound", library->bound);
        json_key(json, "functions");
        json_open(json, '[');
        for (size_t j = 0; j < library->import_count; j++) {
            write_import(json, &image->imports[library->first_import + j]);
        }
        json_close(json, ']');
        json_close(json, '}');
    }
    json_close(json, ']');
}

static void write_exports(json_writer *json, const pw_image *image)
{
    json_key(json, "exports");
    json_open(json, '{');
    bytes_field(json, "module", image->export_module);
    json_key(json, "entries");
    json_open(json, '[');
    for (size_t i = 0; i < image->export_count; i++) {
        const pe_export *entry = &image->exports[i];
        json_open(json, '{');
        number_field(json, "ordinal", entry->ordinal);
        number_field(json, "address", entry->address);
        json_key(json, "name");
        if (entry->name.size != 0) {
            json_bytes(json, entry->name);
        } else {
            json_null(json);
        }
        json_key(json, "forwarder");
        if (entry->forwarder.size != 0) {
            json_bytes(json, entry->forwarder);
        } else {
            json_null(json);
        }
        json_close(json, '}');
    }
    json_close(json, ']');
    json_close(json, '}');
}

static void write_resource_key(json_writer *json, const char *field, const pe_resource_key *key, bool is_type)
{
    json_key(json, field);
    text_puts(json->out, "\"");
    put_resource_key(json->out, key, is_type, text_put_json);
    text_puts(json->out, "\"");
    json->needs_comma = true;
}

static void write_resources(json_writer *json, const pw_image *image)
{
    json_key(json, "resources");
    json_open(json, '[');
    for (size_t i = 0; i < image->resource_count; i++) {
        const pe_resource *resource = &image->resources[i];
        json_open(json, '{');
        write_resource_key(json, "type", &resource->path[0], true);
        write_resource_key(json, "name", &resource->path[1], false);
        number_field(json, "language", resource->path[2].named ? 0 : resource->path[2].id);
        number_field(json, "codePage", resource->code_page);
        number_field(json, "address", resource->address);
        number_field(json, "size", resource->size);
        json_close(json, '}');
    }
    json_close(json, ']');
}

static void four_part_version(json_writer *json, const char *key, const uint16_t version[4])
{
    char text[32];
    snprintf(text, sizeof(text), "%u.%u.%u.%u", version[0], version[1], version[2], version[3]);
    text_field(json, key, text);
}

static void write_version(json_writer *json, const pw_image *image)
{
    const pe_version *version = &image->version;
    json_key(json, "version");
    if (!version->present) {
        json_null(json);
        return;
    }
    json_open(json, '{');
    if (version->has_fixed) {
        four_part_version(json, "fileVersion", version->file_version);
        four_part_version(json, "productVersion", version->product_version);
        number_field(json, "fileFlags", version->file_flags);
    }
    json_key(json, "strings");
    json_open(json, '[');
    for (size_t i = 0; i < version->string_count; i++) {
        json_open(json, '{');
        json_key(json, "key");
        json_utf16(json, version->strings[i].key);
        json_key(json, "value");
        json_utf16(json, version->strings[i].value);
        json_close(json, '}');
    }
    json_close(json, ']');
    json_close(json, '}');
}

static void write_debug(json_writer *json, const pw_image *image)
{
    json_key(json, "debug");
    json_open(json, '[');
    for (size_t i = 0; i < image->debug_count; i++) {
        const pe_debug *entry = &image->debug[i];
        json_open(json, '{');
        number_field(json, "typeValue", entry->type);
        text_field(json, "type", debug_type_name(entry->type));
        number_field(json, "timestamp", entry->timestamp);
        number_field(json, "size", entry->size);
        number_field(json, "rawOffset", entry->raw_offset);
        if (entry->has_codeview) {
            char guid[40];
            format_guid(entry->guid, guid);
            text_field(json, "guid", guid);
            number_field(json, "age", entry->age);
            bytes_field(json, "pdbPath", entry->pdb_path);
        }
        json_close(json, '}');
    }
    json_close(json, ']');
}

static void write_load_config(json_writer *json, const pw_image *image)
{
    const pe_load_config *config = &image->load_config;
    json_key(json, "loadConfig");
    if (!config->present) {
        json_null(json);
        return;
    }
    json_open(json, '{');
    number_field(json, "size", config->size);
    hex_field(json, "securityCookie", config->cookie_address);
    hex_field(json, "seHandlerTable", config->seh_table);
    number_field(json, "seHandlerCount", config->seh_count);
    hex_field(json, "guardCheckFunction", config->guard_check_function);
    hex_field(json, "guardFunctionTable", config->guard_table);
    number_field(json, "guardFunctionCount", config->guard_count);
    number_field(json, "guardFlagsValue", config->guard_flags);
    json_key(json, "guardFlags");
    json_flags(json, guard_flag_names, config->guard_flags);
    json_close(json, '}');
}

static void write_tls(json_writer *json, const pw_image *image)
{
    const pe_tls *tls = &image->tls;
    json_key(json, "tls");
    if (!tls->present) {
        json_null(json);
        return;
    }
    json_open(json, '{');
    hex_field(json, "dataStart", tls->data_start);
    hex_field(json, "dataEnd", tls->data_end);
    hex_field(json, "indexAddress", tls->index_address);
    number_field(json, "zeroFill", tls->zero_fill);
    json_key(json, "callbacks");
    json_open(json, '[');
    for (size_t i = 0; i < tls->callback_count; i++) {
        json_hex(json, tls->callbacks[i]);
    }
    json_close(json, ']');
    json_close(json, '}');
}

static void write_relocations(json_writer *json, const pw_image *image)
{
    const pe_relocations *relocations = &image->relocations;
    json_key(json, "relocations");
    if (!relocations->present) {
        json_null(json);
        return;
    }
    json_open(json, '{');
    number_field(json, "blocks", relocations->blocks);
    number_field(json, "entries", relocations->entries);
    json_key(json, "types");
    json_open(json, '[');
    for (unsigned i = 0; i < RELOCATION_TYPES; i++) {
        if (relocations->types[i] != 0) {
            json_open(json, '{');
            number_field(json, "type", i);
            text_field(json, "name", relocation_type_name(image->machine, i));
            number_field(json, "count", relocations->types[i]);
            json_close(json, '}');
        }
    }
    json_close(json, ']');
    json_close(json, '}');
}

static void write_rich(json_writer *json, const pw_image *image)
{
    json_key(json, "rich");
    if (!image->rich.present) {
        json_null(json);
        return;
    }
    json_open(json, '{');
    hex_field(json, "key", image->rich.key);
    bool_field(json, "checksumValid", image->rich.checksum_valid);
    json_key(json, "entries");
    json_open(json, '[');
    for (size_t i = 0; i < image->rich.entry_count; i++) {
        const pe_rich_entry *entry = &image->rich.entries[i];
        const char *name = rich_product_name(entry->product);
        json_open(json, '{');
        number_field(json, "product", entry->product);
        json_key(json, "name");
        if (name != NULL) {
            json_string(json, name);
        } else {
            json_null(json);
        }
        number_field(json, "build", entry->build);
        number_field(json, "count", entry->count);
        json_close(json, '}');
    }
    json_close(json, ']');
    json_close(json, '}');
}

static void write_clr(json_writer *json, const pw_image *image)
{
    uint16_t runtime[2] = {image->clr.major, image->clr.minor};
    json_key(json, "dotnet");
    if (!image->clr.present) {
        json_null(json);
        return;
    }
    json_open(json, '{');
    version_field(json, "headerVersion", runtime);
    bytes_field(json, "metadataVersion", image->clr.version);
    number_field(json, "flagsValue", image->clr.flags);
    json_key(json, "flags");
    json_flags(json, clr_flag_names, image->clr.flags);
    json_close(json, '}');
}

static void write_overlay(json_writer *json, const pw_image *image)
{
    json_key(json, "overlay");
    if (!image->has_overlay) {
        json_null(json);
        return;
    }
    json_open(json, '{');
    number_field(json, "offset", image->overlay_offset);
    number_field(json, "size", image->overlay_size);
    json_key(json, "entropy");
    json_decimal(json, image->overlay_entropy);
    json_close(json, '}');
}

static void write_certificates(json_writer *json, const pw_image *image)
{
    json_key(json, "certificates");
    json_open(json, '[');
    for (size_t i = 0; i < image->certificate_count; i++) {
        const pe_certificate *entry = &image->certificates[i];
        json_open(json, '{');
        number_field(json, "offset", entry->offset);
        number_field(json, "length", entry->length);
        hex_field(json, "revision", entry->revision);
        text_field(json, "type", certificate_type_name(entry->type));
        bool_field(json, "verified", false);
        json_close(json, '}');
    }
    json_close(json, ']');
}

static void write_notes(json_writer *json, const pw_image *image)
{
    json_key(json, "notes");
    json_open(json, '[');
    for (size_t i = 0; i < image->note_count; i++) {
        json_string(json, image->notes[i]);
    }
    json_close(json, ']');
}

static void write_entropy_map(json_writer *json, const pw_image *image)
{
    json_key(json, "entropyMap");
    json_open(json, '{');
    number_field(json, "cellSize", image->entropy_cell_size);
    json_key(json, "cells");
    json_open(json, '[');
    for (size_t i = 0; i < image->entropy_map_count; i++) {
        json_decimal(json, image->entropy_map[i]);
    }
    json_close(json, ']');
    json_close(json, '}');
}

static bool write_strings(json_writer *json, const pw_image *image, const render_options *options)
{
    char text[1025];
    json_key(json, "strings");
    if (!options->include_strings) {
        json_null(json);
        return true;
    }
    string_list list = find_strings(image->file, options->minimum_string_length, options->maximum_strings);
    json_open(json, '{');
    number_field(json, "minimumLength", options->minimum_string_length);
    number_field(json, "total", list.total);
    json_key(json, "items");
    json_open(json, '[');
    for (size_t i = 0; i < list.count; i++) {
        string_text(image->file, &list.items[i], text, sizeof(text));
        json_open(json, '{');
        number_field(json, "offset", list.items[i].offset);
        text_field(json, "encoding", list.items[i].wide ? "utf-16" : "ascii");
        text_field(json, "category", classify_string(text));
        text_field(json, "text", text);
        json_close(json, '}');
    }
    json_close(json, ']');
    json_close(json, '}');
    bool complete = !list.out_of_memory;
    release_strings(&list);
    return complete;
}

bool render_report_json(const pw_image *image, const render_options *options, text_buffer *out)
{
    json_writer json = {out, false};
    json_open(&json, '{');
    json_tool(&json, "file");
    write_file(&json, image);
    json_policy(&json, options->required_checks, pw_policy_violations(image, options->required_checks));
    json_key(&json, "checks");
    json_checks(&json, image);
    write_headers(&json, image);
    write_directories(&json, image);
    write_sections(&json, image);
    write_imports(&json, image);
    write_exports(&json, image);
    write_resources(&json, image);
    write_version(&json, image);
    json_key(&json, "manifest");
    if (image->manifest.size != 0) {
        json_bytes(&json, image->manifest);
    } else {
        json_null(&json);
    }
    write_debug(&json, image);
    write_load_config(&json, image);
    write_tls(&json, image);
    write_relocations(&json, image);
    write_rich(&json, image);
    write_clr(&json, image);
    write_overlay(&json, image);
    write_certificates(&json, image);
    write_notes(&json, image);
    write_entropy_map(&json, image);
    bool complete = write_strings(&json, image, options);
    json_close(&json, '}');
    text_puts(out, "\n");
    return complete && !out->failed;
}
