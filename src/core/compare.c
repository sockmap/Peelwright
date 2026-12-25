#include "checks.h"
#include "parse.h"
#include "render.h"

#include <stdlib.h>
#include <string.h>

typedef struct fact {
    size_t key;
    size_t value;
} fact;

typedef struct fact_list {
    text_buffer text;
    fact *items;
    size_t count;
    size_t capacity;
    bool failed;
} fact_list;

typedef struct sorted_fact {
    const char *key;
    const char *value;
} sorted_fact;

typedef struct category {
    const char *id;
    const char *title;
    void (*collect)(const pw_image *image, fact_list *facts);
} category;

typedef struct comparison {
    pw_format format;
    text_buffer *out;
    json_writer json;
    bool wrote_title;
    const char *title;
    size_t differences;
} comparison;

static void begin_fact(fact_list *facts)
{
    if (!grow_array((void **)&facts->items, &facts->capacity, facts->count, sizeof(*facts->items))) {
        facts->failed = true;
        return;
    }
    facts->items[facts->count].key = facts->text.length;
}

static void begin_value_text(fact_list *facts)
{
    text_append(&facts->text, "\0", 1);
    if (!facts->failed) {
        facts->items[facts->count].value = facts->text.length;
    }
}

static void end_fact(fact_list *facts)
{
    text_append(&facts->text, "\0", 1);
    if (!facts->failed) {
        facts->count++;
    }
}

static void add_number(fact_list *facts, const char *key, const char *format, unsigned long long value)
{
    begin_fact(facts);
    text_puts(&facts->text, key);
    begin_value_text(facts);
    text_format(&facts->text, format, value);
    end_fact(facts);
}

static void add_text(fact_list *facts, const char *key, const char *value)
{
    begin_fact(facts);
    text_puts(&facts->text, key);
    begin_value_text(facts);
    text_puts(&facts->text, value);
    end_fact(facts);
}

static void collect_checks(const pw_image *image, fact_list *facts)
{
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        add_text(facts, check_texts[i].id, check_status_name(image->checks[i].status));
    }
}

static void add_flag_facts(fact_list *facts, const char *prefix, flag_table table, uint32_t value)
{
    for (size_t i = 0; i < table.count; i++) {
        if ((value & table.items[i].mask) != 0) {
            begin_fact(facts);
            text_format(&facts->text, "%s %s", prefix, table.items[i].name);
            begin_value_text(facts);
            end_fact(facts);
        }
    }
}

static void collect_headers(const pw_image *image, fact_list *facts)
{
    char timestamp[32];
    format_timestamp(image->timestamp, timestamp);
    add_text(facts, "Format", image->pe32_plus ? "PE32+" : "PE32");
    add_text(facts, "Machine", machine_name(image->machine));
    add_text(facts, "Subsystem", subsystem_name(image->subsystem));
    add_text(facts, "SHA-256", image->sha256);
    add_number(facts, "File size", "%llu", image->file.size);
    add_number(facts, "Image size", "%llu", image->image_size);
    add_number(facts, "Image base", "0x%llx", image->image_base);
    add_number(facts, "Entry point", "0x%llx", image->entry_point);
    add_number(facts, "Checksum", "0x%08llx", image->stored_checksum);
    if (image->reproducible) {
        add_number(facts, "Timestamp", "0x%08llx (reproducible build)", image->timestamp);
    } else {
        add_text(facts, "Timestamp", timestamp);
    }
    begin_fact(facts);
    text_puts(&facts->text, "Linker version");
    begin_value_text(facts);
    text_format(&facts->text, "%u.%02u", image->linker_major, image->linker_minor);
    end_fact(facts);
    add_number(facts, "Overlay size", "%llu", image->overlay_size);
    add_number(facts, "Certificate entries", "%llu", image->certificate_count);
    add_number(facts, "TLS callbacks", "%llu", image->tls.callback_count);
    add_flag_facts(facts, "File flag", file_flag_names, image->characteristics);
    add_flag_facts(facts, "DLL flag", dll_flag_names, image->dll_characteristics);
    add_flag_facts(facts, "Extended DLL flag", dll_ex_flag_names, image->ex_characteristics);
    add_flag_facts(facts, "Guard flag", guard_flag_names, image->load_config.guard_flags);
}

static bool same_bytes(byte_view a, byte_view b)
{
    return a.size == b.size && (a.size == 0 || memcmp(a.data, b.data, a.size) == 0);
}

static size_t earlier_sections_with_name(const pw_image *image, size_t index)
{
    size_t count = 0;
    for (size_t i = 0; i < index; i++) {
        if (same_bytes(image->sections[i].name, image->sections[index].name)) {
            count++;
        }
    }
    return count;
}

static void collect_sections(const pw_image *image, fact_list *facts)
{
    for (size_t i = 0; i < image->section_count; i++) {
        const pe_section_entry *section = &image->sections[i];
        size_t earlier = earlier_sections_with_name(image, i);
        begin_fact(facts);
        text_put_bytes(&facts->text, view_slice(section->name, 0, 256), text_put_visible);
        if (earlier != 0) {
            text_format(&facts->text, " (%zu)", earlier + 1);
        }
        begin_value_text(facts);
        put_permissions(&facts->text, section->characteristics);
        text_format(&facts->text, ", %u bytes", section->raw_size);
        if (section->measured) {
            text_puts(&facts->text, ", entropy ");
            text_put_decimal(&facts->text, section->entropy);
            text_format(&facts->text, ", content %016llx", (unsigned long long)section->fingerprint);
        }
        end_fact(facts);
    }
}

static void collect_imports(const pw_image *image, fact_list *facts)
{
    for (size_t i = 0; i < image->library_count; i++) {
        const pe_library *library = &image->libraries[i];
        for (size_t j = 0; j < library->import_count; j++) {
            const pe_import *entry = &image->imports[library->first_import + j];
            begin_fact(facts);
            text_put_bytes(&facts->text, view_slice(library->name, 0, 256), text_put_visible);
            text_puts(&facts->text, " ! ");
            if (entry->by_ordinal) {
                text_format(&facts->text, "#%u", entry->ordinal);
            } else {
                text_put_bytes(&facts->text, entry->name, text_put_visible);
            }
            begin_value_text(facts);
            text_puts(&facts->text, library->delayed ? "delay loaded" : "loaded at start");
            end_fact(facts);
        }
    }
}

static void collect_exports(const pw_image *image, fact_list *facts)
{
    for (size_t i = 0; i < image->export_count; i++) {
        const pe_export *entry = &image->exports[i];
        begin_fact(facts);
        if (entry->name.size != 0) {
            text_put_bytes(&facts->text, entry->name, text_put_visible);
        } else {
            text_format(&facts->text, "#%u", entry->ordinal);
        }
        begin_value_text(facts);
        text_format(&facts->text, "ordinal %u", entry->ordinal);
        if (entry->forwarder.size != 0) {
            text_puts(&facts->text, ", forwards to ");
            text_put_bytes(&facts->text, entry->forwarder, text_put_visible);
        }
        end_fact(facts);
    }
}

static void collect_resources(const pw_image *image, fact_list *facts)
{
    for (size_t i = 0; i < image->resource_count; i++) {
        const pe_resource *resource = &image->resources[i];
        begin_fact(facts);
        put_resource_key(&facts->text, &resource->path[0], true, text_put_visible);
        text_puts(&facts->text, " / ");
        put_resource_key(&facts->text, &resource->path[1], false, text_put_visible);
        text_puts(&facts->text, " / ");
        put_resource_key(&facts->text, &resource->path[2], false, text_put_visible);
        begin_value_text(facts);
        text_format(&facts->text, "%u bytes", resource->size);
        if (resource->measured) {
            text_format(&facts->text, ", content %016llx", (unsigned long long)resource->fingerprint);
        }
        end_fact(facts);
    }
}

static void collect_version(const pw_image *image, fact_list *facts)
{
    for (size_t i = 0; i < image->version.string_count; i++) {
        begin_fact(facts);
        text_put_utf16(&facts->text, image->version.strings[i].key, text_put_visible);
        begin_value_text(facts);
        text_put_utf16(&facts->text, image->version.strings[i].value, text_put_visible);
        end_fact(facts);
    }
}

static void collect_debug(const pw_image *image, fact_list *facts)
{
    for (size_t i = 0; i < image->debug_count; i++) {
        const pe_debug *entry = &image->debug[i];
        begin_fact(facts);
        text_puts(&facts->text, debug_type_name(entry->type));
        begin_value_text(facts);
        if (entry->has_codeview) {
            char guid[40];
            format_guid(entry->guid, guid);
            text_format(&facts->text, "%s, age %u, ", guid, entry->age);
            text_put_bytes(&facts->text, entry->pdb_path, text_put_visible);
        } else {
            text_format(&facts->text, "%u bytes", entry->size);
        }
        end_fact(facts);
    }
}

static int order_facts(const void *left, const void *right)
{
    const sorted_fact *a = left;
    const sorted_fact *b = right;
    int order = strcmp(a->key, b->key);
    return order != 0 ? order : strcmp(a->value, b->value);
}

static sorted_fact *sort_facts(fact_list *facts, size_t *count)
{
    sorted_fact *sorted = calloc(facts->count + 1, sizeof(*sorted));
    size_t kept = 0;
    if (sorted == NULL || facts->failed || facts->text.failed) {
        free(sorted);
        return NULL;
    }
    for (size_t i = 0; i < facts->count; i++) {
        sorted[i].key = facts->text.data + facts->items[i].key;
        sorted[i].value = facts->text.data + facts->items[i].value;
    }
    qsort(sorted, facts->count, sizeof(*sorted), order_facts);
    for (size_t i = 0; i < facts->count; i++) {
        if (kept == 0 || strcmp(sorted[kept - 1].key, sorted[i].key) != 0) {
            sorted[kept++] = sorted[i];
        }
    }
    *count = kept;
    return sorted;
}

static void write_json_difference(comparison *state, const char *key, const char *before, const char *after)
{
    json_writer *json = &state->json;
    json_open(json, '{');
    json_key(json, "key");
    json_string(json, key);
    json_key(json, "before");
    before == NULL ? json_null(json) : json_string(json, before);
    json_key(json, "after");
    after == NULL ? json_null(json) : json_string(json, after);
    json_close(json, '}');
}

static void write_text_difference(comparison *state, const char *key, const char *before, const char *after)
{
    if (!state->wrote_title) {
        text_format(state->out, "\n%s\n", state->title);
        state->wrote_title = true;
    }
    if (before != NULL && after != NULL) {
        text_format(state->out, "  ~ %s: %s -> %s\n", key, before, after);
        return;
    }
    const char *value = before != NULL ? before : after;
    text_format(state->out, "  %s %s%s%s\n", before == NULL ? "+" : "-", key, value[0] != '\0' ? ": " : "", value);
}

static void write_difference(comparison *state, const char *key, const char *before, const char *after)
{
    state->differences++;
    if (state->format == PW_FORMAT_JSON) {
        write_json_difference(state, key, before, after);
    } else {
        write_text_difference(state, key, before, after);
    }
}

static void merge_facts(comparison *state, const sorted_fact *before, size_t before_count, const sorted_fact *after,
                        size_t after_count)
{
    size_t i = 0;
    size_t j = 0;
    while (i < before_count || j < after_count) {
        int order = i == before_count ? 1 : j == after_count ? -1 : strcmp(before[i].key, after[j].key);
        if (order < 0) {
            write_difference(state, before[i].key, before[i].value, NULL);
            i++;
        } else if (order > 0) {
            write_difference(state, after[j].key, NULL, after[j].value);
            j++;
        } else {
            if (strcmp(before[i].value, after[j].value) != 0) {
                write_difference(state, before[i].key, before[i].value, after[j].value);
            }
            i++;
            j++;
        }
    }
}

static void release_facts(fact_list *facts)
{
    free(facts->items);
    text_release(&facts->text);
}

static bool compare_category(comparison *state, const category *current, const pw_image *before, const pw_image *after)
{
    fact_list before_facts = {0};
    fact_list after_facts = {0};
    size_t before_count = 0;
    size_t after_count = 0;
    current->collect(before, &before_facts);
    current->collect(after, &after_facts);
    sorted_fact *before_sorted = sort_facts(&before_facts, &before_count);
    sorted_fact *after_sorted = sort_facts(&after_facts, &after_count);
    bool complete = before_sorted != NULL && after_sorted != NULL;
    state->title = current->title;
    state->wrote_title = false;
    if (complete) {
        merge_facts(state, before_sorted, before_count, after_sorted, after_count);
    }
    free(before_sorted);
    free(after_sorted);
    release_facts(&before_facts);
    release_facts(&after_facts);
    return complete;
}

static uint32_t find_regressions(const pw_image *before, const pw_image *after)
{
    uint32_t regressions = 0;
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        pw_check_status now = after->checks[i].status;
        bool was_failing = before->checks[i].status == PW_CHECK_FAIL || before->checks[i].status == PW_CHECK_UNKNOWN;
        if (!was_failing && (now == PW_CHECK_FAIL || now == PW_CHECK_UNKNOWN)) {
            regressions |= 1u << i;
        }
    }
    return regressions;
}

static void write_side(json_writer *json, const char *key, const pw_image *image)
{
    json_key(json, key);
    json_open(json, '{');
    json_key(json, "path");
    json_string(json, image->label);
    json_key(json, "size");
    json_unsigned(json, image->file.size);
    json_key(json, "sha256");
    json_string(json, image->sha256);
    json_key(json, "checks");
    json_checks(json, image);
    json_close(json, '}');
}

static void write_regressions(json_writer *json, uint32_t regressions)
{
    json_key(json, "regressions");
    json_open(json, '[');
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        if ((regressions & (1u << i)) != 0) {
            json_string(json, check_texts[i].id);
        }
    }
    json_close(json, ']');
}

static void put_label(text_buffer *out, const char *title, const pw_image *image)
{
    byte_view label = {(const uint8_t *)image->label, strlen(image->label)};
    text_format(out, "%-8s", title);
    text_put_bytes(out, label, text_put_visible);
    text_puts(out, "\n");
}

bool render_comparison(const pw_image *before, const pw_image *after, pw_format format, uint32_t *regressions,
                       text_buffer *out)
{
    static const category categories[] = {{"checks", "Hardening checks", collect_checks},
                                          {"headers", "Headers", collect_headers},
                                          {"sections", "Sections", collect_sections},
                                          {"imports", "Imports", collect_imports},
                                          {"exports", "Exports", collect_exports},
                                          {"resources", "Resources", collect_resources},
                                          {"version", "Version information", collect_version},
                                          {"debug", "Debug data", collect_debug}};
    comparison state = {format, out, {out, false}, false, NULL, 0};
    json_writer *json = &state.json;
    bool complete = true;
    *regressions = find_regressions(before, after);
    if (format == PW_FORMAT_JSON) {
        json_open(json, '{');
        json_tool(json, "comparison");
        write_side(json, "before", before);
        write_side(json, "after", after);
        write_regressions(json, *regressions);
        json_key(json, "categories");
        json_open(json, '[');
    } else {
        put_label(out, "Before", before);
        put_label(out, "After", after);
    }
    for (size_t i = 0; i < sizeof(categories) / sizeof(categories[0]) && complete; i++) {
        if (format == PW_FORMAT_JSON) {
            json_open(json, '{');
            json_key(json, "id");
            json_string(json, categories[i].id);
            json_key(json, "title");
            json_string(json, categories[i].title);
            json_key(json, "differences");
            json_open(json, '[');
        }
        complete = compare_category(&state, &categories[i], before, after);
        if (format == PW_FORMAT_JSON) {
            json_close(json, ']');
            json_close(json, '}');
        }
    }
    if (format == PW_FORMAT_JSON) {
        json_close(json, ']');
        json_close(json, '}');
        text_puts(out, "\n");
    } else if (state.differences == 0) {
        text_puts(out, "\nNo differences found.\n");
    }
    return complete && !out->failed;
}
