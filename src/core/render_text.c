#include "checks.h"
#include "render.h"
#include "strings.h"

#include <string.h>

static void heading(text_buffer *out, const char *title)
{
    text_format(out, "\n%s\n", title);
}

static void visible(text_buffer *out, byte_view value)
{
    text_put_bytes(out, value, text_put_visible);
}

static void visible_text(text_buffer *out, const char *value)
{
    byte_view view = {(const uint8_t *)value, strlen(value)};
    visible(out, view);
}

static void put_flags(text_buffer *out, const char *title, flag_table table, uint32_t value)
{
    bool first = true;
    text_format(out, "  %-18s", title);
    for (size_t i = 0; i < table.count; i++) {
        if ((value & table.items[i].mask) != 0) {
            text_format(out, "%s%s", first ? "" : ", ", table.items[i].name);
            first = false;
        }
    }
    text_puts(out, first ? "none\n" : "\n");
}

static void write_overview(text_buffer *out, const pw_image *image)
{
    char timestamp[32];
    format_timestamp(image->timestamp, timestamp);
    visible_text(out, image->label);
    text_format(out, "\n  %-18s%s, %s, %s%s\n", "Type", image->pe32_plus ? "PE32+" : "PE32", machine_name(image->machine),
                subsystem_name(image->subsystem), (image->characteristics & FILE_DLL) != 0 ? ", DLL" : "");
    text_format(out, "  %-18s%zu bytes\n", "Size", image->file.size);
    text_format(out, "  %-18s%s\n", "SHA-256", image->sha256);
    if (image->reproducible) {
        text_format(out, "  %-18s0x%08x (reproducible build, not a date)\n", "Timestamp", image->timestamp);
    } else {
        text_format(out, "  %-18s%s\n", "Timestamp", timestamp);
    }
    text_format(out, "  %-18s%u.%02u\n", "Linker", image->linker_major, image->linker_minor);
    text_format(out, "  %-18s0x%llx\n", "Image base", (unsigned long long)image->image_base);
    text_format(out, "  %-18s0x%x\n", "Entry point", image->entry_point);
    if (image->stored_checksum == 0) {
        text_format(out, "  %-18snot set\n", "Checksum");
    } else {
        text_format(out, "  %-18s0x%08x, %s\n", "Checksum", image->stored_checksum,
                    image->stored_checksum == image->computed_checksum ? "correct" : "does not match");
    }
    put_flags(out, "DLL flags", dll_flag_names, image->dll_characteristics);
}

static const char *status_label(pw_check_status status)
{
    static const char *const labels[] = {"PASS", "FAIL", "UNKNOWN", "N/A"};
    return labels[status];
}

static void write_checks(text_buffer *out, const pw_image *image, uint32_t required)
{
    uint32_t violations = pw_policy_violations(image, required);
    heading(out, "Hardening checks");
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        const pe_check_result *result = &image->checks[i];
        const char *mark = (required & (1u << i)) != 0 ? " [required]" : "";
        text_format(out, "  %-8s%s%s\n          ", status_label(result->status), check_texts[i].title, mark);
        visible_text(out, result->detail);
        text_puts(out, "\n");
        if (result->status == PW_CHECK_FAIL) {
            text_format(out, "          Why: %s\n          Fix: %s\n", check_texts[i].why, check_texts[i].fix);
        }
    }
    if (required != 0) {
        text_format(out, "\nPolicy: %s\n", violations == 0 ? "satisfied" : "not satisfied");
    }
}

static void write_sections(text_buffer *out, const pw_image *image)
{
    heading(out, "Sections");
    text_puts(out, "  Address     Virtual     Raw offset  Raw size    Flags  Entropy  Name\n");
    for (size_t i = 0; i < image->section_count; i++) {
        const pe_section_entry *section = &image->sections[i];
        text_format(out, "  0x%08x  0x%08x  0x%08x  0x%08x  ", section->virtual_address, section->virtual_size,
                    section->raw_offset, section->raw_size);
        put_permissions(out, section->characteristics);
        text_puts(out, "    ");
        if (section->measured) {
            text_put_decimal(out, section->entropy);
        } else {
            text_puts(out, "    -");
        }
        text_puts(out, "    ");
        visible(out, section->name);
        text_puts(out, "\n");
    }
}

static void write_imports(text_buffer *out, const pw_image *image)
{
    heading(out, "Imports");
    if (image->library_count == 0) {
        text_puts(out, "  none\n");
    }
    for (size_t i = 0; i < image->library_count; i++) {
        const pe_library *library = &image->libraries[i];
        text_format(out, "  %6zu  ", library->import_count);
        visible(out, library->name);
        text_puts(out, library->delayed ? " (delay loaded)\n" : "\n");
    }
}

static void write_contents(text_buffer *out, const pw_image *image)
{
    heading(out, "Contents");
    text_format(out, "  %-18s%zu\n", "Exports", image->export_count);
    text_format(out, "  %-18s%zu\n", "Resources", image->resource_count);
    text_format(out, "  %-18s%u in %u blocks\n", "Relocations", image->relocations.entries, image->relocations.blocks);
    text_format(out, "  %-18s%zu\n", "TLS callbacks", image->tls.callback_count);
    text_format(out, "  %-18s%zu (not verified)\n", "Certificates", image->certificate_count);
    if (image->has_overlay) {
        text_format(out, "  %-18s%u bytes at 0x%x, entropy ", "Overlay", image->overlay_size, image->overlay_offset);
        text_put_decimal(out, image->overlay_entropy);
        text_puts(out, "\n");
    }
    if (image->rich.present) {
        text_format(out, "  %-18s%zu entries, checksum %s\n", "Rich header", image->rich.entry_count,
                    image->rich.checksum_valid ? "correct" : "does not match");
    }
    if (image->clr.present) {
        text_format(out, "  %-18s", ".NET metadata");
        visible(out, image->clr.version);
        text_puts(out, "\n");
    }
    for (size_t i = 0; i < image->debug_count; i++) {
        if (image->debug[i].has_codeview) {
            text_format(out, "  %-18s", "Symbols");
            visible(out, image->debug[i].pdb_path);
            text_puts(out, "\n");
        }
    }
}

static void write_version(text_buffer *out, const pw_image *image)
{
    if (!image->version.present) {
        return;
    }
    heading(out, "Version information");
    for (size_t i = 0; i < image->version.string_count; i++) {
        text_puts(out, "  ");
        text_put_utf16(out, image->version.strings[i].key, text_put_visible);
        text_puts(out, ": ");
        text_put_utf16(out, image->version.strings[i].value, text_put_visible);
        text_puts(out, "\n");
    }
}

static void write_notes(text_buffer *out, const pw_image *image)
{
    if (image->note_count == 0) {
        return;
    }
    heading(out, "Structure notes");
    for (size_t i = 0; i < image->note_count; i++) {
        text_format(out, "  %s\n", image->notes[i]);
    }
}

static bool write_strings(text_buffer *out, const pw_image *image, const render_options *options)
{
    char text[1025];
    if (!options->include_strings) {
        return true;
    }
    string_list list = find_strings(image->file, options->minimum_string_length, options->maximum_strings);
    heading(out, "Strings");
    text_format(out, "  %zu found, %zu shown\n", list.total, list.count);
    for (size_t i = 0; i < list.count; i++) {
        string_text(image->file, &list.items[i], text, sizeof(text));
        text_format(out, "  0x%08zx  %-6s  %-8s  ", list.items[i].offset, list.items[i].wide ? "utf-16" : "ascii",
                    classify_string(text));
        visible_text(out, text);
        text_puts(out, "\n");
    }
    bool complete = !list.out_of_memory;
    release_strings(&list);
    return complete;
}

bool render_report_text(const pw_image *image, const render_options *options, text_buffer *out)
{
    write_overview(out, image);
    write_checks(out, image, options->required_checks);
    write_sections(out, image);
    write_imports(out, image);
    write_contents(out, image);
    write_version(out, image);
    write_notes(out, image);
    return write_strings(out, image, options) && !out->failed;
}
