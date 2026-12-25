#include "parse.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PAGE_SIZE 0x1000u

void add_note(pw_image *image, const char *format, ...)
{
    char text[sizeof(image->notes[0])];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);
    for (size_t i = 0; i < image->note_count; i++) {
        if (strcmp(image->notes[i], text) == 0) {
            return;
        }
    }
    if (image->note_count < MAX_NOTES) {
        memcpy(image->notes[image->note_count++], text, sizeof(text));
    }
}

bool spend_measure(pw_image *image, size_t size)
{
    if (size > image->measure_budget) {
        return false;
    }
    image->measure_budget -= size;
    return true;
}

static uint32_t compute_checksum(byte_view file, uint32_t checksum_offset)
{
    uint64_t sum = 0;
    for (size_t i = 0; i < file.size; i += 2) {
        uint32_t word = file.data[i];
        if (i + 1 < file.size) {
            word |= (uint32_t)file.data[i + 1] << 8;
        }
        if ((checksum_offset & 1) == 0 && i >= checksum_offset && i < (uint64_t)checksum_offset + 4) {
            word = 0;
        }
        sum += word;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint32_t)(sum + file.size);
}

static void parse_directories(pw_image *image, uint64_t offset, uint64_t end)
{
    uint32_t declared = image->directory_count;
    uint32_t readable = 0;
    if (declared > DIRECTORY_COUNT) {
        add_note(image, "The header declares %u data directories; only the first 16 are defined.", declared);
        declared = DIRECTORY_COUNT;
    }
    while (readable < declared && offset + 8 <= end) {
        pe_directory *directory = &image->directories[readable];
        if (!read_u32(image->file, offset, &directory->address) ||
            !read_u32(image->file, offset + 4, &directory->size)) {
            break;
        }
        readable++;
        offset += 8;
    }
    if (readable < declared) {
        add_note(image, "Only %u of %u declared data directories fit in the optional header.", readable, declared);
    }
}

static pw_status parse_optional_header(pw_image *image, uint64_t start, uint16_t size)
{
    byte_view header = view_slice(image->file, start, size);
    uint16_t magic = 0;
    uint32_t base32 = 0;
    if (!read_u16(header, 0, &magic) || (magic != 0x10B && magic != 0x20B)) {
        return PW_MALFORMED;
    }
    image->pe32_plus = magic == 0x20B;
    uint32_t directories = image->pe32_plus ? 112 : 96;
    if (header.size < directories) {
        return PW_MALFORMED;
    }
    read_u8(header, 2, &image->linker_major);
    read_u8(header, 3, &image->linker_minor);
    read_u32(header, 16, &image->entry_point);
    if (image->pe32_plus) {
        read_u64(header, 24, &image->image_base);
    } else {
        read_u32(header, 28, &base32);
        image->image_base = base32;
    }
    read_u32(header, 32, &image->section_alignment);
    read_u32(header, 36, &image->file_alignment);
    read_u16(header, 40, &image->os_version[0]);
    read_u16(header, 42, &image->os_version[1]);
    read_u16(header, 44, &image->image_version[0]);
    read_u16(header, 46, &image->image_version[1]);
    read_u16(header, 48, &image->subsystem_version[0]);
    read_u16(header, 50, &image->subsystem_version[1]);
    read_u32(header, 56, &image->image_size);
    read_u32(header, 60, &image->headers_size);
    read_u32(header, 64, &image->stored_checksum);
    read_u16(header, 68, &image->subsystem);
    read_u16(header, 70, &image->dll_characteristics);
    read_u32(header, directories - 4, &image->directory_count);
    image->checksum_offset = (uint32_t)start + 64;
    parse_directories(image, start + directories, start + size);
    return PW_OK;
}

pw_status parse_headers(pw_image *image)
{
    uint16_t signature = 0;
    uint32_t pe_signature = 0;
    uint16_t optional_size = 0;
    if (!read_u16(image->file, 0, &signature) || signature != 0x5A4D) {
        return PW_NOT_PE;
    }
    if (!read_u32(image->file, 0x3C, &image->header_offset) ||
        !read_u32(image->file, image->header_offset, &pe_signature) || pe_signature != 0x00004550) {
        return PW_NOT_PE;
    }
    uint64_t header = (uint64_t)image->header_offset + 4;
    if (!view_contains(image->file, header, 20)) {
        return PW_MALFORMED;
    }
    read_u16(image->file, header, &image->machine);
    read_u16(image->file, header + 2, &image->section_total);
    read_u32(image->file, header + 4, &image->timestamp);
    read_u32(image->file, header + 8, &image->symbol_table);
    read_u32(image->file, header + 12, &image->symbol_count);
    read_u16(image->file, header + 16, &optional_size);
    read_u16(image->file, header + 18, &image->characteristics);
    pw_status status = parse_optional_header(image, header + 20, optional_size);
    if (status != PW_OK) {
        return status;
    }
    image->computed_checksum = compute_checksum(image->file, image->checksum_offset);
    if (image->stored_checksum != 0 && image->stored_checksum != image->computed_checksum) {
        add_note(image, "The stored header checksum 0x%08x does not match the computed 0x%08x.",
                 image->stored_checksum, image->computed_checksum);
    }
    return PW_OK;
}

static byte_view section_name(const pw_image *image, uint64_t offset)
{
    byte_view name = view_slice(image->file, offset, 8);
    size_t length = 0;
    uint64_t string_offset = 0;
    while (length < name.size && name.data[length] != 0) {
        length++;
    }
    name.size = length;
    if (length < 2 || name.data[0] != '/' || image->symbol_table == 0) {
        return name;
    }
    for (size_t i = 1; i < length; i++) {
        if (name.data[i] < '0' || name.data[i] > '9') {
            return name;
        }
        string_offset = string_offset * 10 + (name.data[i] - '0');
    }
    uint64_t table = (uint64_t)image->symbol_table + (uint64_t)image->symbol_count * 18;
    byte_view long_name = view_slice(image->file, table + string_offset, MAX_NAME_LENGTH);
    length = 0;
    while (length < long_name.size && long_name.data[length] != 0) {
        length++;
    }
    if (length == 0) {
        return name;
    }
    long_name.size = length;
    return long_name;
}

static uint64_t section_extent(const pe_section_entry *section)
{
    return section->virtual_size != 0 ? section->virtual_size : section->raw_size;
}

static bool ranges_overlap(uint64_t first, uint64_t first_size, uint64_t second, uint64_t second_size)
{
    return first_size != 0 && second_size != 0 && first < second + second_size && second < first + first_size;
}

static void note_overlaps(pw_image *image)
{
    unsigned reported = 0;
    for (size_t i = 0; i < image->section_count; i++) {
        const pe_section_entry *a = &image->sections[i];
        for (size_t j = i + 1; j < image->section_count && reported < 8; j++) {
            const pe_section_entry *b = &image->sections[j];
            if (ranges_overlap(a->virtual_address, section_extent(a), b->virtual_address, section_extent(b))) {
                add_note(image, "Sections %zu and %zu overlap in memory.", i + 1, j + 1);
                reported++;
            }
            if (ranges_overlap(a->raw_offset, a->raw_size, b->raw_offset, b->raw_size)) {
                add_note(image, "Sections %zu and %zu overlap in the file.", i + 1, j + 1);
                reported++;
            }
        }
    }
}

static void note_missing_data(pw_image *image)
{
    unsigned reported = 0;
    for (size_t i = 0; i < image->section_count && reported < 8; i++) {
        const pe_section_entry *section = &image->sections[i];
        if (section->raw_size != 0 && (uint64_t)section->raw_offset + section->raw_size > image->file.size) {
            add_note(image, "Section %zu declares raw data past the end of the file.", i + 1);
            reported++;
        }
    }
}

static void measure_section(pw_image *image, pe_section_entry *section)
{
    if (section->content.size != 0 && spend_measure(image, section->content.size)) {
        section->entropy = byte_entropy(section->content);
        section->fingerprint = byte_fingerprint(section->content);
        section->measured = true;
    }
}

void parse_sections(pw_image *image)
{
    uint16_t optional_size = 0;
    read_u16(image->file, (uint64_t)image->header_offset + 20, &optional_size);
    uint64_t table = (uint64_t)image->header_offset + 24 + optional_size;
    size_t wanted = image->section_total;
    if (wanted > MAX_SECTIONS) {
        add_note(image, "The header declares %zu sections; only the first %u were read.", wanted, MAX_SECTIONS);
        wanted = MAX_SECTIONS;
    }
    if (wanted == 0) {
        return;
    }
    image->sections = calloc(wanted, sizeof(*image->sections));
    if (image->sections == NULL) {
        image->out_of_memory = true;
        return;
    }
    for (size_t i = 0; i < wanted; i++) {
        uint64_t entry = table + i * 40;
        pe_section_entry *section = &image->sections[i];
        if (!view_contains(image->file, entry, 40)) {
            add_note(image, "The section table is cut off after %zu of %u entries.", i, image->section_total);
            break;
        }
        section->name = section_name(image, entry);
        read_u32(image->file, entry + 8, &section->virtual_size);
        read_u32(image->file, entry + 12, &section->virtual_address);
        read_u32(image->file, entry + 16, &section->raw_size);
        read_u32(image->file, entry + 20, &section->raw_offset);
        read_u32(image->file, entry + 36, &section->characteristics);
        section->content = view_slice(image->file, section->raw_offset, section->raw_size);
        measure_section(image, section);
        image->section_count++;
    }
    note_missing_data(image);
    note_overlaps(image);
}

static uint32_t loaded_raw_offset(const pw_image *image, const pe_section_entry *section)
{
    return image->section_alignment >= PAGE_SIZE ? section->raw_offset & ~0x1FFu : section->raw_offset;
}

bool address_to_offset(const pw_image *image, uint32_t address, uint32_t *offset, uint32_t *available)
{
    for (size_t i = 0; i < image->section_count; i++) {
        const pe_section_entry *section = &image->sections[i];
        uint64_t extent = section_extent(section);
        uint64_t mapped = (extent + PAGE_SIZE - 1) & ~(uint64_t)(PAGE_SIZE - 1);
        if (address < section->virtual_address || address - section->virtual_address >= mapped) {
            continue;
        }
        uint64_t delta = address - section->virtual_address;
        uint64_t backed = section->raw_size < mapped ? section->raw_size : mapped;
        uint64_t position = loaded_raw_offset(image, section) + delta;
        if (delta >= backed || position >= image->file.size) {
            return false;
        }
        uint64_t remaining = backed - delta;
        uint64_t in_file = image->file.size - position;
        *offset = (uint32_t)position;
        *available = (uint32_t)(remaining < in_file ? remaining : in_file);
        return true;
    }
    if (address < image->headers_size && address < image->file.size) {
        uint64_t end = image->headers_size < image->file.size ? image->headers_size : image->file.size;
        *offset = address;
        *available = (uint32_t)(end - address);
        return true;
    }
    return false;
}

bool pointer_to_address(const pw_image *image, uint64_t pointer, uint32_t *address)
{
    if (pointer < image->image_base || pointer - image->image_base > UINT32_MAX) {
        return false;
    }
    *address = (uint32_t)(pointer - image->image_base);
    return true;
}

byte_view address_view(const pw_image *image, uint32_t address, uint32_t length)
{
    byte_view empty = {NULL, 0};
    uint32_t offset = 0;
    uint32_t available = 0;
    if (!address_to_offset(image, address, &offset, &available)) {
        return empty;
    }
    return view_slice(image->file, offset, length < available ? length : available);
}

byte_view directory_view(pw_image *image, unsigned index, const char *title)
{
    byte_view view = {NULL, 0};
    pe_directory directory = image->directories[index];
    if (directory.address == 0) {
        return view;
    }
    view = address_view(image, directory.address, UINT32_MAX);
    if (view.size == 0) {
        add_note(image, "The %s directory points outside the data stored in the file.", title);
    }
    return view;
}

byte_view address_string(pw_image *image, uint32_t address)
{
    if (image->name_budget == 0) {
        byte_view empty = {NULL, 0};
        return empty;
    }
    byte_view text = address_view(image, address, MAX_NAME_LENGTH);
    size_t length = 0;
    while (length < text.size && text.data[length] != 0) {
        length++;
    }
    if (length == text.size && text.size != 0) {
        add_note(image, "At least one name has no terminator within %u bytes and was cut off.", MAX_NAME_LENGTH);
    }
    if (length > image->name_budget) {
        add_note(image, "Name data exceeds the size limit; later names were left empty.");
        image->name_budget = 0;
        length = 0;
    }
    image->name_budget -= length;
    text.size = length;
    return text;
}
