#include "parse.h"

#include <string.h>

void parse_relocations(pw_image *image)
{
    pe_relocations *relocations = &image->relocations;
    byte_view table = directory_view(image, DIRECTORY_RELOCATION, "relocation");
    uint32_t declared = image->directories[DIRECTORY_RELOCATION].size;
    uint64_t offset = 0;
    if (table.size == 0) {
        return;
    }
    relocations->present = true;
    if (declared > table.size) {
        add_note(image, "The relocation table is cut off.");
    }
    table = view_slice(table, 0, declared);
    while (offset + 8 <= table.size) {
        uint32_t size = 0;
        read_u32(table, offset + 4, &size);
        if (size == 0) {
            return;
        }
        if (size < 8 || size > table.size - offset) {
            add_note(image, "The relocation table holds a block with an invalid size.");
            return;
        }
        for (uint64_t entry = offset + 8; entry + 2 <= offset + size; entry += 2) {
            uint16_t value = 0;
            read_u16(table, entry, &value);
            relocations->types[value >> 12]++;
            relocations->entries++;
        }
        relocations->blocks++;
        offset += size;
    }
}

static uint32_t rotate_left(uint32_t value, uint32_t count)
{
    count &= 31;
    return count == 0 ? value : (value << count) | (value >> (32 - count));
}

static uint32_t rich_checksum(byte_view file, uint32_t start, const pe_rich *rich)
{
    uint32_t sum = start;
    for (uint32_t i = 0; i < start; i++) {
        if (i < 0x3C || i > 0x3F) {
            sum += rotate_left(file.data[i], i);
        }
    }
    for (size_t i = 0; i < rich->entry_count; i++) {
        const pe_rich_entry *entry = &rich->entries[i];
        sum += rotate_left(((uint32_t)entry->product << 16) | entry->build, entry->count);
    }
    return sum;
}

static bool find_rich_bounds(byte_view stub, uint32_t *start, uint32_t *end, uint32_t *key)
{
    uint32_t value = 0;
    bool found = false;
    for (uint32_t offset = 0x40; read_u32(stub, offset, &value); offset += 4) {
        if (value == 0x68636952 && read_u32(stub, (uint64_t)offset + 4, key)) {
            *end = offset;
            found = true;
            break;
        }
    }
    if (!found) {
        return false;
    }
    for (uint32_t offset = *end; offset >= 0x44;) {
        offset -= 4;
        if (read_u32(stub, offset, &value) && (value ^ *key) == 0x536E6144) {
            *start = offset;
            return true;
        }
    }
    return false;
}

void parse_rich(pw_image *image)
{
    pe_rich *rich = &image->rich;
    byte_view stub = view_slice(image->file, 0, image->header_offset < 0x10000 ? image->header_offset : 0x10000);
    uint32_t start = 0;
    uint32_t end = 0;
    if (!find_rich_bounds(stub, &start, &end, &rich->key)) {
        return;
    }
    rich->present = true;
    for (uint64_t offset = (uint64_t)start + 16; offset + 8 <= end; offset += 8) {
        uint32_t identity = 0;
        uint32_t count = 0;
        read_u32(stub, offset, &identity);
        read_u32(stub, offset + 4, &count);
        if (rich->entry_count == MAX_RICH_ENTRIES) {
            add_note(image, "The Rich header holds more entries than the supported limit.");
            break;
        }
        pe_rich_entry *entry = &rich->entries[rich->entry_count++];
        entry->product = (uint16_t)((identity ^ rich->key) >> 16);
        entry->build = (uint16_t)(identity ^ rich->key);
        entry->count = count ^ rich->key;
    }
    rich->checksum_valid = rich_checksum(image->file, start, rich) == rich->key;
    if (!rich->checksum_valid) {
        add_note(image, "The Rich header checksum does not match its contents.");
    }
}

void parse_clr(pw_image *image)
{
    pe_clr *clr = &image->clr;
    uint32_t metadata = 0;
    uint32_t signature = 0;
    uint32_t length = 0;
    byte_view header = directory_view(image, DIRECTORY_CLR, ".NET");
    if (header.size == 0) {
        return;
    }
    if (!read_u16(header, 4, &clr->major) || !read_u16(header, 6, &clr->minor) || !read_u32(header, 8, &metadata) ||
        !read_u32(header, 16, &clr->flags)) {
        add_note(image, "The .NET header is cut off.");
        return;
    }
    clr->present = true;
    byte_view root = address_view(image, metadata, 16 + 255);
    if (!read_u32(root, 0, &signature) || signature != 0x424A5342 || !read_u32(root, 12, &length)) {
        add_note(image, "The .NET metadata could not be read.");
        return;
    }
    clr->version = view_slice(root, 16, length);
    size_t used = 0;
    while (used < clr->version.size && clr->version.data[used] != 0) {
        used++;
    }
    clr->version.size = used;
}

void parse_certificates(pw_image *image)
{
    pe_directory directory = image->directories[DIRECTORY_CERTIFICATE];
    uint64_t offset = directory.address;
    uint64_t end = offset + directory.size;
    if (directory.address == 0 || directory.size == 0) {
        return;
    }
    if (end > image->file.size) {
        add_note(image, "The certificate table extends past the end of the file.");
        end = image->file.size;
    }
    while (offset + 8 <= end) {
        pe_certificate entry = {0};
        entry.offset = (uint32_t)offset;
        read_u32(image->file, offset, &entry.length);
        read_u16(image->file, offset + 4, &entry.revision);
        read_u16(image->file, offset + 6, &entry.type);
        if (entry.length < 8 || entry.length > end - offset) {
            add_note(image, "The certificate table holds an entry with an invalid length.");
            return;
        }
        if (image->certificate_count == MAX_CERTIFICATES) {
            add_note(image, "Only the first %u certificate entries were read.", MAX_CERTIFICATES);
            return;
        }
        image->certificates[image->certificate_count++] = entry;
        offset += ((uint64_t)entry.length + 7) & ~(uint64_t)7;
    }
}

void parse_overlay(pw_image *image)
{
    uint64_t end = image->headers_size;
    uint64_t file_size = image->file.size;
    pe_directory certificate = image->directories[DIRECTORY_CERTIFICATE];
    for (size_t i = 0; i < image->section_count; i++) {
        const pe_section_entry *section = &image->sections[i];
        uint64_t raw_end = (uint64_t)section->raw_offset + section->raw_size;
        if (section->raw_size != 0 && raw_end > end) {
            end = raw_end;
        }
    }
    uint64_t limit = file_size;
    if (certificate.address >= end && certificate.address < file_size && certificate.size != 0 &&
        (uint64_t)certificate.address + certificate.size >= file_size) {
        limit = certificate.address;
    }
    if (end >= limit) {
        return;
    }
    byte_view overlay = view_slice(image->file, end, limit - end);
    bool only_padding = overlay.size < 8;
    for (size_t i = 0; only_padding && i < overlay.size; i++) {
        only_padding = overlay.data[i] == 0;
    }
    if (only_padding) {
        return;
    }
    image->has_overlay = true;
    image->overlay_offset = (uint32_t)end;
    image->overlay_size = (uint32_t)overlay.size;
    image->overlay_entropy = byte_entropy(overlay);
}
