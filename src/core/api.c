#include "checks.h"
#include "parse.h"
#include "render.h"

#include <stdlib.h>
#include <string.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define ALL_CHECKS ((1u << PW_CHECK_COUNT) - 1)
#define BASELINE_CHECKS                                                                                             \
    ((1u << PW_CHECK_ASLR) | (1u << PW_CHECK_HIGH_ENTROPY_ASLR) | (1u << PW_CHECK_DEP) |                            \
     (1u << PW_CHECK_STACK_COOKIES) | (1u << PW_CHECK_SAFESEH) | (1u << PW_CHECK_WX_SECTIONS))

uint32_t pw_api_version(void)
{
    return PW_API_VERSION;
}

const char *pw_version(void)
{
    return PEELWRIGHT_VERSION;
}

const char *pw_status_message(pw_status status)
{
    switch (status) {
    case PW_OK: return "The operation succeeded.";
    case PW_INVALID_ARGUMENT: return "An argument is not valid.";
    case PW_OUT_OF_MEMORY: return "There is not enough memory.";
    case PW_IO_ERROR: return "The file could not be read.";
    case PW_TOO_LARGE: return "The file is larger than 2 GB, which is not supported.";
    case PW_NOT_PE: return "The file is not a Windows PE file.";
    case PW_MALFORMED: return "The PE headers are damaged or cut off.";
    default: return "Unknown status.";
    }
}

static pw_status adopt_buffer(uint8_t *owned, size_t size, const char *label, pw_image **image)
{
    pw_image *created = calloc(1, sizeof(*created));
    if (created == NULL) {
        free(owned);
        return PW_OUT_OF_MEMORY;
    }
    created->owned = owned;
    created->file.data = owned;
    created->file.size = size;
    created->label = _strdup(label);
    pw_status status = created->label == NULL ? PW_OUT_OF_MEMORY : parse_image(created);
    if (status != PW_OK) {
        release_image(created);
        return status;
    }
    *image = created;
    return PW_OK;
}

pw_status pw_open_memory(const void *data, size_t size, const char *label, pw_image **image)
{
    if (image == NULL || (data == NULL && size != 0)) {
        return PW_INVALID_ARGUMENT;
    }
    *image = NULL;
    if (size == 0) {
        return PW_NOT_PE;
    }
    if (size > MAX_FILE_SIZE) {
        return PW_TOO_LARGE;
    }
    uint8_t *owned = malloc(size);
    if (owned == NULL) {
        return PW_OUT_OF_MEMORY;
    }
    memcpy(owned, data, size);
    return adopt_buffer(owned, size, label != NULL ? label : "memory", image);
}

static HANDLE open_for_reading(const char *utf8_path)
{
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8_path, -1, NULL, 0);
    if (length <= 0) {
        return INVALID_HANDLE_VALUE;
    }
    wchar_t *path = calloc((size_t)length, sizeof(*path));
    if (path == NULL) {
        return INVALID_HANDLE_VALUE;
    }
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8_path, -1, path, length);
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                              OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(path);
    return file;
}

static bool read_all(HANDLE file, uint8_t *data, size_t size)
{
    size_t total = 0;
    while (total < size) {
        DWORD received = 0;
        DWORD wanted = (DWORD)(size - total < 0x4000000 ? size - total : 0x4000000);
        if (!ReadFile(file, data + total, wanted, &received, NULL) || received == 0) {
            return false;
        }
        total += received;
    }
    return true;
}

static pw_status load_file(HANDLE file, uint8_t **data, size_t *size)
{
    LARGE_INTEGER length = {0};
    uint8_t magic[2] = {0};
    LARGE_INTEGER start = {0};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileSizeEx(file, &length)) {
        return PW_IO_ERROR;
    }
    if (length.QuadPart < 2) {
        return PW_NOT_PE;
    }
    if (!read_all(file, magic, sizeof(magic)) || !SetFilePointerEx(file, start, NULL, FILE_BEGIN)) {
        return PW_IO_ERROR;
    }
    if (magic[0] != 'M' || magic[1] != 'Z') {
        return PW_NOT_PE;
    }
    if (length.QuadPart > MAX_FILE_SIZE) {
        return PW_TOO_LARGE;
    }
    *size = (size_t)length.QuadPart;
    *data = malloc(*size);
    if (*data == NULL) {
        return PW_OUT_OF_MEMORY;
    }
    if (!read_all(file, *data, *size)) {
        free(*data);
        *data = NULL;
        return PW_IO_ERROR;
    }
    return PW_OK;
}

pw_status pw_open_file(const char *utf8_path, pw_image **image)
{
    uint8_t *data = NULL;
    size_t size = 0;
    if (utf8_path == NULL || image == NULL) {
        return PW_INVALID_ARGUMENT;
    }
    *image = NULL;
    HANDLE file = open_for_reading(utf8_path);
    if (file == INVALID_HANDLE_VALUE) {
        return PW_IO_ERROR;
    }
    pw_status status = load_file(file, &data, &size);
    CloseHandle(file);
    return status == PW_OK ? adopt_buffer(data, size, utf8_path, image) : status;
}

void pw_close(pw_image *image)
{
    release_image(image);
}

static pw_status copy_sized(void *target, const void *source, size_t source_size)
{
    size_t requested = 0;
    memcpy(&requested, target, sizeof(requested));
    if (requested < sizeof(requested)) {
        return PW_INVALID_ARGUMENT;
    }
    memcpy(target, source, requested < source_size ? requested : source_size);
    memcpy(target, &requested, sizeof(requested));
    return PW_OK;
}

pw_status pw_get_summary(const pw_image *image, pw_summary *summary)
{
    pw_summary result = {0};
    if (image == NULL || summary == NULL) {
        return PW_INVALID_ARGUMENT;
    }
    result.file_size = image->file.size;
    result.image_base = image->image_base;
    result.entry_point = image->entry_point;
    result.image_size = image->image_size;
    result.timestamp = image->timestamp;
    result.machine = image->machine;
    result.subsystem = image->subsystem;
    result.dll_characteristics = image->dll_characteristics;
    result.is_pe32_plus = image->pe32_plus ? 1 : 0;
    result.note_count = (uint32_t)image->note_count;
    memcpy(result.sha256, image->sha256, sizeof(result.sha256));
    return copy_sized(summary, &result, sizeof(result));
}

size_t pw_section_count(const pw_image *image)
{
    return image == NULL ? 0 : image->section_count;
}

pw_status pw_get_section(const pw_image *image, size_t index, pw_section *section)
{
    pw_section result = {0};
    if (image == NULL || section == NULL || index >= image->section_count) {
        return PW_INVALID_ARGUMENT;
    }
    const pe_section_entry *entry = &image->sections[index];
    size_t length = entry->name.size < sizeof(result.name) - 1 ? entry->name.size : sizeof(result.name) - 1;
    if (length != 0) {
        memcpy(result.name, entry->name.data, length);
    }
    result.virtual_address = entry->virtual_address;
    result.virtual_size = entry->virtual_size;
    result.raw_offset = entry->raw_offset;
    result.raw_size = entry->raw_size;
    result.characteristics = entry->characteristics;
    result.entropy = entry->entropy;
    return copy_sized(section, &result, sizeof(result));
}

pw_status pw_get_check(const pw_image *image, pw_check_id id, pw_check *check)
{
    pw_check result = {0};
    if (image == NULL || check == NULL || (int)id < 0 || id >= PW_CHECK_COUNT) {
        return PW_INVALID_ARGUMENT;
    }
    result.status = image->checks[id].status;
    result.id = check_texts[id].id;
    result.title = check_texts[id].title;
    result.detail = image->checks[id].detail;
    result.why = check_texts[id].why;
    result.fix = check_texts[id].fix;
    return copy_sized(check, &result, sizeof(result));
}

static bool word_equals(const char *word, size_t length, const char *expected)
{
    return strlen(expected) == length && _strnicmp(word, expected, length) == 0;
}

static uint32_t policy_word(const char *word, size_t length)
{
    if (word_equals(word, length, "baseline")) {
        return BASELINE_CHECKS;
    }
    if (word_equals(word, length, "strict")) {
        return ALL_CHECKS;
    }
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        if (word_equals(word, length, check_texts[i].id)) {
            return 1u << i;
        }
    }
    return 0;
}

pw_status pw_parse_policy(const char *text, uint32_t *required_checks)
{
    uint32_t mask = 0;
    if (text == NULL || required_checks == NULL) {
        return PW_INVALID_ARGUMENT;
    }
    for (;;) {
        size_t length = strcspn(text, ",");
        uint32_t bits = policy_word(text, length);
        if (bits == 0) {
            return PW_INVALID_ARGUMENT;
        }
        mask |= bits;
        if (text[length] == '\0') {
            break;
        }
        text += length + 1;
    }
    *required_checks = mask;
    return PW_OK;
}

uint32_t pw_policy_violations(const pw_image *image, uint32_t required_checks)
{
    uint32_t violations = 0;
    for (size_t i = 0; image != NULL && i < PW_CHECK_COUNT; i++) {
        pw_check_status status = image->checks[i].status;
        if ((required_checks & (1u << i)) != 0 && (status == PW_CHECK_FAIL || status == PW_CHECK_UNKNOWN)) {
            violations |= 1u << i;
        }
    }
    return violations;
}

static pw_status finish_text(text_buffer *buffer, bool complete, char **text, size_t *length)
{
    size_t size = 0;
    char *data = complete ? text_detach(buffer, &size) : NULL;
    if (data == NULL) {
        text_release(buffer);
        return PW_OUT_OF_MEMORY;
    }
    *text = data;
    if (length != NULL) {
        *length = size;
    }
    return PW_OK;
}

pw_status pw_render_report(const pw_image *image, const pw_report_options *options, pw_format format, char **text,
                           size_t *length)
{
    pw_report_options requested = {0};
    text_buffer buffer = {0};
    if (image == NULL || text == NULL || (format != PW_FORMAT_TEXT && format != PW_FORMAT_JSON)) {
        return PW_INVALID_ARGUMENT;
    }
    *text = NULL;
    if (options != NULL) {
        if (options->struct_size < sizeof(size_t)) {
            return PW_INVALID_ARGUMENT;
        }
        memcpy(&requested, options, options->struct_size < sizeof(requested) ? options->struct_size : sizeof(requested));
    }
    if ((requested.required_checks & ~ALL_CHECKS) != 0) {
        return PW_INVALID_ARGUMENT;
    }
    uint32_t minimum = requested.minimum_string_length == 0 ? 6 : requested.minimum_string_length;
    render_options settings = {requested.required_checks, requested.include_strings != 0,
                               minimum < 3 ? 3 : minimum > 256 ? 256 : minimum,
                               requested.maximum_strings == 0 ? 5000 : requested.maximum_strings};
    bool complete = format == PW_FORMAT_JSON ? render_report_json(image, &settings, &buffer)
                                             : render_report_text(image, &settings, &buffer);
    return finish_text(&buffer, complete, text, length);
}

pw_status pw_render_comparison(const pw_image *before, const pw_image *after, pw_format format, uint32_t *regressions,
                               char **text, size_t *length)
{
    text_buffer buffer = {0};
    uint32_t mask = 0;
    if (before == NULL || after == NULL || text == NULL || (format != PW_FORMAT_TEXT && format != PW_FORMAT_JSON)) {
        return PW_INVALID_ARGUMENT;
    }
    *text = NULL;
    bool complete = render_comparison(before, after, format, &mask, &buffer);
    if (regressions != NULL) {
        *regressions = mask;
    }
    return finish_text(&buffer, complete, text, length);
}

void pw_free_text(char *text)
{
    free(text);
}
