#include "parse.h"
#include "render.h"
#include "sha256.h"
#include "strings.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define CHECK(condition) record((condition), #condition, __LINE__)

typedef struct guarded_block {
    uint8_t *base;
    uint8_t *data;
} guarded_block;

static unsigned long long checks;
static unsigned failures;

static void record(bool passed, const char *expression, int line)
{
    checks++;
    if (!passed && ++failures <= 40) {
        printf("line %d failed: %s\n", line, expression);
    }
}

static guarded_block guard_copy(const uint8_t *data, size_t size)
{
    guarded_block block = {NULL, NULL};
    size_t pages = (size + 4095) / 4096;
    block.base = VirtualAlloc(NULL, (pages + 1) * 4096, MEM_RESERVE, PAGE_NOACCESS);
    if (block.base == NULL ||
        (pages != 0 && VirtualAlloc(block.base, pages * 4096, MEM_COMMIT, PAGE_READWRITE) == NULL)) {
        exit(2);
    }
    block.data = block.base + pages * 4096 - size;
    if (size != 0) {
        memcpy(block.data, data, size);
    }
    return block;
}

static void exercise(const uint8_t *data, size_t size)
{
    render_options options = {0x1FF, true, 6, 50};
    guarded_block block = guard_copy(data, size);
    pw_image *image = calloc(1, sizeof(*image));
    text_buffer text = {0};
    text_buffer json = {0};
    if (image == NULL) {
        exit(2);
    }
    image->label = _strdup("sample");
    image->file.data = block.data;
    image->file.size = size;
    pw_status status = parse_image(image);
    CHECK(status == PW_OK || status == PW_NOT_PE || status == PW_MALFORMED);
    if (status == PW_OK) {
        CHECK(render_report_text(image, &options, &text));
        CHECK(render_report_json(image, &options, &json));
    }
    text_release(&text);
    text_release(&json);
    release_image(image);
    VirtualFree(block.base, 0, MEM_RELEASE);

    pw_image *copy = NULL;
    CHECK(pw_open_memory(data, size, NULL, &copy) == status);
    pw_close(copy);
}

static void test_helpers(void)
{
    static const uint8_t bytes[] = {1, 2, 3, 4, 5, 6, 7, 8};
    byte_view view = {bytes, sizeof(bytes)};
    uint16_t small = 0;
    uint32_t medium = 0;
    uint64_t large = 0;
    char digest[65];
    text_buffer text = {0};
    CHECK(read_u16(view, 6, &small) && small == 0x0807);
    CHECK(!read_u16(view, 7, &small));
    CHECK(read_u32(view, 4, &medium) && medium == 0x08070605);
    CHECK(!read_u32(view, UINT64_MAX - 1, &medium));
    CHECK(read_u64(view, 0, &large) && large == 0x0807060504030201ULL);
    CHECK(!read_u64(view, 1, &large));
    CHECK(view_slice(view, 9, 1).size == 0 && view_slice(view, 6, UINT64_MAX).size == 2);
    CHECK(byte_entropy(view) > 2.999 && byte_entropy(view) < 3.001);
    sha256_hex((byte_view){(const uint8_t *)"abc", 3}, digest);
    CHECK(strcmp(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    sha256_hex((byte_view){NULL, 0}, digest);
    CHECK(strcmp(digest, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    text_put_bytes(&text, (byte_view){(const uint8_t *)"a\x1b[<\xff\xc3\xa9", 7}, text_put_json);
    CHECK(strcmp(text.data, "a\\u001b[\\u003c\xc3\xbf\xc3\xa9") == 0);
    text_release(&text);
    text_put_bytes(&text, (byte_view){(const uint8_t *)"\x1b\xe2\x80\xae", 4}, text_put_visible);
    CHECK(strcmp(text.data, "\\x1b\\u202e") == 0);
    text_release(&text);
}

static void test_strings(void)
{
    static const char data[] = "\x01" "short\x01https://example.com\x01W\0i\0d\0e\0T\0e\0x\0t\0\x01";
    char text[64];
    string_list list = find_strings((byte_view){(const uint8_t *)data, sizeof(data) - 1}, 6, 10);
    CHECK(list.total == 2 && list.count == 2);
    string_text((byte_view){(const uint8_t *)data, sizeof(data) - 1}, &list.items[0], text, sizeof(text));
    CHECK(strcmp(text, "https://example.com") == 0 && strcmp(classify_string(text), "url") == 0);
    string_text((byte_view){(const uint8_t *)data, sizeof(data) - 1}, &list.items[1], text, sizeof(text));
    CHECK(strcmp(text, "WideText") == 0 && list.items[1].wide);
    release_strings(&list);
}

static void test_policy(void)
{
    uint32_t mask = 0;
    CHECK(pw_parse_policy("aslr,cet", &mask) == PW_OK && mask == 0x11);
    CHECK(pw_parse_policy("strict", &mask) == PW_OK && mask == 0x1FF);
    CHECK(pw_parse_policy("", &mask) == PW_INVALID_ARGUMENT);
    CHECK(pw_parse_policy("aslr,", &mask) == PW_INVALID_ARGUMENT);
    CHECK(pw_parse_policy("asl", &mask) == PW_INVALID_ARGUMENT);
}

static void test_load_config_layout(void)
{
    CHECK(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, SecurityCookie) == 0x58);
    CHECK(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, SEHandlerCount) == 0x68);
    CHECK(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardCFFunctionTable) == 0x80);
    CHECK(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardFlags) == 0x90);
    CHECK(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY32, SecurityCookie) == 0x3C);
    CHECK(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY32, SEHandlerCount) == 0x44);
    CHECK(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY32, GuardCFFunctionTable) == 0x50);
    CHECK(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY32, GuardFlags) == 0x58);
}

static void test_original(const uint8_t *data, size_t size)
{
    pw_image *image = NULL;
    pw_summary summary = {sizeof(summary)};
    pw_check check = {sizeof(check)};
    CHECK(pw_open_memory(data, size, "small", &image) == PW_OK);
    if (image == NULL) {
        return;
    }
    CHECK(pw_get_summary(image, &summary) == PW_OK && summary.file_size == size && summary.is_pe32_plus == 1);
    CHECK(image->note_count == 0);
    CHECK(image->export_count == 4 && image->tls.callback_count == 1 && image->resource_count == 2);
    CHECK(image->library_count == 2 && image->version.string_count == 2 && image->relocations.entries != 0);
    CHECK(image->rich.present && image->rich.checksum_valid);
    CHECK(pw_get_check(image, PW_CHECK_STACK_COOKIES, &check) == PW_OK && check.status == PW_CHECK_PASS);
    CHECK(pw_get_check(image, PW_CHECK_COUNT, &check) == PW_INVALID_ARGUMENT);
    CHECK(pw_get_section(image, pw_section_count(image), NULL) == PW_INVALID_ARGUMENT);
    pw_close(image);
}

static void test_truncation(const uint8_t *data, size_t size)
{
    for (size_t length = 0; length <= size; length++) {
        exercise(data, length);
    }
}

static void test_corruption(uint8_t *data, size_t size)
{
    static const uint32_t values[] = {0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x00001000};
    for (size_t offset = 0; offset + 4 <= size; offset++) {
        uint8_t saved[4];
        memcpy(saved, data + offset, 4);
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
            memcpy(data + offset, &values[i], 4);
            exercise(data, size);
        }
        memcpy(data + offset, saved, 4);
    }
}

static bool has_note(const uint8_t *data, size_t size, const char *part)
{
    pw_image *image = NULL;
    bool found = false;
    if (pw_open_memory(data, size, NULL, &image) != PW_OK) {
        return false;
    }
    for (size_t i = 0; i < image->note_count; i++) {
        found = found || strstr(image->notes[i], part) != NULL;
    }
    pw_close(image);
    return found;
}

static void test_overlap_and_cycle(uint8_t *data, size_t size)
{
    byte_view view = {data, size};
    pw_image *image = NULL;
    uint32_t header = 0;
    uint32_t resources = 0;
    uint32_t available = 0;
    uint32_t root = 0x80000000u;
    uint8_t *copy = malloc(size);
    if (copy == NULL || !read_u32(view, 0x3C, &header) || pw_open_memory(data, size, NULL, &image) != PW_OK) {
        exit(2);
    }
    CHECK(address_to_offset(image, image->directories[DIRECTORY_RESOURCE].address, &resources, &available));
    pw_close(image);

    memcpy(copy, data, size);
    memcpy(copy + header + 24 + 240 + 40 + 12, copy + header + 24 + 240 + 12, 12);
    CHECK(has_note(copy, size, "overlap in memory"));
    CHECK(has_note(copy, size, "overlap in the file"));
    exercise(copy, size);

    memcpy(copy, data, size);
    memcpy(copy + resources + 20, &root, 4);
    CHECK(has_note(copy, size, "same directory more than once"));
    exercise(copy, size);
    free(copy);
}

static uint32_t next_random(uint32_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

static void test_mutations(const uint8_t *data, size_t size, uint32_t seed)
{
    uint8_t *copy = malloc(size);
    if (copy == NULL) {
        exit(2);
    }
    for (int round = 0; round < 20000; round++) {
        memcpy(copy, data, size);
        uint32_t edits = 1 + next_random(&seed) % 12;
        for (uint32_t i = 0; i < edits; i++) {
            size_t range = (next_random(&seed) & 1) != 0 && size > 1024 ? 1024 : size;
            copy[next_random(&seed) % range] = (uint8_t)(next_random(&seed) >> 8);
        }
        exercise(copy, next_random(&seed) % 8 == 0 ? next_random(&seed) % (size + 1) : size);
    }
    free(copy);
}

static uint8_t *load(const char *path, size_t *size)
{
    FILE *file = NULL;
    uint8_t *data = calloc(1, 1 << 20);
    if (data == NULL || fopen_s(&file, path, "rb") != 0 || file == NULL) {
        exit(2);
    }
    *size = fread(data, 1, 1 << 20, file);
    fclose(file);
    return data;
}

int main(int count, char **arguments)
{
    size_t size = 0;
    if (count < 3) {
        return 2;
    }
    const char *mode = arguments[1];
    uint8_t *data = load(arguments[2], &size);
    if (strcmp(mode, "basics") == 0) {
        test_helpers();
        test_strings();
        test_policy();
        test_load_config_layout();
        test_original(data, size);
        test_overlap_and_cycle(data, size);
    } else if (strcmp(mode, "truncation") == 0) {
        test_truncation(data, size);
    } else if (strcmp(mode, "corruption") == 0) {
        test_corruption(data, size);
    } else if (strcmp(mode, "mutation") == 0 && count == 4) {
        test_mutations(data, size, (uint32_t)strtoul(arguments[3], NULL, 10));
    } else {
        failures = 1;
    }
    free(data);
    printf("%s: %llu checks, %u failures\n", mode, checks, failures);
    return failures == 0 ? 0 : 1;
}
