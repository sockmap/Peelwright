#ifndef PEELWRIGHT_H
#define PEELWRIGHT_H

#include <stddef.h>
#include <stdint.h>

#if defined(PEELWRIGHT_SHARED) && defined(PEELWRIGHT_BUILDING)
#define PW_API __declspec(dllexport)
#elif defined(PEELWRIGHT_SHARED)
#define PW_API __declspec(dllimport)
#else
#define PW_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define PW_API_VERSION 1

typedef struct pw_image pw_image;

typedef enum pw_status {
    PW_OK = 0,
    PW_INVALID_ARGUMENT = 1,
    PW_OUT_OF_MEMORY = 2,
    PW_IO_ERROR = 3,
    PW_TOO_LARGE = 4,
    PW_NOT_PE = 5,
    PW_MALFORMED = 6
} pw_status;

typedef enum pw_check_status {
    PW_CHECK_PASS = 0,
    PW_CHECK_FAIL = 1,
    PW_CHECK_UNKNOWN = 2,
    PW_CHECK_NOT_APPLICABLE = 3
} pw_check_status;

typedef enum pw_check_id {
    PW_CHECK_ASLR = 0,
    PW_CHECK_HIGH_ENTROPY_ASLR = 1,
    PW_CHECK_DEP = 2,
    PW_CHECK_CFG = 3,
    PW_CHECK_CET = 4,
    PW_CHECK_STACK_COOKIES = 5,
    PW_CHECK_SAFESEH = 6,
    PW_CHECK_WX_SECTIONS = 7,
    PW_CHECK_SIGNATURE_PRESENT = 8,
    PW_CHECK_COUNT = 9
} pw_check_id;

typedef enum pw_format {
    PW_FORMAT_TEXT = 0,
    PW_FORMAT_JSON = 1
} pw_format;

typedef struct pw_summary {
    size_t struct_size;
    uint64_t file_size;
    uint64_t image_base;
    uint32_t entry_point;
    uint32_t image_size;
    uint32_t timestamp;
    uint16_t machine;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint16_t is_pe32_plus;
    uint32_t note_count;
    char sha256[65];
} pw_summary;

typedef struct pw_section {
    size_t struct_size;
    char name[64];
    uint32_t virtual_address;
    uint32_t virtual_size;
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t characteristics;
    double entropy;
} pw_section;

typedef struct pw_check {
    size_t struct_size;
    pw_check_status status;
    const char *id;
    const char *title;
    const char *detail;
    const char *why;
    const char *fix;
} pw_check;

typedef struct pw_report_options {
    size_t struct_size;
    uint32_t required_checks;
    uint32_t include_strings;
    uint32_t minimum_string_length;
    uint32_t maximum_strings;
} pw_report_options;

PW_API uint32_t pw_api_version(void);
PW_API const char *pw_version(void);
PW_API const char *pw_status_message(pw_status status);

PW_API pw_status pw_open_file(const char *utf8_path, pw_image **image);
PW_API pw_status pw_open_memory(const void *data, size_t size, const char *label, pw_image **image);
PW_API void pw_close(pw_image *image);

PW_API pw_status pw_get_summary(const pw_image *image, pw_summary *summary);
PW_API size_t pw_section_count(const pw_image *image);
PW_API pw_status pw_get_section(const pw_image *image, size_t index, pw_section *section);
PW_API pw_status pw_get_check(const pw_image *image, pw_check_id id, pw_check *check);

PW_API pw_status pw_parse_policy(const char *text, uint32_t *required_checks);
PW_API uint32_t pw_policy_violations(const pw_image *image, uint32_t required_checks);

PW_API pw_status pw_render_report(const pw_image *image, const pw_report_options *options,
                                  pw_format format, char **text, size_t *length);
PW_API pw_status pw_render_comparison(const pw_image *before, const pw_image *after,
                                      pw_format format, uint32_t *regressions, char **text,
                                      size_t *length);
PW_API void pw_free_text(char *text);

#ifdef __cplusplus
}
#endif

#endif
