#ifndef PEELWRIGHT_RENDER_H
#define PEELWRIGHT_RENDER_H

#include "model.h"
#include "names.h"
#include "text.h"

typedef struct render_options {
    uint32_t required_checks;
    bool include_strings;
    size_t minimum_string_length;
    size_t maximum_strings;
} render_options;

bool render_report_json(const pw_image *image, const render_options *options, text_buffer *out);
bool render_report_text(const pw_image *image, const render_options *options, text_buffer *out);
bool render_comparison(const pw_image *before, const pw_image *after, pw_format format, uint32_t *regressions,
                       text_buffer *out);

void json_tool(json_writer *json, const char *kind);
void json_checks(json_writer *json, const pw_image *image);
void json_policy(json_writer *json, uint32_t required, uint32_t violations);
void json_flags(json_writer *json, flag_table table, uint32_t value);
void format_timestamp(uint32_t timestamp, char output[32]);
void format_guid(const uint8_t guid[16], char output[40]);
void put_resource_key(text_buffer *out, const pe_resource_key *key, bool is_type, code_point_sink sink);
void put_permissions(text_buffer *out, uint32_t characteristics);

#endif
