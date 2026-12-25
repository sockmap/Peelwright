#ifndef PEELWRIGHT_TEXT_H
#define PEELWRIGHT_TEXT_H

#include "bytes.h"

typedef struct text_buffer {
    char *data;
    size_t length;
    size_t capacity;
    bool failed;
} text_buffer;

typedef struct json_writer {
    text_buffer *out;
    bool needs_comma;
} json_writer;

typedef void (*code_point_sink)(text_buffer *out, uint32_t code_point);

void text_release(text_buffer *buffer);
char *text_detach(text_buffer *buffer, size_t *length);
void text_append(text_buffer *buffer, const char *text, size_t length);
void text_puts(text_buffer *buffer, const char *text);
void text_format(text_buffer *buffer, const char *format, ...);
void text_put_decimal(text_buffer *buffer, double value);
void text_put_code_point(text_buffer *buffer, uint32_t code_point);
void text_put_visible(text_buffer *buffer, uint32_t code_point);
void text_put_json(text_buffer *buffer, uint32_t code_point);
void text_put_bytes(text_buffer *buffer, byte_view bytes, code_point_sink sink);
void text_put_utf16(text_buffer *buffer, byte_view bytes, code_point_sink sink);

void json_open(json_writer *json, char bracket);
void json_close(json_writer *json, char bracket);
void json_key(json_writer *json, const char *key);
void json_string(json_writer *json, const char *value);
void json_bytes(json_writer *json, byte_view value);
void json_utf16(json_writer *json, byte_view value);
void json_unsigned(json_writer *json, uint64_t value);
void json_hex(json_writer *json, uint64_t value);
void json_decimal(json_writer *json, double value);
void json_bool(json_writer *json, bool value);
void json_null(json_writer *json);

#endif
