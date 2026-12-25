#include "text.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void text_release(text_buffer *buffer)
{
    free(buffer->data);
    memset(buffer, 0, sizeof(*buffer));
}

char *text_detach(text_buffer *buffer, size_t *length)
{
    text_append(buffer, "", 0);
    if (buffer->failed) {
        text_release(buffer);
        return NULL;
    }
    char *data = buffer->data;
    *length = buffer->length;
    memset(buffer, 0, sizeof(*buffer));
    return data;
}

static bool reserve_text(text_buffer *buffer, size_t extra)
{
    if (buffer->failed || extra > SIZE_MAX / 2 - buffer->length) {
        buffer->failed = true;
        return false;
    }
    size_t needed = buffer->length + extra + 1;
    if (needed <= buffer->capacity) {
        return true;
    }
    size_t capacity = buffer->capacity == 0 ? 256 : buffer->capacity;
    while (capacity < needed) {
        capacity *= 2;
    }
    char *grown = realloc(buffer->data, capacity);
    if (grown == NULL) {
        buffer->failed = true;
        return false;
    }
    buffer->data = grown;
    buffer->capacity = capacity;
    return true;
}

void text_append(text_buffer *buffer, const char *text, size_t length)
{
    if (!reserve_text(buffer, length)) {
        return;
    }
    if (length != 0) {
        memcpy(buffer->data + buffer->length, text, length);
    }
    buffer->length += length;
    buffer->data[buffer->length] = '\0';
}

void text_puts(text_buffer *buffer, const char *text)
{
    text_append(buffer, text, strlen(text));
}

void text_format(text_buffer *buffer, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    int needed = vsnprintf(NULL, 0, format, arguments);
    va_end(arguments);
    if (needed < 0 || !reserve_text(buffer, (size_t)needed)) {
        buffer->failed = true;
        return;
    }
    va_start(arguments, format);
    vsnprintf(buffer->data + buffer->length, (size_t)needed + 1, format, arguments);
    va_end(arguments);
    buffer->length += (size_t)needed;
}

void text_put_decimal(text_buffer *buffer, double value)
{
    unsigned long long thousandths = (unsigned long long)(value * 1000.0 + 0.5);
    text_format(buffer, "%llu.%03llu", thousandths / 1000, thousandths % 1000);
}

void text_put_code_point(text_buffer *buffer, uint32_t code_point)
{
    char bytes[4];
    size_t length = 0;
    if (code_point < 0x80) {
        bytes[length++] = (char)code_point;
    } else if (code_point < 0x800) {
        bytes[length++] = (char)(0xC0 | (code_point >> 6));
        bytes[length++] = (char)(0x80 | (code_point & 0x3F));
    } else if (code_point < 0x10000) {
        bytes[length++] = (char)(0xE0 | (code_point >> 12));
        bytes[length++] = (char)(0x80 | ((code_point >> 6) & 0x3F));
        bytes[length++] = (char)(0x80 | (code_point & 0x3F));
    } else {
        bytes[length++] = (char)(0xF0 | (code_point >> 18));
        bytes[length++] = (char)(0x80 | ((code_point >> 12) & 0x3F));
        bytes[length++] = (char)(0x80 | ((code_point >> 6) & 0x3F));
        bytes[length++] = (char)(0x80 | (code_point & 0x3F));
    }
    text_append(buffer, bytes, length);
}

static bool is_control(uint32_t code_point)
{
    return code_point < 0x20 || (code_point >= 0x7F && code_point < 0xA0);
}

static bool reorders_text(uint32_t code_point)
{
    return code_point == 0x061C || (code_point >= 0x200E && code_point <= 0x200F) ||
           (code_point >= 0x2028 && code_point <= 0x202E) ||
           (code_point >= 0x2066 && code_point <= 0x2069);
}

void text_put_visible(text_buffer *buffer, uint32_t code_point)
{
    if (is_control(code_point)) {
        text_format(buffer, "\\x%02x", code_point);
    } else if (reorders_text(code_point)) {
        text_format(buffer, "\\u%04x", code_point);
    } else {
        text_put_code_point(buffer, code_point);
    }
}

void text_put_json(text_buffer *buffer, uint32_t code_point)
{
    if (code_point == '"' || code_point == '\\') {
        char escaped[2] = {'\\', (char)code_point};
        text_append(buffer, escaped, 2);
    } else if (is_control(code_point) || reorders_text(code_point) || code_point == '<' ||
               code_point == '>' || code_point == '&') {
        text_format(buffer, "\\u%04x", code_point);
    } else {
        text_put_code_point(buffer, code_point);
    }
}

static size_t decode_utf8(byte_view bytes, size_t offset, uint32_t *code_point)
{
    uint8_t lead = bytes.data[offset];
    size_t length = lead < 0x80 ? 1 : (lead & 0xE0) == 0xC0 ? 2 : (lead & 0xF0) == 0xE0 ? 3 : (lead & 0xF8) == 0xF0 ? 4 : 0;
    static const uint32_t minimum[5] = {0, 0, 0x80, 0x800, 0x10000};
    static const uint8_t lead_mask[5] = {0, 0x7F, 0x1F, 0x0F, 0x07};
    if (length == 0 || length > bytes.size - offset) {
        return 0;
    }
    uint32_t value = lead & lead_mask[length];
    for (size_t i = 1; i < length; i++) {
        uint8_t next = bytes.data[offset + i];
        if ((next & 0xC0) != 0x80) {
            return 0;
        }
        value = (value << 6) | (next & 0x3F);
    }
    if (value < minimum[length] || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF)) {
        return 0;
    }
    *code_point = value;
    return length;
}

void text_put_bytes(text_buffer *buffer, byte_view bytes, code_point_sink sink)
{
    size_t offset = 0;
    while (offset < bytes.size) {
        uint32_t code_point = 0;
        size_t length = decode_utf8(bytes, offset, &code_point);
        if (length == 0) {
            code_point = bytes.data[offset];
            length = 1;
        }
        sink(buffer, code_point);
        offset += length;
    }
}

void text_put_utf16(text_buffer *buffer, byte_view bytes, code_point_sink sink)
{
    uint64_t offset = 0;
    uint16_t unit = 0;
    while (read_u16(bytes, offset, &unit)) {
        uint32_t code_point = unit;
        uint16_t low = 0;
        offset += 2;
        if (unit >= 0xD800 && unit <= 0xDFFF) {
            code_point = 0xFFFD;
            if (unit < 0xDC00 && read_u16(bytes, offset, &low) && low >= 0xDC00 && low <= 0xDFFF) {
                code_point = 0x10000 + (((uint32_t)unit - 0xD800) << 10) + (low - 0xDC00u);
                offset += 2;
            }
        }
        sink(buffer, code_point);
    }
}

static void begin_value(json_writer *json)
{
    if (json->needs_comma) {
        text_append(json->out, ",", 1);
    }
    json->needs_comma = true;
}

void json_open(json_writer *json, char bracket)
{
    begin_value(json);
    text_append(json->out, &bracket, 1);
    json->needs_comma = false;
}

void json_close(json_writer *json, char bracket)
{
    text_append(json->out, &bracket, 1);
    json->needs_comma = true;
}

void json_key(json_writer *json, const char *key)
{
    begin_value(json);
    text_format(json->out, "\"%s\":", key);
    json->needs_comma = false;
}

void json_bytes(json_writer *json, byte_view value)
{
    begin_value(json);
    text_append(json->out, "\"", 1);
    text_put_bytes(json->out, value, text_put_json);
    text_append(json->out, "\"", 1);
}

void json_string(json_writer *json, const char *value)
{
    byte_view view = {(const uint8_t *)value, strlen(value)};
    json_bytes(json, view);
}

void json_utf16(json_writer *json, byte_view value)
{
    begin_value(json);
    text_append(json->out, "\"", 1);
    text_put_utf16(json->out, value, text_put_json);
    text_append(json->out, "\"", 1);
}

void json_unsigned(json_writer *json, uint64_t value)
{
    begin_value(json);
    text_format(json->out, "%llu", (unsigned long long)value);
}

void json_hex(json_writer *json, uint64_t value)
{
    begin_value(json);
    text_format(json->out, "\"0x%llx\"", (unsigned long long)value);
}

void json_decimal(json_writer *json, double value)
{
    begin_value(json);
    text_put_decimal(json->out, value);
}

void json_bool(json_writer *json, bool value)
{
    begin_value(json);
    text_puts(json->out, value ? "true" : "false");
}

void json_null(json_writer *json)
{
    begin_value(json);
    text_puts(json->out, "null");
}
