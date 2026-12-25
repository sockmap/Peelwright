#include "cli.h"

#include "text.h"

#include <stdlib.h>
#include <string.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define TEMPLATE_MARKER "__PEELWRIGHT_REPORT__"

wchar_t *to_wide(const char *text)
{
    int length = MultiByteToWideChar(CP_UTF8, 0, text, -1, NULL, 0);
    wchar_t *wide = length > 0 ? calloc((size_t)length, sizeof(*wide)) : NULL;
    if (wide != NULL) {
        MultiByteToWideChar(CP_UTF8, 0, text, -1, wide, length);
    }
    return wide;
}

char *to_utf8(const wchar_t *text)
{
    int length = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
    char *narrow = length > 0 ? calloc((size_t)length, 1) : NULL;
    if (narrow != NULL) {
        WideCharToMultiByte(CP_UTF8, 0, text, -1, narrow, length, NULL, NULL);
    }
    return narrow;
}

static wchar_t *join_prefix(const wchar_t *prefix, const wchar_t *path)
{
    size_t length = wcslen(prefix) + wcslen(path) + 1;
    wchar_t *joined = calloc(length, sizeof(*joined));
    if (joined != NULL) {
        wcscpy_s(joined, length, prefix);
        wcscat_s(joined, length, path);
    }
    return joined;
}

wchar_t *absolute_path(const char *path)
{
    wchar_t *wide = to_wide(path);
    wchar_t *result = NULL;
    if (wide == NULL) {
        return NULL;
    }
    DWORD length = GetFullPathNameW(wide, 0, NULL, NULL);
    wchar_t *full = length != 0 ? calloc(length, sizeof(*full)) : NULL;
    if (full != NULL && GetFullPathNameW(wide, length, full, NULL) < length) {
        if (wcsncmp(full, L"\\\\?\\", 4) == 0 || wcsncmp(full, L"\\\\.\\", 4) == 0) {
            result = join_prefix(L"", full);
        } else if (wcsncmp(full, L"\\\\", 2) == 0) {
            result = join_prefix(L"\\\\?\\UNC\\", full + 2);
        } else {
            result = join_prefix(L"\\\\?\\", full);
        }
    }
    free(full);
    free(wide);
    return result;
}

static bool write_handle(HANDLE handle, const char *text, size_t length)
{
    size_t total = 0;
    while (total < length) {
        DWORD written = 0;
        DWORD chunk = (DWORD)(length - total < 0x100000 ? length - total : 0x100000);
        if (!WriteFile(handle, text + total, chunk, &written, NULL) || written == 0) {
            return false;
        }
        total += written;
    }
    return true;
}

static bool write_stream(DWORD stream, const char *text, size_t length)
{
    HANDLE handle = GetStdHandle(stream);
    DWORD mode = 0;
    if (handle == NULL || handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (!GetConsoleMode(handle, &mode)) {
        return write_handle(handle, text, length);
    }
    wchar_t *wide = to_wide(text);
    bool complete = wide != NULL;
    size_t remaining = complete ? wcslen(wide) : 0;
    const wchar_t *position = wide;
    while (complete && remaining != 0) {
        DWORD written = 0;
        DWORD chunk = (DWORD)(remaining < 8192 ? remaining : 8192);
        complete = WriteConsoleW(handle, position, chunk, &written, NULL) && written != 0;
        position += written;
        remaining -= written;
    }
    free(wide);
    return complete;
}

void write_error(const char *text)
{
    text_buffer line = {0};
    byte_view view = {(const uint8_t *)text, strlen(text)};
    text_puts(&line, "peelwright: ");
    text_put_bytes(&line, view, text_put_visible);
    text_puts(&line, "\n");
    if (!line.failed) {
        write_stream(STD_ERROR_HANDLE, line.data, line.length);
    }
    text_release(&line);
}

static bool holds_executable(const wchar_t *path)
{
    char magic[2] = {0};
    DWORD received = 0;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                              OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    bool found = ReadFile(file, magic, 2, &received, NULL) && received == 2 && magic[0] == 'M' && magic[1] == 'Z';
    CloseHandle(file);
    return found;
}

static bool write_file(const char *path, const char *text, size_t length)
{
    wchar_t *wide = absolute_path(path);
    if (wide == NULL) {
        write_error("The output path is not valid.");
        return false;
    }
    if (holds_executable(wide)) {
        write_error("The output path names an existing executable file. Nothing was written.");
        free(wide);
        return false;
    }
    HANDLE file = CreateFileW(wide, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    free(wide);
    bool complete = file != INVALID_HANDLE_VALUE && write_handle(file, text, length);
    if (file != INVALID_HANDLE_VALUE) {
        complete = CloseHandle(file) && complete;
    }
    if (!complete) {
        write_error("The output file could not be written.");
    }
    return complete;
}

static bool load_template(byte_view *page)
{
    HRSRC resource = FindResourceW(NULL, L"PEELWRIGHT_TEMPLATE", MAKEINTRESOURCEW(10));
    HGLOBAL loaded = resource != NULL ? LoadResource(NULL, resource) : NULL;
    page->data = loaded != NULL ? LockResource(loaded) : NULL;
    page->size = page->data != NULL ? SizeofResource(NULL, resource) : 0;
    return page->size != 0;
}

static bool find_marker(byte_view page, size_t *position)
{
    size_t length = strlen(TEMPLATE_MARKER);
    for (size_t i = 0; i + length <= page.size; i++) {
        if (memcmp(page.data + i, TEMPLATE_MARKER, length) == 0) {
            *position = i;
            return true;
        }
    }
    return false;
}

static bool write_html(const char *path, const char *json, size_t length)
{
    byte_view page = {0};
    size_t position = 0;
    text_buffer document = {0};
    if (!load_template(&page) || !find_marker(page, &position)) {
        write_error("This build does not include the HTML report. Build it with PEELWRIGHT_REPORT_UI=ON.");
        return false;
    }
    size_t rest = position + strlen(TEMPLATE_MARKER);
    text_append(&document, (const char *)page.data, position);
    text_append(&document, json, length);
    text_append(&document, (const char *)page.data + rest, page.size - rest);
    bool complete = !document.failed && write_file(path, document.data, document.length);
    if (document.failed) {
        write_error("There is not enough memory.");
    }
    text_release(&document);
    return complete;
}

bool write_output(const cli_options *options, const char *text, size_t length)
{
    if (options->format == OUTPUT_HTML) {
        return write_html(options->output, text, length);
    }
    if (options->output != NULL) {
        return write_file(options->output, text, length);
    }
    return write_stream(STD_OUTPUT_HANDLE, text, length);
}
