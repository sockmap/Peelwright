#include "cli.h"

#include "checks.h"
#include "names.h"
#include "render.h"

#include <stdlib.h>
#include <string.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef struct path_list {
    wchar_t **items;
    size_t count;
    size_t capacity;
} path_list;

typedef struct scan_state {
    const cli_options *options;
    text_buffer rows;
    text_buffer problems;
    json_writer row_json;
    json_writer problem_json;
    size_t inspected;
    size_t violating;
    size_t skipped;
    size_t failed;
    size_t passed[PW_CHECK_COUNT];
    size_t applicable[PW_CHECK_COUNT];
} scan_state;

static void release_paths(path_list *paths)
{
    for (size_t i = 0; i < paths->count; i++) {
        free(paths->items[i]);
    }
    free(paths->items);
    memset(paths, 0, sizeof(*paths));
}

static wchar_t *join_path(const wchar_t *folder, const wchar_t *name)
{
    size_t length = wcslen(folder) + wcslen(name) + 2;
    wchar_t *joined = calloc(length, sizeof(*joined));
    if (joined != NULL) {
        wcscpy_s(joined, length, folder);
        if (folder[0] != L'\0' && folder[wcslen(folder) - 1] != L'\\') {
            wcscat_s(joined, length, L"\\");
        }
        wcscat_s(joined, length, name);
    }
    return joined;
}

static bool add_path(path_list *paths, const wchar_t *folder, const wchar_t *name)
{
    wchar_t *path = join_path(folder, name);
    if (path == NULL || !grow_array((void **)&paths->items, &paths->capacity, paths->count, sizeof(*paths->items))) {
        free(path);
        return false;
    }
    paths->items[paths->count++] = path;
    return true;
}

static bool has_image_extension(const wchar_t *name)
{
    static const wchar_t *const extensions[] = {L".exe", L".dll", L".sys", L".ocx", L".cpl",
                                                L".scr", L".efi", L".pyd", L".node"};
    const wchar_t *extension = wcsrchr(name, L'.');
    for (size_t i = 0; extension != NULL && i < sizeof(extensions) / sizeof(extensions[0]); i++) {
        if (_wcsicmp(extension, extensions[i]) == 0) {
            return true;
        }
    }
    return false;
}

static bool add_problem(scan_state *state, const wchar_t *path, const char *message, bool failure)
{
    char *narrow = to_utf8(path);
    if (narrow == NULL) {
        return false;
    }
    if (failure) {
        state->failed++;
    } else {
        state->skipped++;
    }
    if (state->options->format == OUTPUT_TEXT) {
        byte_view view = {(const uint8_t *)narrow, strlen(narrow)};
        text_puts(&state->problems, failure ? "  error    " : "  skipped  ");
        text_put_bytes(&state->problems, view, text_put_visible);
        text_format(&state->problems, ": %s\n", message);
    } else {
        json_open(&state->problem_json, '{');
        json_key(&state->problem_json, "path");
        json_string(&state->problem_json, narrow);
        json_key(&state->problem_json, "message");
        json_string(&state->problem_json, message);
        json_key(&state->problem_json, "skipped");
        json_bool(&state->problem_json, !failure);
        json_close(&state->problem_json, '}');
    }
    free(narrow);
    return true;
}

static bool list_folder(scan_state *state, const wchar_t *root, const wchar_t *relative, path_list *files,
                        path_list *folders)
{
    WIN32_FIND_DATAW entry = {0};
    wchar_t *folder = join_path(root, relative);
    wchar_t *pattern = folder != NULL ? join_path(folder, L"*") : NULL;
    bool complete = pattern != NULL;
    HANDLE search = complete ? FindFirstFileExW(pattern, FindExInfoBasic, &entry, FindExSearchNameMatch, NULL,
                                                FIND_FIRST_EX_LARGE_FETCH)
                             : INVALID_HANDLE_VALUE;
    free(folder);
    free(pattern);
    if (complete && search == INVALID_HANDLE_VALUE) {
        return add_problem(state, relative[0] != L'\0' ? relative : L".", "The folder could not be listed.", true);
    }
    while (complete) {
        bool is_folder = (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        bool is_link = (entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        bool is_self = wcscmp(entry.cFileName, L".") == 0 || wcscmp(entry.cFileName, L"..") == 0;
        if (is_folder && !is_self && !is_link && state->options->recursive) {
            complete = add_path(folders, relative, entry.cFileName);
        } else if (!is_folder && (state->options->all_files || has_image_extension(entry.cFileName))) {
            complete = add_path(files, relative, entry.cFileName);
        }
        if (!complete || !FindNextFileW(search, &entry)) {
            break;
        }
    }
    if (search != INVALID_HANDLE_VALUE) {
        FindClose(search);
    }
    return complete;
}

static int order_paths(const void *left, const void *right)
{
    const wchar_t *a = *(const wchar_t *const *)left;
    const wchar_t *b = *(const wchar_t *const *)right;
    int order = _wcsicmp(a, b);
    return order != 0 ? order : wcscmp(a, b);
}

static bool find_files(scan_state *state, const wchar_t *root, path_list *files)
{
    path_list folders = {0};
    bool complete = add_path(&folders, L"", L"");
    while (complete && folders.count != 0) {
        wchar_t *relative = folders.items[--folders.count];
        complete = list_folder(state, root, relative, files, &folders);
        free(relative);
    }
    release_paths(&folders);
    if (complete && files->count != 0) {
        qsort(files->items, files->count, sizeof(*files->items), order_paths);
    }
    return complete;
}

static void write_json_row(scan_state *state, const pw_image *image, uint32_t violations)
{
    json_writer *json = &state->row_json;
    json_open(json, '{');
    json_key(json, "path");
    json_string(json, image->label);
    json_key(json, "size");
    json_unsigned(json, image->file.size);
    json_key(json, "sha256");
    json_string(json, image->sha256);
    json_key(json, "format");
    json_string(json, image->pe32_plus ? "PE32+" : "PE32");
    json_key(json, "machine");
    json_string(json, machine_name(image->machine));
    json_key(json, "notes");
    json_unsigned(json, image->note_count);
    json_policy(json, state->options->required_checks, violations);
    json_key(json, "checks");
    json_open(json, '{');
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        json_key(json, check_texts[i].id);
        json_open(json, '{');
        json_key(json, "status");
        json_string(json, check_status_name(image->checks[i].status));
        json_key(json, "detail");
        json_string(json, image->checks[i].detail);
        json_close(json, '}');
    }
    json_close(json, '}');
    json_close(json, '}');
}

static void write_text_row(scan_state *state, const pw_image *image, uint32_t violations)
{
    static const char *const marks[] = {"yes", "NO", "?", "-"};
    byte_view label = {(const uint8_t *)image->label, strlen(image->label)};
    text_puts(&state->rows, violations != 0 ? "! " : "  ");
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        text_format(&state->rows, "%-6s", marks[image->checks[i].status]);
    }
    text_format(&state->rows, "%-7s", machine_name(image->machine));
    text_put_bytes(&state->rows, label, text_put_visible);
    text_puts(&state->rows, "\n");
}

static bool scan_file(scan_state *state, const wchar_t *root, const wchar_t *relative)
{
    wchar_t *full = join_path(root, relative);
    char *path = full != NULL ? to_utf8(full) : NULL;
    char *label = to_utf8(relative);
    pw_image *image = NULL;
    bool ready = path != NULL && label != NULL;
    pw_status status = ready ? pw_open_file(path, &image) : PW_OUT_OF_MEMORY;
    free(full);
    free(path);
    if (status == PW_OUT_OF_MEMORY) {
        free(label);
        return false;
    }
    if (status != PW_OK) {
        free(label);
        return add_problem(state, relative, pw_status_message(status), status != PW_NOT_PE);
    }
    free(image->label);
    image->label = label;
    uint32_t violations = pw_policy_violations(image, state->options->required_checks);
    state->inspected++;
    state->violating += violations != 0;
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        state->applicable[i] += image->checks[i].status != PW_CHECK_NOT_APPLICABLE;
        state->passed[i] += image->checks[i].status == PW_CHECK_PASS;
    }
    if (state->options->format == OUTPUT_TEXT) {
        write_text_row(state, image, violations);
    } else {
        write_json_row(state, image, violations);
    }
    pw_close(image);
    return !state->rows.failed && !state->problems.failed;
}

static void finish_json(const scan_state *state, text_buffer *out)
{
    json_writer json = {out, false};
    json_open(&json, '{');
    json_tool(&json, "folder");
    json_key(&json, "root");
    json_string(&json, state->options->paths[0]);
    json_key(&json, "recursive");
    json_bool(&json, state->options->recursive);
    json_key(&json, "totals");
    json_open(&json, '{');
    json_key(&json, "inspected");
    json_unsigned(&json, state->inspected);
    json_key(&json, "violating");
    json_unsigned(&json, state->violating);
    json_key(&json, "skipped");
    json_unsigned(&json, state->skipped);
    json_key(&json, "failed");
    json_unsigned(&json, state->failed);
    json_close(&json, '}');
    json_key(&json, "definitions");
    json_open(&json, '[');
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        json_open(&json, '{');
        json_key(&json, "id");
        json_string(&json, check_texts[i].id);
        json_key(&json, "title");
        json_string(&json, check_texts[i].title);
        json_key(&json, "why");
        json_string(&json, check_texts[i].why);
        json_key(&json, "fix");
        json_string(&json, check_texts[i].fix);
        json_key(&json, "required");
        json_bool(&json, (state->options->required_checks & (1u << i)) != 0);
        json_key(&json, "passed");
        json_unsigned(&json, state->passed[i]);
        json_key(&json, "applicable");
        json_unsigned(&json, state->applicable[i]);
        json_close(&json, '}');
    }
    json_close(&json, ']');
    json_key(&json, "files");
    json_open(&json, '[');
    text_append(out, state->rows.data, state->rows.length);
    json_close(&json, ']');
    json_key(&json, "problems");
    json_open(&json, '[');
    text_append(out, state->problems.data, state->problems.length);
    json_close(&json, ']');
    json_close(&json, '}');
    text_puts(out, "\n");
}

static void finish_text(const scan_state *state, text_buffer *out)
{
    static const char *const columns[] = {"ASLR", "HE", "DEP", "CFG", "CET", "GS", "SEH", "W^X", "SIGN"};
    text_puts(out, "  ");
    for (size_t i = 0; i < PW_CHECK_COUNT; i++) {
        text_format(out, "%-6s", columns[i]);
    }
    text_format(out, "%-7s%s\n", "CPU", "File");
    text_append(out, state->rows.data, state->rows.length);
    if (state->problems.length != 0) {
        text_puts(out, "\nNot inspected\n");
        text_append(out, state->problems.data, state->problems.length);
    }
    text_format(out, "\n%zu inspected, %zu skipped, %zu failed to read\n", state->inspected, state->skipped,
                state->failed);
    if (state->options->required_checks != 0) {
        text_format(out, "%zu do not meet the policy (marked !)\n", state->violating);
    }
}

static int scan_exit_code(const scan_state *state)
{
    if (state->violating != 0) {
        return EXIT_POLICY;
    }
    return state->failed != 0 ? EXIT_UNREADABLE : EXIT_OK;
}

int run_scan(const cli_options *options)
{
    scan_state state = {0};
    path_list files = {0};
    text_buffer out = {0};
    int exit_code = EXIT_INTERNAL;
    wchar_t *root = absolute_path(options->paths[0]);
    DWORD attributes = root != NULL ? GetFileAttributesW(root) : INVALID_FILE_ATTRIBUTES;
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        write_error("The folder does not exist or cannot be opened.");
        free(root);
        return EXIT_UNREADABLE;
    }
    state.options = options;
    state.row_json.out = &state.rows;
    state.problem_json.out = &state.problems;
    bool complete = find_files(&state, root, &files);
    for (size_t i = 0; complete && i < files.count; i++) {
        complete = scan_file(&state, root, files.items[i]);
    }
    if (complete) {
        if (options->format == OUTPUT_TEXT) {
            finish_text(&state, &out);
        } else {
            finish_json(&state, &out);
        }
        complete = !out.failed;
    }
    if (!complete) {
        write_error("There is not enough memory to finish the scan.");
    } else if (write_output(options, out.data, out.length)) {
        exit_code = scan_exit_code(&state);
    }
    text_release(&out);
    text_release(&state.rows);
    text_release(&state.problems);
    release_paths(&files);
    free(root);
    return exit_code;
}
