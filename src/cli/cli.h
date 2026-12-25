#ifndef PEELWRIGHT_CLI_H
#define PEELWRIGHT_CLI_H

#include "peelwright/peelwright.h"

#include <stdbool.h>
#include <wchar.h>

enum {
    EXIT_OK = 0,
    EXIT_POLICY = 1,
    EXIT_USAGE = 2,
    EXIT_UNREADABLE = 3,
    EXIT_INTERNAL = 4
};

typedef enum cli_command {
    COMMAND_HELP,
    COMMAND_VERSION,
    COMMAND_INSPECT,
    COMMAND_SCAN,
    COMMAND_COMPARE
} cli_command;

typedef enum cli_format {
    OUTPUT_TEXT,
    OUTPUT_JSON,
    OUTPUT_HTML
} cli_format;

typedef struct cli_options {
    cli_command command;
    cli_format format;
    const char *paths[2];
    int path_count;
    const char *output;
    uint32_t required_checks;
    bool strings;
    uint32_t minimum_length;
    uint32_t maximum_strings;
    bool recursive;
    bool all_files;
    bool fail_on_regression;
} cli_options;

bool parse_options(int count, char **arguments, cli_options *options, char *problem, size_t problem_size);

wchar_t *absolute_path(const char *path);
char *to_utf8(const wchar_t *text);
wchar_t *to_wide(const char *text);

void write_error(const char *text);
bool write_output(const cli_options *options, const char *text, size_t length);
bool open_input(const char *path, const char *label, pw_image **image);

int run_scan(const cli_options *options);

#endif
