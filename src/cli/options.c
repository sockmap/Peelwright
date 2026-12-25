#include "cli.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct argument_reader {
    int count;
    char **values;
    int position;
    char *problem;
    size_t problem_size;
} argument_reader;

static bool fail_with(argument_reader *reader, const char *format, const char *value)
{
    snprintf(reader->problem, reader->problem_size, format, value);
    return false;
}

static const char *next_value(argument_reader *reader, const char *option)
{
    if (reader->position + 1 >= reader->count) {
        fail_with(reader, "%s needs a value.", option);
        return NULL;
    }
    return reader->values[++reader->position];
}

static bool read_number(argument_reader *reader, const char *option, uint32_t minimum, uint32_t maximum, uint32_t *value)
{
    const char *text = next_value(reader, option);
    if (text == NULL) {
        return false;
    }
    size_t length = strlen(text);
    if (length == 0 || length > 9 || strspn(text, "0123456789") != length) {
        return fail_with(reader, "%s needs a whole number.", option);
    }
    unsigned long parsed = strtoul(text, NULL, 10);
    if (parsed < minimum || parsed > maximum) {
        return fail_with(reader, "The number given to %s is out of range.", option);
    }
    *value = (uint32_t)parsed;
    return true;
}

static bool read_format(argument_reader *reader, cli_options *options)
{
    static const char *const names[] = {"text", "json", "html"};
    const char *text = next_value(reader, "--format");
    if (text == NULL) {
        return false;
    }
    for (int i = 0; i < 3; i++) {
        if (strcmp(text, names[i]) == 0) {
            options->format = (cli_format)i;
            return true;
        }
    }
    return fail_with(reader, "Unknown format \"%.60s\". Use text, json or html.", text);
}

static bool read_policy(argument_reader *reader, cli_options *options)
{
    const char *text = next_value(reader, "--policy");
    if (text == NULL) {
        return false;
    }
    if (pw_parse_policy(text, &options->required_checks) != PW_OK) {
        return fail_with(reader, "Unknown policy \"%.60s\". Use baseline, strict or a list of check names.", text);
    }
    return true;
}

static bool read_option(argument_reader *reader, cli_options *options, const char *name)
{
    if (strcmp(name, "--format") == 0) {
        return read_format(reader, options);
    }
    if (strcmp(name, "--output") == 0) {
        options->output = next_value(reader, name);
        return options->output != NULL;
    }
    if (strcmp(name, "--policy") == 0 && options->command != COMMAND_COMPARE) {
        return read_policy(reader, options);
    }
    if (options->command == COMMAND_INSPECT) {
        if (strcmp(name, "--strings") == 0) {
            options->strings = true;
            return true;
        }
        if (strcmp(name, "--min-length") == 0) {
            return read_number(reader, name, 3, 256, &options->minimum_length);
        }
        if (strcmp(name, "--max-strings") == 0) {
            return read_number(reader, name, 1, 1000000, &options->maximum_strings);
        }
    }
    if (options->command == COMMAND_SCAN && strcmp(name, "--recursive") == 0) {
        options->recursive = true;
        return true;
    }
    if (options->command == COMMAND_SCAN && strcmp(name, "--all-files") == 0) {
        options->all_files = true;
        return true;
    }
    if (options->command == COMMAND_COMPARE && strcmp(name, "--fail-on-regression") == 0) {
        options->fail_on_regression = true;
        return true;
    }
    return fail_with(reader, "Unknown option %.60s for this command.", name);
}

static bool read_command(argument_reader *reader, cli_options *options)
{
    const char *name = reader->count < 2 ? "help" : reader->values[1];
    if (strcmp(name, "help") == 0 || strcmp(name, "--help") == 0 || strcmp(name, "-h") == 0) {
        options->command = COMMAND_HELP;
    } else if (strcmp(name, "version") == 0 || strcmp(name, "--version") == 0) {
        options->command = COMMAND_VERSION;
    } else if (strcmp(name, "inspect") == 0) {
        options->command = COMMAND_INSPECT;
    } else if (strcmp(name, "scan") == 0) {
        options->command = COMMAND_SCAN;
    } else if (strcmp(name, "compare") == 0) {
        options->command = COMMAND_COMPARE;
    } else {
        return fail_with(reader, "Unknown command \"%.60s\".", name);
    }
    return true;
}

static bool check_complete(argument_reader *reader, const cli_options *options)
{
    int wanted = options->command == COMMAND_COMPARE ? 2 : 1;
    if (options->path_count != wanted) {
        return fail_with(reader, "This command needs %s.",
                         options->command == COMMAND_COMPARE ? "two files" : options->command == COMMAND_SCAN ? "a folder" : "a file");
    }
    if (options->format == OUTPUT_HTML && options->output == NULL) {
        return fail_with(reader, "The html format needs %s.", "--output FILE");
    }
    return true;
}

bool parse_options(int count, char **arguments, cli_options *options, char *problem, size_t problem_size)
{
    argument_reader reader = {count, arguments, 1, problem, problem_size};
    bool only_paths = false;
    memset(options, 0, sizeof(*options));
    if (!read_command(&reader, options)) {
        return false;
    }
    if (options->command == COMMAND_HELP || options->command == COMMAND_VERSION) {
        return true;
    }
    for (reader.position = 2; reader.position < count; reader.position++) {
        const char *argument = arguments[reader.position];
        if (!only_paths && strcmp(argument, "--") == 0) {
            only_paths = true;
        } else if (!only_paths && argument[0] == '-') {
            if (strcmp(argument, "--help") == 0) {
                options->command = COMMAND_HELP;
                return true;
            }
            if (!read_option(&reader, options, argument)) {
                return false;
            }
        } else if (options->path_count == 2) {
            return fail_with(&reader, "Unexpected argument \"%.60s\".", argument);
        } else {
            options->paths[options->path_count++] = argument;
        }
    }
    return check_complete(&reader, options);
}
