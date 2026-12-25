#include "cli.h"

#include "model.h"
#include "text.h"

#include <stdlib.h>
#include <string.h>

static const char help_text[] =
    "Peelwright inspects how Windows executables are built. It never runs them.\n"
    "\n"
    "Usage\n"
    "  peelwright inspect FILE [options]\n"
    "  peelwright scan FOLDER [options]\n"
    "  peelwright compare BEFORE AFTER [options]\n"
    "  peelwright version\n"
    "\n"
    "Options for every command\n"
    "  --format text|json        Output format. The default is text.\n"
    "  --output FILE             Write to a file instead of the screen.\n"
    "\n"
    "Options for inspect and scan\n"
    "  --policy LIST             Exit with 1 unless the listed checks hold.\n"
    "                            LIST is baseline, strict, or check names with commas.\n"
    "\n"
    "Options for inspect\n"
    "  --strings                 Include readable text found in the file.\n"
    "  --min-length N            Shortest string to list, 3 to 256. The default is 6.\n"
    "  --max-strings N           Most strings to list. The default is 5000.\n"
    "\n"
    "Options for scan\n"
    "  --recursive               Include subfolders. Links are not followed.\n"
    "  --all-files               Look at every file, not only common extensions.\n"
    "\n"
    "Options for compare\n"
    "  --fail-on-regression      Exit with 1 if a check got worse.\n"
    "\n"
    "Checks\n"
    "  aslr, high-entropy-aslr, dep, cfg, cet, stack-cookies, safeseh, wx-sections, signature\n"
    "\n"
    "Exit codes\n"
    "  0 success   1 policy not met   2 wrong usage   3 file not readable   4 internal error\n";

bool open_input(const char *path, const char *label, pw_image **image)
{
    wchar_t *wide = absolute_path(path);
    char *full = wide != NULL ? to_utf8(wide) : NULL;
    pw_status status = full != NULL ? pw_open_file(full, image) : PW_IO_ERROR;
    free(wide);
    free(full);
    if (status == PW_OK) {
        char *copy = _strdup(label);
        if (copy != NULL) {
            free((*image)->label);
            (*image)->label = copy;
            return true;
        }
        pw_close(*image);
        *image = NULL;
        status = PW_OUT_OF_MEMORY;
    }
    text_buffer message = {0};
    text_format(&message, "%s: %s", label, pw_status_message(status));
    write_error(message.failed ? pw_status_message(status) : message.data);
    text_release(&message);
    return false;
}

static pw_format library_format(const cli_options *options)
{
    return options->format == OUTPUT_TEXT ? PW_FORMAT_TEXT : PW_FORMAT_JSON;
}

static bool deliver(const cli_options *options, pw_status status, char *text, size_t length)
{
    if (status != PW_OK) {
        write_error(pw_status_message(status));
        return false;
    }
    bool complete = write_output(options, text, length);
    pw_free_text(text);
    return complete;
}

static int run_inspect(const cli_options *options)
{
    pw_image *image = NULL;
    char *text = NULL;
    size_t length = 0;
    pw_report_options report = {sizeof(report), options->required_checks, options->strings ? 1u : 0u,
                                options->minimum_length, options->maximum_strings};
    if (!open_input(options->paths[0], options->paths[0], &image)) {
        return EXIT_UNREADABLE;
    }
    uint32_t violations = pw_policy_violations(image, options->required_checks);
    pw_status status = pw_render_report(image, &report, library_format(options), &text, &length);
    pw_close(image);
    if (!deliver(options, status, text, length)) {
        return EXIT_INTERNAL;
    }
    return violations != 0 ? EXIT_POLICY : EXIT_OK;
}

static int run_compare(const cli_options *options)
{
    pw_image *before = NULL;
    pw_image *after = NULL;
    char *text = NULL;
    size_t length = 0;
    uint32_t regressions = 0;
    int exit_code = EXIT_UNREADABLE;
    if (open_input(options->paths[0], options->paths[0], &before) &&
        open_input(options->paths[1], options->paths[1], &after)) {
        pw_status status = pw_render_comparison(before, after, library_format(options), &regressions, &text, &length);
        exit_code = EXIT_INTERNAL;
        if (deliver(options, status, text, length)) {
            exit_code = regressions != 0 && options->fail_on_regression ? EXIT_POLICY : EXIT_OK;
        }
    }
    pw_close(before);
    pw_close(after);
    return exit_code;
}

static int run_command(int count, char **arguments)
{
    cli_options options;
    char problem[200] = "";
    if (!parse_options(count, arguments, &options, problem, sizeof(problem))) {
        write_error(problem);
        write_error("Run peelwright help for the list of commands.");
        return EXIT_USAGE;
    }
    cli_options plain = {0};
    switch (options.command) {
    case COMMAND_INSPECT: return run_inspect(&options);
    case COMMAND_SCAN: return run_scan(&options);
    case COMMAND_COMPARE: return run_compare(&options);
    case COMMAND_VERSION:
        return write_output(&plain, "peelwright " PEELWRIGHT_VERSION "\n", strlen("peelwright " PEELWRIGHT_VERSION "\n"))
                   ? EXIT_OK
                   : EXIT_INTERNAL;
    default: return write_output(&plain, help_text, strlen(help_text)) ? EXIT_OK : EXIT_INTERNAL;
    }
}

int wmain(int count, wchar_t **wide_arguments)
{
    char **arguments = calloc((size_t)count + 1, sizeof(*arguments));
    int exit_code = EXIT_INTERNAL;
    bool complete = arguments != NULL;
    for (int i = 0; complete && i < count; i++) {
        arguments[i] = to_utf8(wide_arguments[i]);
        complete = arguments[i] != NULL;
    }
    if (complete) {
        exit_code = run_command(count, arguments);
    } else {
        write_error("There is not enough memory.");
    }
    for (int i = 0; arguments != NULL && i < count; i++) {
        free(arguments[i]);
    }
    free(arguments);
    return exit_code;
}
