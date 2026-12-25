#include "parse.h"

#include "sha256.h"

#include <stdlib.h>
#include <string.h>

static void build_entropy_map(pw_image *image)
{
    size_t cell = (image->file.size + ENTROPY_CELLS - 1) / ENTROPY_CELLS;
    if (cell < 256) {
        cell = 256;
    }
    image->entropy_cell_size = cell;
    for (size_t offset = 0; offset < image->file.size && image->entropy_map_count < ENTROPY_CELLS; offset += cell) {
        image->entropy_map[image->entropy_map_count++] = byte_entropy(view_slice(image->file, offset, cell));
    }
}

pw_status parse_image(pw_image *image)
{
    static void (*const steps[])(pw_image *) = {
        parse_sections, parse_rich,      parse_imports, parse_delay_imports, parse_exports,
        parse_resources, parse_debug,    parse_load_config, parse_tls,       parse_relocations,
        parse_clr,      parse_certificates, parse_overlay, build_entropy_map, evaluate_checks};
    image->name_budget = MAX_NAME_BYTES;
    image->measure_budget = (uint64_t)image->file.size * 6 + 0x100000;
    pw_status status = parse_headers(image);
    if (status != PW_OK) {
        return status;
    }
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        steps[i](image);
        if (image->out_of_memory) {
            return PW_OUT_OF_MEMORY;
        }
    }
    sha256_hex(image->file, image->sha256);
    return PW_OK;
}

void release_image(pw_image *image)
{
    if (image == NULL) {
        return;
    }
    free(image->sections);
    free(image->libraries);
    free(image->imports);
    free(image->exports);
    free(image->resources);
    free(image->version.strings);
    free(image->debug);
    free(image->label);
    free(image->owned);
    free(image);
}
