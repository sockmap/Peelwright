#include "peelwright/peelwright.h"

#include <string.h>

int main(int count, char **arguments)
{
    pw_image *image = NULL;
    char *text = NULL;
    size_t length = 0;
    if (count != 2 || pw_api_version() != PW_API_VERSION || pw_open_file(arguments[1], &image) != PW_OK) {
        return 1;
    }
    pw_status status = pw_render_report(image, NULL, PW_FORMAT_JSON, &text, &length);
    int failed = status != PW_OK || length != strlen(text) || strstr(text, "\"kind\":\"file\"") == NULL;
    pw_free_text(text);
    pw_close(image);
    return failed;
}
