#ifndef PEELWRIGHT_CHECKS_H
#define PEELWRIGHT_CHECKS_H

#include "model.h"

typedef struct check_text {
    const char *id;
    const char *title;
    const char *why;
    const char *fix;
} check_text;

extern const check_text check_texts[PW_CHECK_COUNT];

const char *check_status_name(pw_check_status status);

#endif
