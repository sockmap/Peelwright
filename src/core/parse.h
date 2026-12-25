#ifndef PEELWRIGHT_PARSE_H
#define PEELWRIGHT_PARSE_H

#include "model.h"

pw_status parse_image(pw_image *image);
void release_image(pw_image *image);

pw_status parse_headers(pw_image *image);
void parse_sections(pw_image *image);
void parse_imports(pw_image *image);
void parse_delay_imports(pw_image *image);
void parse_exports(pw_image *image);
void parse_resources(pw_image *image);
void parse_version(pw_image *image, byte_view content);
void parse_debug(pw_image *image);
void parse_load_config(pw_image *image);
void parse_tls(pw_image *image);
void parse_relocations(pw_image *image);
void parse_rich(pw_image *image);
void parse_clr(pw_image *image);
void parse_certificates(pw_image *image);
void parse_overlay(pw_image *image);
void evaluate_checks(pw_image *image);

void add_note(pw_image *image, const char *format, ...);
bool address_to_offset(const pw_image *image, uint32_t address, uint32_t *offset, uint32_t *available);
bool pointer_to_address(const pw_image *image, uint64_t pointer, uint32_t *address);
byte_view address_view(const pw_image *image, uint32_t address, uint32_t length);
byte_view directory_view(pw_image *image, unsigned index, const char *title);
byte_view address_string(pw_image *image, uint32_t address);
bool spend_measure(pw_image *image, size_t size);

#endif
