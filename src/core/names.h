#ifndef PEELWRIGHT_NAMES_H
#define PEELWRIGHT_NAMES_H

#include <stddef.h>
#include <stdint.h>

typedef struct flag_name {
    uint32_t mask;
    const char *name;
} flag_name;

typedef struct flag_table {
    const flag_name *items;
    size_t count;
} flag_table;

extern const flag_table file_flag_names;
extern const flag_table dll_flag_names;
extern const flag_table dll_ex_flag_names;
extern const flag_table section_flag_names;
extern const flag_table guard_flag_names;
extern const flag_table clr_flag_names;

const char *machine_name(uint16_t machine);
const char *subsystem_name(uint16_t subsystem);
const char *directory_name(unsigned index);
const char *debug_type_name(uint32_t type);
const char *relocation_type_name(uint16_t machine, unsigned type);
const char *resource_type_name(uint32_t type);
const char *rich_product_name(uint16_t product);
const char *certificate_type_name(uint16_t type);

#endif
