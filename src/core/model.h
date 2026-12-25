#ifndef PEELWRIGHT_MODEL_H
#define PEELWRIGHT_MODEL_H

#include "bytes.h"
#include "peelwright/peelwright.h"

enum {
    DIRECTORY_EXPORT = 0,
    DIRECTORY_IMPORT = 1,
    DIRECTORY_RESOURCE = 2,
    DIRECTORY_EXCEPTION = 3,
    DIRECTORY_CERTIFICATE = 4,
    DIRECTORY_RELOCATION = 5,
    DIRECTORY_DEBUG = 6,
    DIRECTORY_ARCHITECTURE = 7,
    DIRECTORY_GLOBAL_POINTER = 8,
    DIRECTORY_TLS = 9,
    DIRECTORY_LOAD_CONFIG = 10,
    DIRECTORY_BOUND_IMPORT = 11,
    DIRECTORY_IAT = 12,
    DIRECTORY_DELAY_IMPORT = 13,
    DIRECTORY_CLR = 14,
    DIRECTORY_RESERVED = 15,
    DIRECTORY_COUNT = 16
};

enum {
    MACHINE_I386 = 0x014C,
    MACHINE_AMD64 = 0x8664,
    MACHINE_ARM64 = 0xAA64
};

enum {
    FILE_RELOCS_STRIPPED = 0x0001,
    FILE_LARGE_ADDRESS_AWARE = 0x0020,
    FILE_DLL = 0x2000
};

enum {
    DLL_HIGH_ENTROPY_VA = 0x0020,
    DLL_DYNAMIC_BASE = 0x0040,
    DLL_NX_COMPAT = 0x0100,
    DLL_NO_SEH = 0x0400,
    DLL_GUARD_CF = 0x4000
};

enum {
    GUARD_CF_INSTRUMENTED = 0x00000100,
    GUARD_CF_FUNCTION_TABLE = 0x00000400,
    GUARD_COOKIE_UNUSED = 0x00000800
};

#define SECTION_CODE 0x00000020u
#define SECTION_EXECUTE 0x20000000u
#define SECTION_READ 0x40000000u
#define SECTION_WRITE 0x80000000u

#define DLL_EX_CET_COMPAT 0x01u
#define CLR_IL_ONLY 0x01u

#define DEBUG_TYPE_CODEVIEW 2u
#define DEBUG_TYPE_REPRO 16u
#define DEBUG_TYPE_EX_CHARACTERISTICS 20u

#define RESOURCE_TYPE_VERSION 16u
#define RESOURCE_TYPE_MANIFEST 24u

#define MAX_FILE_SIZE 0x7FFFFFFFu
#define MAX_SECTIONS 512u
#define MAX_LIBRARIES 4096u
#define MAX_IMPORTS 262144u
#define MAX_EXPORTS 262144u
#define MAX_RESOURCES 65536u
#define MAX_RESOURCE_DEPTH 8u
#define MAX_NAME_LENGTH 4096u
#define MAX_NAME_BYTES 0x2000000u
#define MAX_TLS_CALLBACKS 256u
#define MAX_DEBUG_ENTRIES 256u
#define MAX_CERTIFICATES 64u
#define MAX_RICH_ENTRIES 256u
#define MAX_VERSION_STRINGS 512u
#define MAX_NOTES 64u
#define MAX_MANIFEST_BYTES 65536u
#define RELOCATION_TYPES 16u
#define ENTROPY_CELLS 128u

typedef struct pe_directory {
    uint32_t address;
    uint32_t size;
} pe_directory;

typedef struct pe_section_entry {
    byte_view name;
    uint32_t virtual_address;
    uint32_t virtual_size;
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t characteristics;
    byte_view content;
    bool measured;
    double entropy;
    uint64_t fingerprint;
} pe_section_entry;

typedef struct pe_import {
    byte_view name;
    uint16_t hint;
    uint16_t ordinal;
    bool by_ordinal;
} pe_import;

typedef struct pe_library {
    byte_view name;
    size_t first_import;
    size_t import_count;
    bool delayed;
    bool bound;
} pe_library;

typedef struct pe_export {
    byte_view name;
    byte_view forwarder;
    uint32_t ordinal;
    uint32_t address;
} pe_export;

typedef struct pe_resource_key {
    byte_view name;
    uint32_t id;
    bool named;
} pe_resource_key;

typedef struct pe_resource {
    pe_resource_key path[3];
    uint32_t depth;
    uint32_t address;
    uint32_t size;
    uint32_t code_page;
    byte_view content;
    bool measured;
    uint64_t fingerprint;
} pe_resource;

typedef struct pe_version_string {
    byte_view key;
    byte_view value;
} pe_version_string;

typedef struct pe_version {
    bool present;
    bool has_fixed;
    uint16_t file_version[4];
    uint16_t product_version[4];
    uint32_t file_flags;
    pe_version_string *strings;
    size_t string_count;
    size_t string_capacity;
} pe_version;

typedef struct pe_debug {
    uint32_t type;
    uint32_t timestamp;
    uint32_t size;
    uint32_t raw_offset;
    bool has_codeview;
    uint8_t guid[16];
    uint32_t age;
    byte_view pdb_path;
} pe_debug;

typedef struct pe_load_config {
    bool present;
    uint32_t size;
    bool has_cookie_field;
    uint64_t cookie_address;
    bool has_seh_fields;
    uint64_t seh_table;
    uint64_t seh_count;
    bool has_guard_fields;
    uint64_t guard_check_function;
    uint64_t guard_table;
    uint64_t guard_count;
    uint32_t guard_flags;
} pe_load_config;

typedef struct pe_tls {
    bool present;
    uint64_t data_start;
    uint64_t data_end;
    uint64_t index_address;
    uint64_t callbacks_address;
    uint32_t zero_fill;
    uint64_t callbacks[MAX_TLS_CALLBACKS];
    size_t callback_count;
} pe_tls;

typedef struct pe_relocations {
    bool present;
    uint32_t blocks;
    uint32_t entries;
    uint32_t types[RELOCATION_TYPES];
} pe_relocations;

typedef struct pe_rich_entry {
    uint16_t product;
    uint16_t build;
    uint32_t count;
} pe_rich_entry;

typedef struct pe_rich {
    bool present;
    bool checksum_valid;
    uint32_t key;
    pe_rich_entry entries[MAX_RICH_ENTRIES];
    size_t entry_count;
} pe_rich;

typedef struct pe_certificate {
    uint32_t offset;
    uint32_t length;
    uint16_t revision;
    uint16_t type;
} pe_certificate;

typedef struct pe_clr {
    bool present;
    uint16_t major;
    uint16_t minor;
    uint32_t flags;
    byte_view version;
} pe_clr;

typedef struct pe_check_result {
    pw_check_status status;
    char detail[320];
} pe_check_result;

struct pw_image {
    uint8_t *owned;
    char *label;
    byte_view file;
    char sha256[65];

    bool pe32_plus;
    uint32_t header_offset;
    uint16_t machine;
    uint16_t section_total;
    uint32_t timestamp;
    uint32_t symbol_table;
    uint32_t symbol_count;
    uint16_t characteristics;
    uint8_t linker_major;
    uint8_t linker_minor;
    uint32_t entry_point;
    uint64_t image_base;
    uint32_t section_alignment;
    uint32_t file_alignment;
    uint16_t os_version[2];
    uint16_t image_version[2];
    uint16_t subsystem_version[2];
    uint32_t image_size;
    uint32_t headers_size;
    uint32_t checksum_offset;
    uint32_t stored_checksum;
    uint32_t computed_checksum;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    bool has_ex_characteristics;
    uint32_t ex_characteristics;
    uint32_t directory_count;
    pe_directory directories[DIRECTORY_COUNT];

    pe_section_entry *sections;
    size_t section_count;

    pe_library *libraries;
    size_t library_count;
    size_t library_capacity;
    pe_import *imports;
    size_t import_count;
    size_t import_capacity;

    byte_view export_module;
    uint32_t export_base;
    pe_export *exports;
    size_t export_count;
    size_t export_capacity;

    pe_resource *resources;
    size_t resource_count;
    size_t resource_capacity;
    pe_version version;
    byte_view manifest;

    pe_debug *debug;
    size_t debug_count;
    size_t debug_capacity;
    bool reproducible;

    pe_load_config load_config;
    pe_tls tls;
    pe_relocations relocations;
    pe_rich rich;
    pe_clr clr;
    pe_certificate certificates[MAX_CERTIFICATES];
    size_t certificate_count;
    bool has_overlay;
    uint32_t overlay_offset;
    uint32_t overlay_size;
    double overlay_entropy;

    double entropy_map[ENTROPY_CELLS];
    size_t entropy_map_count;
    size_t entropy_cell_size;

    pe_check_result checks[PW_CHECK_COUNT];
    char notes[MAX_NOTES][200];
    size_t note_count;

    uint64_t name_budget;
    uint64_t measure_budget;
    bool out_of_memory;
};

#endif
