#include "names.h"

#include "model.h"

#define COUNT_OF(items) (sizeof(items) / sizeof((items)[0]))
#define FLAG_TABLE(items) {items, COUNT_OF(items)}

static const flag_name file_flags[] = {
    {0x0001, "RELOCS_STRIPPED"},     {0x0002, "EXECUTABLE_IMAGE"},   {0x0004, "LINE_NUMS_STRIPPED"},
    {0x0008, "LOCAL_SYMS_STRIPPED"}, {0x0010, "AGGRESSIVE_WS_TRIM"}, {0x0020, "LARGE_ADDRESS_AWARE"},
    {0x0080, "BYTES_REVERSED_LO"},   {0x0100, "32BIT_MACHINE"},      {0x0200, "DEBUG_STRIPPED"},
    {0x0400, "REMOVABLE_RUN_FROM_SWAP"}, {0x0800, "NET_RUN_FROM_SWAP"}, {0x1000, "SYSTEM"},
    {0x2000, "DLL"},                 {0x4000, "UP_SYSTEM_ONLY"},     {0x8000, "BYTES_REVERSED_HI"}};

static const flag_name dll_flags[] = {
    {0x0020, "HIGH_ENTROPY_VA"}, {0x0040, "DYNAMIC_BASE"}, {0x0080, "FORCE_INTEGRITY"}, {0x0100, "NX_COMPAT"},
    {0x0200, "NO_ISOLATION"},    {0x0400, "NO_SEH"},       {0x0800, "NO_BIND"},         {0x1000, "APPCONTAINER"},
    {0x2000, "WDM_DRIVER"},      {0x4000, "GUARD_CF"},     {0x8000, "TERMINAL_SERVER_AWARE"}};

static const flag_name dll_ex_flags[] = {{0x01, "CET_COMPAT"},
                                         {0x02, "CET_COMPAT_STRICT_MODE"},
                                         {0x04, "CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE"},
                                         {0x08, "CET_DYNAMIC_APIS_ALLOW_IN_PROC"},
                                         {0x40, "FORWARD_CFI_COMPAT"},
                                         {0x80, "HOTPATCH_COMPATIBLE"}};

static const flag_name section_flags[] = {
    {0x00000020, "CODE"},      {0x00000040, "INITIALIZED_DATA"}, {0x00000080, "UNINITIALIZED_DATA"},
    {0x02000000, "DISCARDABLE"}, {0x04000000, "NOT_CACHED"},     {0x08000000, "NOT_PAGED"},
    {0x10000000, "SHARED"},    {0x20000000, "EXECUTE"},          {0x40000000, "READ"},
    {0x80000000, "WRITE"}};

static const flag_name guard_flags[] = {{0x00000100, "CF_INSTRUMENTED"},
                                        {0x00000200, "CFW_INSTRUMENTED"},
                                        {0x00000400, "CF_FUNCTION_TABLE_PRESENT"},
                                        {0x00000800, "SECURITY_COOKIE_UNUSED"},
                                        {0x00001000, "PROTECT_DELAYLOAD_IAT"},
                                        {0x00002000, "DELAYLOAD_IAT_IN_ITS_OWN_SECTION"},
                                        {0x00004000, "CF_EXPORT_SUPPRESSION_INFO_PRESENT"},
                                        {0x00008000, "CF_ENABLE_EXPORT_SUPPRESSION"},
                                        {0x00010000, "CF_LONGJUMP_TABLE_PRESENT"},
                                        {0x00020000, "RF_INSTRUMENTED"},
                                        {0x00040000, "RF_ENABLE"},
                                        {0x00080000, "RF_STRICT"},
                                        {0x00100000, "RETPOLINE_PRESENT"},
                                        {0x00400000, "EH_CONTINUATION_TABLE_PRESENT"},
                                        {0x00800000, "XFG_ENABLED"},
                                        {0x01000000, "CASTGUARD_PRESENT"},
                                        {0x02000000, "MEMCPY_PRESENT"}};

static const flag_name clr_flags[] = {{0x00001, "IL_ONLY"},           {0x00002, "32BIT_REQUIRED"},
                                      {0x00004, "IL_LIBRARY"},        {0x00008, "STRONG_NAME_SIGNED"},
                                      {0x00010, "NATIVE_ENTRYPOINT"}, {0x10000, "TRACK_DEBUG_DATA"},
                                      {0x20000, "32BIT_PREFERRED"}};

const flag_table file_flag_names = FLAG_TABLE(file_flags);
const flag_table dll_flag_names = FLAG_TABLE(dll_flags);
const flag_table dll_ex_flag_names = FLAG_TABLE(dll_ex_flags);
const flag_table section_flag_names = FLAG_TABLE(section_flags);
const flag_table guard_flag_names = FLAG_TABLE(guard_flags);
const flag_table clr_flag_names = FLAG_TABLE(clr_flags);

const char *machine_name(uint16_t machine)
{
    switch (machine) {
    case MACHINE_I386: return "x86";
    case MACHINE_AMD64: return "x64";
    case MACHINE_ARM64: return "ARM64";
    case 0x01C0: return "ARM";
    case 0x01C2: return "ARM Thumb";
    case 0x01C4: return "ARM Thumb-2";
    case 0x0200: return "Itanium";
    case 0x0EBC: return "EFI byte code";
    default: return "Unknown";
    }
}

const char *subsystem_name(uint16_t subsystem)
{
    switch (subsystem) {
    case 1: return "Native";
    case 2: return "Windows GUI";
    case 3: return "Windows console";
    case 5: return "OS/2 console";
    case 7: return "POSIX console";
    case 8: return "Native Win9x driver";
    case 9: return "Windows CE GUI";
    case 10: return "EFI application";
    case 11: return "EFI boot service driver";
    case 12: return "EFI runtime driver";
    case 13: return "EFI ROM";
    case 14: return "Xbox";
    case 16: return "Windows boot application";
    case 17: return "Xbox code catalog";
    default: return "Unknown";
    }
}

const char *directory_name(unsigned index)
{
    static const char *const names[DIRECTORY_COUNT] = {
        "Export",       "Import", "Resource",           "Exception",    "Certificate", "Base relocation",
        "Debug",        "Architecture", "Global pointer", "TLS",        "Load configuration", "Bound import",
        "Import address table", "Delay import", ".NET header", "Reserved"};
    return index < DIRECTORY_COUNT ? names[index] : "Unknown";
}

const char *debug_type_name(uint32_t type)
{
    static const char *const names[] = {"Unknown",  "COFF",   "CodeView", "FPO",   "Misc",       "Exception", "Fixup",
                                        "OMAP to source", "OMAP from source", "Borland", "Reserved", "CLSID", "VC feature",
                                        "POGO",     "ILTCG",  "MPX",      "Reproducible build", "Embedded PDB", "SPGO",
                                        "PDB checksum", "Extended DLL characteristics"};
    return type < COUNT_OF(names) ? names[type] : "Unknown";
}

const char *relocation_type_name(uint16_t machine, unsigned type)
{
    bool arm = machine == 0x01C0 || machine == 0x01C2 || machine == 0x01C4;
    switch (type) {
    case 0: return "ABSOLUTE";
    case 1: return "HIGH";
    case 2: return "LOW";
    case 3: return "HIGHLOW";
    case 4: return "HIGHADJ";
    case 5: return arm ? "ARM_MOV32" : "MACHINE_SPECIFIC_5";
    case 7: return arm ? "THUMB_MOV32" : "MACHINE_SPECIFIC_7";
    case 8: return "MACHINE_SPECIFIC_8";
    case 9: return "MACHINE_SPECIFIC_9";
    case 10: return "DIR64";
    default: return "RESERVED";
    }
}

const char *resource_type_name(uint32_t type)
{
    static const char *const names[] = {
        NULL,          "CURSOR",       "BITMAP",       "ICON",    "MENU",    "DIALOG",   "STRING",    "FONTDIR",
        "FONT",        "ACCELERATOR",  "RCDATA",       "MESSAGETABLE", "GROUP_CURSOR", NULL, "GROUP_ICON", NULL,
        "VERSION",     "DLGINCLUDE",   NULL,           "PLUGPLAY", "VXD",    "ANICURSOR", "ANIICON",  "HTML",
        "MANIFEST"};
    return type < COUNT_OF(names) ? names[type] : NULL;
}

const char *rich_product_name(uint16_t product)
{
    switch (product) {
    case 0x0001: return "Imported symbols";
    case 0x00FF: return "Resource converter (VS 2015 or later)";
    case 0x0100: return "Export file (VS 2015 or later)";
    case 0x0101: return "Import library (VS 2015 or later)";
    case 0x0102: return "Linker (VS 2015 or later)";
    case 0x0103: return "Assembler (VS 2015 or later)";
    case 0x0104: return "C compiler (VS 2015 or later)";
    case 0x0105: return "C++ compiler (VS 2015 or later)";
    case 0x0108: return "C compiler, link-time code generation (VS 2015 or later)";
    case 0x0109: return "C++ compiler, link-time code generation (VS 2015 or later)";
    default: return NULL;
    }
}

const char *certificate_type_name(uint16_t type)
{
    switch (type) {
    case 1: return "X.509";
    case 2: return "PKCS#7 signed data";
    case 3: return "Reserved";
    case 4: return "Terminal server stack certificate";
    default: return "Unknown";
    }
}
