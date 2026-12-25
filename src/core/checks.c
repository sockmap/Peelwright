#include "checks.h"

#include "parse.h"
#include "text.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

const check_text check_texts[PW_CHECK_COUNT] = {
    {"aslr", "Address space layout randomization",
     "Windows can load the image at an unpredictable address, so an attacker cannot rely on fixed code addresses.",
     "Link with /DYNAMICBASE and do not pass /FIXED."},
    {"high-entropy-aslr", "High-entropy ASLR",
     "A 64-bit image can use the full address range for randomization, which makes guessing addresses impractical.",
     "Link the 64-bit build with /HIGHENTROPYVA and /DYNAMICBASE, and keep /LARGEADDRESSAWARE enabled."},
    {"dep", "Data execution prevention",
     "Memory that holds data cannot be run as code, which blocks simple code injection. 64-bit processes always use it.",
     "Link with /NXCOMPAT."},
    {"cfg", "Control Flow Guard",
     "Indirect calls are checked against a list of valid targets, so a corrupted function pointer is caught.",
     "Compile with /guard:cf and link with /guard:cf."},
    {"cet", "CET shadow stack",
     "On supported processors a protected copy of return addresses stops attacks that rewrite the stack.",
     "Link the x64 build with /CETCOMPAT, and test any code that rewrites return addresses."},
    {"stack-cookies", "Stack cookies",
     "A guard value placed before the return address is checked on exit, so many stack overflows end the process.",
     "Compile with /GS, which is on by default, and remove /GS- from the build."},
    {"safeseh", "Safe exception handlers",
     "A 32-bit image lists its valid exception handlers, so an overwritten handler address is rejected.",
     "Link the 32-bit build with /SAFESEH and assemble hand-written code with ml /safeseh."},
    {"wx-sections", "No writable and executable sections",
     "Memory that is both writable and executable lets an attacker write code and run it directly.",
     "Remove /SECTION options and pragmas that mark a section both W and E, and do not merge code into data sections."},
    {"signature", "Signature present",
     "A signature lets Windows and users check who published the file and whether it changed. "
     "Peelwright reports presence only and does not verify it.",
     "Sign release builds with signtool sign /fd SHA256 /tr <timestamp server> /td SHA256."}};

const char *check_status_name(pw_check_status status)
{
    static const char *const names[] = {"pass", "fail", "unknown", "not_applicable"};
    return names[status];
}

static void set_check(pw_image *image, pw_check_id id, pw_check_status status, const char *format, ...)
{
    pe_check_result *result = &image->checks[id];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(result->detail, sizeof(result->detail), format, arguments);
    va_end(arguments);
    result->status = status;
}

static bool has_native_code(const pw_image *image)
{
    if (image->clr.present && (image->clr.flags & CLR_IL_ONLY) != 0) {
        return false;
    }
    if (image->entry_point != 0) {
        return true;
    }
    for (size_t i = 0; i < image->section_count; i++) {
        const pe_section_entry *section = &image->sections[i];
        if ((section->characteristics & (SECTION_EXECUTE | SECTION_CODE)) != 0) {
            return true;
        }
    }
    return false;
}

static bool can_relocate(const pw_image *image)
{
    return (image->dll_characteristics & DLL_DYNAMIC_BASE) != 0 && (image->characteristics & FILE_RELOCS_STRIPPED) == 0;
}

static void check_aslr(pw_image *image)
{
    if (can_relocate(image)) {
        set_check(image, PW_CHECK_ASLR, PW_CHECK_PASS, "The image is marked as relocatable at load time.");
    } else if ((image->dll_characteristics & DLL_DYNAMIC_BASE) != 0) {
        set_check(image, PW_CHECK_ASLR, PW_CHECK_FAIL,
                  "The DYNAMIC_BASE flag is set, but the relocations were stripped, so the image cannot move.");
    } else {
        set_check(image, PW_CHECK_ASLR, PW_CHECK_FAIL, "The DYNAMIC_BASE flag is not set.");
    }
}

static void check_high_entropy(pw_image *image)
{
    if (!image->pe32_plus) {
        set_check(image, PW_CHECK_HIGH_ENTROPY_ASLR, PW_CHECK_NOT_APPLICABLE, "Only 64-bit images can use it.");
    } else if ((image->dll_characteristics & DLL_HIGH_ENTROPY_VA) == 0) {
        set_check(image, PW_CHECK_HIGH_ENTROPY_ASLR, PW_CHECK_FAIL, "The HIGH_ENTROPY_VA flag is not set.");
    } else if (!can_relocate(image)) {
        set_check(image, PW_CHECK_HIGH_ENTROPY_ASLR, PW_CHECK_FAIL,
                  "The HIGH_ENTROPY_VA flag is set, but it has no effect because the image cannot be relocated.");
    } else if ((image->characteristics & FILE_LARGE_ADDRESS_AWARE) == 0) {
        set_check(image, PW_CHECK_HIGH_ENTROPY_ASLR, PW_CHECK_FAIL,
                  "The HIGH_ENTROPY_VA flag is set, but the image is not marked as large address aware.");
    } else {
        set_check(image, PW_CHECK_HIGH_ENTROPY_ASLR, PW_CHECK_PASS, "The HIGH_ENTROPY_VA flag is set.");
    }
}

static void check_dep(pw_image *image)
{
    bool enabled = (image->dll_characteristics & DLL_NX_COMPAT) != 0;
    set_check(image, PW_CHECK_DEP, enabled ? PW_CHECK_PASS : PW_CHECK_FAIL, "The NX_COMPAT flag is %s.",
              enabled ? "set" : "not set");
}

static bool native_check_applies(pw_image *image, pw_check_id id)
{
    if (has_native_code(image)) {
        return true;
    }
    set_check(image, id, PW_CHECK_NOT_APPLICABLE, "%s",
              image->clr.present ? "The image holds only .NET intermediate code." : "The image holds no code.");
    return false;
}

static bool load_config_unreadable(const pw_image *image)
{
    return image->directories[DIRECTORY_LOAD_CONFIG].address != 0 && !image->load_config.present;
}

static void check_cfg(pw_image *image)
{
    const pe_load_config *config = &image->load_config;
    bool flagged = (image->dll_characteristics & DLL_GUARD_CF) != 0;
    if (!native_check_applies(image, PW_CHECK_CFG)) {
        return;
    }
    if (!flagged) {
        set_check(image, PW_CHECK_CFG, PW_CHECK_FAIL, "The GUARD_CF flag is not set.");
    } else if (load_config_unreadable(image)) {
        set_check(image, PW_CHECK_CFG, PW_CHECK_UNKNOWN,
                  "The GUARD_CF flag is set, but the load configuration could not be read.");
    } else if (!config->has_guard_fields || (config->guard_flags & GUARD_CF_INSTRUMENTED) == 0) {
        set_check(image, PW_CHECK_CFG, PW_CHECK_FAIL,
                  "The GUARD_CF flag is set, but the load configuration does not report instrumented code.");
    } else if ((config->guard_flags & GUARD_CF_FUNCTION_TABLE) == 0 || config->guard_table == 0) {
        set_check(image, PW_CHECK_CFG, PW_CHECK_FAIL,
                  "The code is instrumented, but the image has no table of valid call targets.");
    } else {
        set_check(image, PW_CHECK_CFG, PW_CHECK_PASS, "The code is instrumented and lists %llu valid call targets.",
                  (unsigned long long)config->guard_count);
    }
}

static void check_cet(pw_image *image)
{
    if (image->machine != MACHINE_AMD64) {
        set_check(image, PW_CHECK_CET, PW_CHECK_NOT_APPLICABLE, "The marking applies to x64 images only.");
    } else if (!native_check_applies(image, PW_CHECK_CET)) {
        return;
    } else if (image->has_ex_characteristics && (image->ex_characteristics & DLL_EX_CET_COMPAT) != 0) {
        set_check(image, PW_CHECK_CET, PW_CHECK_PASS, "The image is marked as shadow stack compatible.");
    } else {
        set_check(image, PW_CHECK_CET, PW_CHECK_FAIL, "The image is not marked as shadow stack compatible.");
    }
}

static uint32_t count_relative_references(byte_view code, uint32_t code_address, uint32_t target)
{
    uint32_t count = 0;
    uint32_t displacement = 0;
    for (size_t i = 0; read_u32(code, i, &displacement); i++) {
        if (code_address + (uint32_t)i + 4 + displacement == target) {
            count++;
        }
    }
    return count;
}

static uint32_t count_absolute_references(byte_view code, uint32_t target)
{
    uint32_t count = 0;
    uint32_t value = 0;
    for (size_t i = 0; read_u32(code, i, &value); i++) {
        if (value == target) {
            count++;
        }
    }
    return count;
}

static bool count_cookie_references(pw_image *image, uint32_t *references)
{
    uint32_t cookie = 0;
    *references = 0;
    if ((image->machine != MACHINE_AMD64 && image->machine != MACHINE_I386) ||
        !pointer_to_address(image, image->load_config.cookie_address, &cookie)) {
        return false;
    }
    for (size_t i = 0; i < image->section_count; i++) {
        const pe_section_entry *section = &image->sections[i];
        if ((section->characteristics & SECTION_EXECUTE) == 0) {
            continue;
        }
        if (!spend_measure(image, section->content.size)) {
            return false;
        }
        *references += image->machine == MACHINE_AMD64
                           ? count_relative_references(section->content, section->virtual_address, cookie)
                           : count_absolute_references(section->content, (uint32_t)image->load_config.cookie_address);
    }
    return true;
}

static void check_stack_cookies(pw_image *image)
{
    const pe_load_config *config = &image->load_config;
    uint32_t references = 0;
    if (!native_check_applies(image, PW_CHECK_STACK_COOKIES)) {
        return;
    }
    if (load_config_unreadable(image)) {
        set_check(image, PW_CHECK_STACK_COOKIES, PW_CHECK_UNKNOWN, "The load configuration could not be read.");
    } else if (!config->present || !config->has_cookie_field || config->cookie_address == 0) {
        set_check(image, PW_CHECK_STACK_COOKIES, PW_CHECK_FAIL,
                  "The load configuration names no security cookie. Compilers other than MSVC may protect the stack in "
                  "a way that is not visible here.");
    } else if (config->has_guard_fields && (config->guard_flags & GUARD_COOKIE_UNUSED) != 0) {
        set_check(image, PW_CHECK_STACK_COOKIES, PW_CHECK_FAIL,
                  "The load configuration states that the security cookie is not used.");
    } else if (!count_cookie_references(image, &references)) {
        set_check(image, PW_CHECK_STACK_COOKIES, PW_CHECK_PASS,
                  "The image has a security cookie. References from code were not counted for this image.");
    } else if (references == 0) {
        set_check(image, PW_CHECK_STACK_COOKIES, PW_CHECK_FAIL,
                  "The image has a security cookie, but no code was found that reads it.");
    } else {
        set_check(image, PW_CHECK_STACK_COOKIES, PW_CHECK_PASS,
                  "The image has a security cookie and about %u places in code refer to it. Runtime library code counts "
                  "too, so this does not prove that every function is protected.",
                  references);
    }
}

static void check_safeseh(pw_image *image)
{
    const pe_load_config *config = &image->load_config;
    if (image->machine != MACHINE_I386) {
        set_check(image, PW_CHECK_SAFESEH, PW_CHECK_NOT_APPLICABLE, "Only 32-bit x86 images use handler lists.");
    } else if (!native_check_applies(image, PW_CHECK_SAFESEH)) {
        return;
    } else if ((image->dll_characteristics & DLL_NO_SEH) != 0) {
        set_check(image, PW_CHECK_SAFESEH, PW_CHECK_PASS, "The image declares that it uses no exception handlers.");
    } else if (load_config_unreadable(image)) {
        set_check(image, PW_CHECK_SAFESEH, PW_CHECK_UNKNOWN, "The load configuration could not be read.");
    } else if (config->has_seh_fields && config->seh_table != 0) {
        set_check(image, PW_CHECK_SAFESEH, PW_CHECK_PASS, "The image lists %llu valid exception handlers.",
                  (unsigned long long)config->seh_count);
    } else {
        set_check(image, PW_CHECK_SAFESEH, PW_CHECK_FAIL, "The image has no list of valid exception handlers.");
    }
}

static void check_wx_sections(pw_image *image)
{
    text_buffer names = {0};
    size_t count = 0;
    for (size_t i = 0; i < image->section_count; i++) {
        const pe_section_entry *section = &image->sections[i];
        uint32_t both = SECTION_WRITE | SECTION_EXECUTE;
        if ((section->characteristics & both) != both) {
            continue;
        }
        if (count < 8) {
            text_puts(&names, count == 0 ? "" : ", ");
            text_put_bytes(&names, view_slice(section->name, 0, 24), text_put_visible);
        }
        count++;
    }
    if (names.failed) {
        image->out_of_memory = true;
    } else if (count == 0) {
        set_check(image, PW_CHECK_WX_SECTIONS, PW_CHECK_PASS, "No section is both writable and executable.");
    } else {
        set_check(image, PW_CHECK_WX_SECTIONS, PW_CHECK_FAIL, "%zu section%s both writable and executable: %.200s", count,
                  count == 1 ? " is" : "s are", names.data);
    }
    text_release(&names);
}

static void check_signature(pw_image *image)
{
    if (image->certificate_count != 0) {
        set_check(image, PW_CHECK_SIGNATURE_PRESENT, PW_CHECK_PASS,
                  "The file holds %zu embedded certificate %s. The signature was not verified.", image->certificate_count,
                  image->certificate_count == 1 ? "entry" : "entries");
    } else if (image->directories[DIRECTORY_CERTIFICATE].address != 0) {
        set_check(image, PW_CHECK_SIGNATURE_PRESENT, PW_CHECK_UNKNOWN,
                  "The header refers to a certificate table, but it could not be read.");
    } else {
        set_check(image, PW_CHECK_SIGNATURE_PRESENT, PW_CHECK_FAIL,
                  "The file holds no embedded signature. Windows files can be signed through a separate catalog, which is "
                  "not checked here.");
    }
}

void evaluate_checks(pw_image *image)
{
    check_aslr(image);
    check_high_entropy(image);
    check_dep(image);
    check_cfg(image);
    check_cet(image);
    check_stack_cookies(image);
    check_safeseh(image);
    check_wx_sections(image);
    check_signature(image);
}
