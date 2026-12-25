#include <windows.h>

UINT_PTR __security_cookie = 0xBB40E64E;
ULONG _tls_index;

#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:_load_config_used")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:__load_config_used")
#endif

static void NTAPI thread_callback(PVOID module, DWORD reason, PVOID reserved)
{
    (void)module;
    (void)reason;
    (void)reserved;
}

static PIMAGE_TLS_CALLBACK callbacks[] = {thread_callback, NULL};
static UINT_PTR thread_data[2];

const IMAGE_TLS_DIRECTORY _tls_used = {(ULONG_PTR)&thread_data[0], (ULONG_PTR)&thread_data[1], (ULONG_PTR)&_tls_index,
                                       (ULONG_PTR)callbacks, 0, 0};
const IMAGE_LOAD_CONFIG_DIRECTORY _load_config_used = {.Size = sizeof(IMAGE_LOAD_CONFIG_DIRECTORY),
                                                       .SecurityCookie = (ULONG_PTR)&__security_cookie};

FARPROC WINAPI __delayLoadHelper2(const void *descriptor, FARPROC *slot)
{
    (void)descriptor;
    (void)slot;
    return NULL;
}

__declspec(dllexport) UINT_PTR Alpha(void)
{
    return __security_cookie;
}

__declspec(dllexport) int Beta(void)
{
    return MessageBoxW(NULL, L"wide sample text", L"Peelwright", MB_OK);
}

BOOL WINAPI Start(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return GetCurrentProcessId() != 0;
}
