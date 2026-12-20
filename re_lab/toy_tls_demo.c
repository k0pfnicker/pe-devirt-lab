#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define TLS_EXPORT __declspec(dllexport)
#else
#define TLS_EXPORT __attribute__((visibility("default")))
#endif

#define TLS_NOINLINE __attribute__((noinline))

static char g_tls_log[16];
static volatile uint32_t g_tls_count = 0U;
static volatile uint32_t g_dllmain_flag = 0U;
static volatile uint32_t g_tls_val_snapshot = 0U;

#ifdef _WIN32
/* Testet native PE64 .tls / Thread-Local-Variable */
static _Thread_local uint32_t g_tls_val = 0U;

static void append_log(char ch) {
    uint32_t idx = g_tls_count;
    if (idx < (uint32_t)(sizeof(g_tls_log) - 1U)) {
        g_tls_log[idx] = ch;
        g_tls_log[idx + 1U] = '\0';
        g_tls_count = idx + 1U;
    }
}

TLS_NOINLINE void NTAPI tls_cb_stage1(PVOID dll_handle, DWORD reason, PVOID reserved) {
    (void)dll_handle;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_tls_val = 0x10U;
        g_tls_val_snapshot = g_tls_val;
        append_log('1');
    }
}

TLS_NOINLINE void NTAPI tls_cb_stage2(PVOID dll_handle, DWORD reason, PVOID reserved) {
    (void)dll_handle;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_tls_val += 0x22U;
        g_tls_val_snapshot = g_tls_val;
        append_log('2');
    }
}

/* Registrierung im .CRT$XLB / .CRT$XLC Array -> IMAGE_TLS_DIRECTORY64.AddressOfCallBacks */
#ifdef _MSC_VER
#pragma section(".CRT$XLB", read)
#pragma section(".CRT$XLC", read)
__declspec(allocate(".CRT$XLB")) const PIMAGE_TLS_CALLBACK p_tls_cb_stage1 = tls_cb_stage1;
__declspec(allocate(".CRT$XLC")) const PIMAGE_TLS_CALLBACK p_tls_cb_stage2 = tls_cb_stage2;
#else
__attribute__((section(".CRT$XLB"), used))
const PIMAGE_TLS_CALLBACK p_tls_cb_stage1 = tls_cb_stage1;

__attribute__((section(".CRT$XLC"), used))
const PIMAGE_TLS_CALLBACK p_tls_cb_stage2 = tls_cb_stage2;
#endif

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_dllmain_flag = 1U;
        g_tls_val += 0x05U;
        g_tls_val_snapshot = g_tls_val;
        append_log('M');
    }
    return TRUE;
}
#endif

TLS_EXPORT TLS_NOINLINE uint32_t tls_get_count(void) {
    return g_tls_count;
}

TLS_EXPORT TLS_NOINLINE size_t tls_get_log(char *out, size_t cap) {
    if (!out || cap == 0U) {
        return 0U;
    }
    size_t n = 0U;
    while (n + 1U < cap && n < sizeof(g_tls_log) && g_tls_log[n] != '\0') {
        out[n] = g_tls_log[n];
        ++n;
    }
    out[n] = '\0';
    return n;
}
