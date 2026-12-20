#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define RSRC_EXPORT __declspec(dllexport)
#else
#define RSRC_EXPORT __attribute__((visibility("default")))
#endif

#define RSRC_NOINLINE __attribute__((noinline))
#define RSRC_XOR_KEY  0x37U

#ifdef _WIN32
static HMODULE g_hinst = NULL;
#endif

static uint32_t rsrc_fnv1a_xor(const uint8_t *data, size_t n, uint8_t key) {
    uint32_t h = 0x811C9DC5U;
    for (size_t i = 0U; i < n; ++i) {
        h ^= (uint8_t)(data[i] ^ key);
        h *= 0x01000193U;
    }
    return h;
}

RSRC_EXPORT RSRC_NOINLINE uint32_t rsrc_get_size(uint32_t res_id) {
#ifdef _WIN32
    HRSRC hrsrc = FindResourceA(g_hinst, MAKEINTRESOURCEA(res_id), RT_RCDATA);
    if (!hrsrc) {
        return 0U;
    }
    return (uint32_t)SizeofResource(g_hinst, hrsrc);
#else
    (void)res_id;
    return 0U;
#endif
}

RSRC_EXPORT RSRC_NOINLINE uint32_t rsrc_read_and_hash(uint32_t res_id) {
#ifdef _WIN32
    HRSRC hrsrc = FindResourceA(g_hinst, MAKEINTRESOURCEA(res_id), RT_RCDATA);
    if (!hrsrc) {
        return 0U;
    }
    DWORD sz = SizeofResource(g_hinst, hrsrc);
    if (sz == 0U) {
        return 0U;
    }
    HGLOBAL hglob = LoadResource(g_hinst, hrsrc);
    if (!hglob) {
        return 0U;
    }
    const uint8_t *ptr = (const uint8_t *)LockResource(hglob);
    if (!ptr) {
        return 0U;
    }
    return rsrc_fnv1a_xor(ptr, (size_t)sz, RSRC_XOR_KEY);
#else
    (void)res_id;
    return 0U;
#endif
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_hinst = hinstDLL;
    }
    return TRUE;
}
#endif
