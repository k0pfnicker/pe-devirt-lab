#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define DYN_EXPORT __declspec(dllexport)
#else
#define DYN_EXPORT __attribute__((visibility("default")))
#endif

#define DYN_NOINLINE __attribute__((noinline))

#ifdef _WIN32
typedef BOOL   (WINAPI *FnGetComputerNameA)(LPSTR, LPDWORD);
typedef VOID   (WINAPI *FnGetSystemInfo)(LPSYSTEM_INFO);
typedef BOOL   (WINAPI *FnGetVolumeInformationA)(LPCSTR, LPSTR, DWORD, LPDWORD,
                                                  LPDWORD, LPDWORD, LPSTR, DWORD);
#endif

static inline uint32_t dyn_rotl32(uint32_t x, uint32_t r) {
    r &= 31U;
    return r ? ((x << r) | (x >> (32U - r))) : x;
}

static uint32_t dyn_fnv1a(const char *s, size_t n) {
    uint32_t h = 0x811C9DC5U;
    for (size_t i = 0U; i < n; ++i) {
        h ^= (uint8_t)s[i];
        h *= 0x01000193U;
    }
    return h;
}

/*
 * Loest drei harmlose System-Info-APIs ausschliesslich zur Laufzeit ueber
 * LoadLibraryA + GetProcAddress auf (0 statische Eintraege in .idata!).
 */
DYN_EXPORT DYN_NOINLINE uint32_t dyn_collect_host_digest(void) {
#ifdef _WIN32
    HMODULE k32 = LoadLibraryA("KERNEL32.dll");
    if (!k32) {
        return 0U;
    }

    FnGetComputerNameA pGetComputerNameA =
        (FnGetComputerNameA)(uintptr_t)GetProcAddress(k32, "GetComputerNameA");
    FnGetSystemInfo pGetSystemInfo =
        (FnGetSystemInfo)(uintptr_t)GetProcAddress(k32, "GetSystemInfo");
    FnGetVolumeInformationA pGetVolumeInformationA =
        (FnGetVolumeInformationA)(uintptr_t)GetProcAddress(k32, "GetVolumeInformationA");

    if (!pGetComputerNameA || !pGetSystemInfo || !pGetVolumeInformationA) {
        return 0xDEAD0001U;
    }

    uint32_t h_name = 0U;
    {
        char name[64] = {0};
        DWORD sz = (DWORD)(sizeof(name) - 1U);
        if (pGetComputerNameA(name, &sz)) {
            h_name = dyn_fnv1a(name, (size_t)sz);
        }
    }

    uint32_t si_pack = 0U;
    {
        SYSTEM_INFO si;
        si.dwNumberOfProcessors = 0U;
        si.dwPageSize = 0U;
        pGetSystemInfo(&si);
        si_pack = (si.dwNumberOfProcessors << 16) ^ si.dwPageSize;
    }

    uint32_t vol_serial = 0U;
    {
        DWORD serial = 0U;
        if (pGetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0)) {
            vol_serial = (uint32_t)serial;
        }
    }

    uint32_t x = 0x811C9DC5U ^ h_name;
    x = dyn_rotl32(x, 7U);
    x = x + si_pack;
    x = dyn_rotl32(x, 13U);
    x = x ^ vol_serial;
    x = x + 0x9E3779B9U;
    return x;
#else
    return 0U;
#endif
}

/* Fehlerpfad-Export: erlaubt Emulations-Test auf NULL bei unbekanntem Namen. */
DYN_EXPORT DYN_NOINLINE uintptr_t dyn_probe_missing_export(const char *export_name) {
#ifdef _WIN32
    if (!export_name) {
        return 0U;
    }
    HMODULE k32 = GetModuleHandleA("KERNEL32.dll");
    if (!k32) {
        return 0U;
    }
    return (uintptr_t)GetProcAddress(k32, export_name);
#else
    (void)export_name;
    return 0U;
#endif
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
#endif
