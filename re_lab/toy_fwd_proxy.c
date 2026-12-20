#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define PROXY_EXPORT __declspec(dllexport)
#else
#define PROXY_EXPORT __attribute__((visibility("default")))
#endif

#define PROXY_NOINLINE __attribute__((noinline))

/* Wird via dlltool --output-delaylib ueber echtes Entry #13 (Delay Import) gebunden. */
extern uint32_t prov_hash_u32(uint32_t x);

PROXY_EXPORT PROXY_NOINLINE uint32_t proxy_lazy_hash_u32(uint32_t x) {
    /* Lokaler Wrapper-Effekt: XOR mit 0x5A5A5A5A unterscheidet Wrapper vs. Direct-Forwarder. */
    return prov_hash_u32(x) ^ 0x5A5A5A5AU;
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
#endif
