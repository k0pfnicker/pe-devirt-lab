#include "api_hash_demo.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

/*
 * Baut "STACK_DEMO_TAG_2026\0" (20 B) ueber volatile DWord-Stores auf dem Stack,
 * sodass kein Klartext in .rdata landet.
 */
DEMO_EXPORT_API DEMO_NOINLINE size_t demo_stack_string_a(char *out, size_t cap) {
    volatile uint32_t buf[5];
    size_t i;

    if (!out || cap < 20u) {
        return 0u;
    }

    buf[0] = 0x43415453u; /* "STAC" */
    buf[1] = 0x45445F4Bu; /* "K_DE" */
    buf[2] = 0x545F4F4Du; /* "MO_T" */
    buf[3] = 0x325F4741u; /* "AG_2" */
    buf[4] = 0x00363230u; /* "026\0" */

    for (i = 0u; i < 20u; i++) {
        out[i] = (char)((const volatile uint8_t *)buf)[i];
    }
    return 19u;
}

/*
 * Baut "XOR_DECODED_HOST_KEY\0" (21 B) XOR 0x5A auf dem Stack und dekodiert in out.
 */
DEMO_EXPORT_API DEMO_NOINLINE size_t demo_stack_string_xor(char *out, size_t cap) {
    volatile uint32_t wbuf[6];
    volatile uint8_t key = 0x5Au;
    size_t i;

    if (!out || cap < 21u) {
        return 0u;
    }

    wbuf[0] = 0x05081502u;
    wbuf[1] = 0x15191F1Eu;
    wbuf[2] = 0x051E1F1Eu;
    wbuf[3] = 0x0E091512u;
    wbuf[4] = 0x031F1105u;
    ((volatile uint8_t *)wbuf)[20] = 0x5Au;

    for (i = 0u; i < 21u; i++) {
        out[i] = (char)(((const volatile uint8_t *)wbuf)[i] ^ key);
    }
    return 20u;
}

/* FNV-1a (32-Bit) */
DEMO_EXPORT_API DEMO_NOINLINE uint32_t demo_hash_fnv1a(const char *s) {
    uint32_t h = 0x811C9DC5u;
    if (!s) {
        return 0u;
    }
    while (*s != '\0') {
        h ^= (uint32_t)(uint8_t)(*s++);
        h *= 0x01000193u;
    }
    return h;
}

/* ROR13 (32-Bit) */
DEMO_EXPORT_API DEMO_NOINLINE uint32_t demo_hash_ror13(const char *s) {
    uint32_t h = 0u;
    if (!s) {
        return 0u;
    }
    while (*s != '\0') {
        uint8_t c = (uint8_t)(*s++);
        h = (h >> 13) | (h << 19);
        h += (uint32_t)c;
    }
    return h;
}

/*
 * Vergleicht gegen 5 harmlose Standard-System-Info-API-Hashes (ohne Klartextnamen):
 *   1: FNV-1a-32("GetComputerNameA")      = 0x446eaa3c
 *   2: FNV-1a-32("GetSystemInfo")         = 0xb6fb6126
 *   3: FNV-1a-32("GlobalMemoryStatusEx")  = 0x845ddef6
 *   4: ROR13("RegOpenKeyExA")             = 0xa84aeb81
 *   5: ROR13("GetVolumeInformationA")     = 0x8ab241a0
 */
DEMO_EXPORT_API DEMO_NOINLINE int demo_check_known_hashes(uint32_t target_hash) {
    volatile uint32_t h = target_hash;
    switch (h) {
        case 0x446EAA3Cu: return 1;
        case 0xB6FB6126u: return 2;
        case 0x845DDEF6u: return 3;
        case 0xA84AEB81u: return 4;
        case 0x8AB241A0u: return 5;
        default:          return 0;
    }
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
#endif
