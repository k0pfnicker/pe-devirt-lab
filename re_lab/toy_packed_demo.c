#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define DEMO_EXPORT __declspec(dllexport)
#else
#define DEMO_EXPORT __attribute__((visibility("default")))
#endif

#define DEMO_NOINLINE __attribute__((noinline))

/*
 * Eigene beschreibbare PE-Section ".payld" (256 Bytes) fuer die harmlose
 * Packer-/Emulations-Dumper-Demonstration. Keine Anti-Debug- oder Evasion-Logik.
 */
typedef struct {
    char marker[32];
    uint8_t key_table[64];
    uint8_t padding[160];
} DemoPayload;

__attribute__((section(".payld"), used, aligned(16)))
DemoPayload g_demo_payload = {
    "HELLO_FROM_PACKED_SECTION_2026",
    {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
        0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    },
    {0}
};

static inline uint8_t demo_keystream_byte(uint32_t key, uint32_t idx) {
    uint32_t x = key ^ (idx * 0x9E3779B9U + 0x7F4A7C15U);
    x ^= x >> 13;
    x *= 0x85EBCA6BU;
    x ^= x >> 16;
    return (uint8_t)(x & 0xFFU);
}

/* FNV-1a 32-Bit-Pruefsumme ueber einen beliebigen Puffer */
DEMO_EXPORT DEMO_NOINLINE uint32_t toy_verify_checksum(const uint8_t *buf, uint32_t len) {
    uint32_t h = 0x811C9DC5U;
    if (!buf || len == 0U) {
        return h;
    }
    for (uint32_t i = 0U; i < len; ++i) {
        h ^= (uint32_t)buf[i];
        h *= 0x01000193U;
    }
    return h;
}

/* Symmetrischer In-Place-XOR-Entpack-Stub (rein deterministisch, kein OS-Zugriff) */
DEMO_EXPORT DEMO_NOINLINE uint32_t toy_unpack_stub(uint8_t *buf, uint32_t len, uint32_t key) {
    if (!buf || len == 0U) {
        return 0x811C9DC5U;
    }
    for (uint32_t i = 0U; i < len; ++i) {
        buf[i] ^= demo_keystream_byte(key, i);
    }
    return toy_verify_checksum(buf, len);
}

DEMO_EXPORT DEMO_NOINLINE uint8_t *toy_get_payload_ptr(void) {
    return (uint8_t *)&g_demo_payload;
}

DEMO_EXPORT DEMO_NOINLINE uint32_t toy_get_payload_size(void) {
    return (uint32_t)sizeof(g_demo_payload);
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
#endif
