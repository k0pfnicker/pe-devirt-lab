/* Harmless PE32 (i386) calling-convention test DLL for Unicorn UC_MODE_32 (Wave 33).
 *
 * Exports (linked with -Wl,--kill-at so export names are undecorated while
 * native x86-32 prologues/epilogues keep exact stack cleanup semantics):
 *   1. cc_cdecl_mix(a, b)      : __cdecl,    caller cleans 8B, reads *G_SALT_PTR (HIGHLOW reloc!)
 *   2. cc_stdcall_mix(a, b)    : __stdcall,  callee cleans 8B (ret 8)
 *   3. cc_fastcall_mix(a, b, c): __fastcall, ECX/EDX + stack c, callee cleans 4B (ret 4)
 *   4. cc_thiscall_mix(p, d)   : __thiscall, ECX=this struct ptr + stack d, callee cleans 4B (ret 4)
 *   5. cc_ret64_pair(a, b)     : __cdecl,    returns uint64_t in EDX:EAX
 *
 * Zero anti-debug, zero evasion, zero offensive APIs.
 */

#include <stdint.h>

#define X86_EXPORT __declspec(dllexport)

typedef struct {
    uint32_t seed;
    uint32_t bias;
} CtxBox;

/* Volatile writable .data value + relocated pointer forces genuine HIGHLOW (type=3) */
static volatile uint32_t g_salt_val = 0x51A7C2E9u;
static volatile uint32_t *const G_SALT_PTR = &g_salt_val;

static uint32_t rotl32(uint32_t x, uint32_t r) {
    r &= 31u;
    return (x << r) | (x >> ((32u - r) & 31u));
}

X86_EXPORT uint32_t __cdecl cc_cdecl_mix(uint32_t a, uint32_t b) {
    uint32_t s = *G_SALT_PTR;
    return rotl32((a ^ s) + (b * 3u), 7u) ^ 0x13572468u;
}

X86_EXPORT uint32_t __stdcall cc_stdcall_mix(uint32_t a, uint32_t b) {
    return ((a + 0x9E3779B9u) ^ rotl32(b, 11u)) * 0x45D9F3Bu;
}

X86_EXPORT uint32_t __fastcall cc_fastcall_mix(uint32_t a, uint32_t b, uint32_t c) {
    return ((a ^ b) + rotl32(c, 5u)) ^ (*G_SALT_PTR);
}

X86_EXPORT uint32_t __attribute__((thiscall)) cc_thiscall_mix(const CtxBox *self, uint32_t delta) {
    if (self == 0) {
        return 0u;
    }
    return ((self->seed + delta) ^ rotl32(self->bias, 9u)) + (*G_SALT_PTR);
}

X86_EXPORT uint64_t __cdecl cc_ret64_pair(uint32_t a, uint32_t b) {
    uint64_t hi = (uint64_t)(a ^ 0xCAFEBABEu) + (uint64_t)*G_SALT_PTR;
    uint64_t lo = (uint64_t)(b * 0x9E3779B1u) ^ (uint64_t)rotl32(a, 13u);
    return (hi << 32) | (lo & 0xFFFFFFFFu);
}
