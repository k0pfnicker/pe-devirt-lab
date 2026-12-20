/* Harmless PE64 C11 VTable & indirect-call recovery demo (Wave 29).
 *
 * Defines two 3-slot function-pointer VTables in .rdata pointing to six
 * noinline leaf functions in .text/.pdata (ZERO direct calls to those leaves),
 * plus a non-code string-pointer table in .rdata serving as a genuine negative
 * probe for static DIR64 VTable detection.
 *
 * Exports:
 *   - vtable_dispatch(tbl_id, slot, a, b) : single indirect call + tag XOR
 *   - vtable_chain_fold(tbl_id, a, b)     : loops slot 0 -> 1 -> 2 indirectly
 *   - vtable_label_len(idx)               : keeps STATUS_LABELS alive in .rdata
 *
 * Zero anti-debug, zero evasion, zero offensive APIs.
 */

#include <stdint.h>

#ifdef _WIN32
#define VT_EXPORT __declspec(dllexport)
#else
#define VT_EXPORT __attribute__((visibility("default")))
#endif

#if defined(__GNUC__) || defined(__clang__)
#define VT_NOINLINE __attribute__((noinline))
#else
#define VT_NOINLINE
#endif

typedef uint32_t (*OpFn)(uint32_t a, uint32_t b);

static VT_NOINLINE uint32_t rotl32(uint32_t x, uint32_t r) {
    r &= 31u;
    return (x << r) | (x >> ((32u - r) & 31u));
}

/* OpsA leaves */
static VT_NOINLINE uint32_t add_mix(uint32_t a, uint32_t b) {
    return (a + b * 3u) ^ 0x11223344u;
}

static VT_NOINLINE uint32_t xor_mix(uint32_t a, uint32_t b) {
    return (a ^ b) + 0x9E3779B9u;
}

static VT_NOINLINE uint32_t rot_mix(uint32_t a, uint32_t b) {
    return rotl32(a + 0x517CC1B7u, (b & 15u) + 3u) ^ b;
}

/* OpsB leaves */
static VT_NOINLINE uint32_t sub_mix(uint32_t a, uint32_t b) {
    return (a - b * 5u) ^ 0x55667788u;
}

static VT_NOINLINE uint32_t or_mix(uint32_t a, uint32_t b) {
    return (a | (b ^ 0x0F0F0F0Fu)) + 0x7F4A7C15u;
}

static VT_NOINLINE uint32_t affine_mix(uint32_t a, uint32_t b) {
    return (a * 0x45D9F3Bu + b + 0x13579BDFu);
}

/* Two 3-slot function-pointer VTables in .rdata (DIR64-relocated) */
static const OpFn VTABLE_A[3] = { add_mix, xor_mix, rot_mix };
static const OpFn VTABLE_B[3] = { sub_mix, or_mix, affine_mix };
static const OpFn *const ALL_VTABLES[2] = { VTABLE_A, VTABLE_B };

/* Genuine non-code string-pointer table in .rdata (negative probe) */
static const char *const STATUS_LABELS[3] = {
    "OPS_ALPHA_READY",
    "OPS_BETA_READY",
    "OPS_GAMMA_READY",
};

VT_EXPORT uint32_t vtable_dispatch(uint32_t tbl_id, uint32_t slot, uint32_t a, uint32_t b) {
    if (tbl_id >= 2u || slot >= 3u) {
        return 0u;
    }
    const OpFn *tbl = ALL_VTABLES[tbl_id];
    OpFn fn = tbl[slot];
    uint32_t res = fn(a, b);
    return res ^ 0xA5A55A5Au;
}

VT_EXPORT uint32_t vtable_chain_fold(uint32_t tbl_id, uint32_t a, uint32_t b) {
    if (tbl_id >= 2u) {
        return 0u;
    }
    const OpFn *tbl = ALL_VTABLES[tbl_id];
    uint32_t acc = a;
    for (uint32_t s = 0u; s < 3u; ++s) {
        OpFn fn = tbl[s];
        acc = fn(acc, b + s);
    }
    return acc;
}

VT_EXPORT uint32_t vtable_label_len(uint32_t idx) {
    if (idx >= 3u) {
        return 0u;
    }
    const char *p = STATUS_LABELS[idx];
    uint32_t n = 0u;
    while (p[n] != '\0') {
        ++n;
    }
    return n;
}
