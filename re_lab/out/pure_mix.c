/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus re_lab/out/pure_mix.ll */
/* Modus: inline (single-use + triviale Arg-Casts) */
#include <stdint.h>

static inline uint32_t rotl32(uint32_t x, unsigned int r) {
    r &= 31u;
    return r ? (uint32_t)((x << r) | (x >> (32u - r))) : x;
}

uint32_t vm_pure_mix(uint32_t arg0) {
    uint32_t v0 = arg0 ^ 0xa3c59ac3u;
    return rotl32(v0, 7u) + 0x9e3779b9u;
}
