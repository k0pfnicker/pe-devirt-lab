/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus re_lab/out/obf_cff_mix.ll */
/* Modus: inline (single-use + triviale Arg-Casts) */
#include <stdint.h>

__extension__ typedef unsigned __int128 u128_t;

uint32_t obf_cff_mix(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    uint32_t v5 = (uint32_t)(arg2 >> 32u) ^ (uint32_t)((arg0 - arg1) >> 16u);
    uint32_t v10 = (uint32_t)arg2 ^ (uint32_t)(arg0 >> 20u);
    uint64_t v16 = (uint64_t)v10 * 0x9e3779b1ULL + (uint64_t)v5 * 0x85ebca77ULL;
    uint32_t v27 = (v5 >> 7u) ^ (v10 << 13u) ^ (uint32_t)(v16 - ((uint64_t)(((u128_t)v16 * (u128_t)0x800000028000000dULL) >> 64u) >> 31u) * 0xfffffffbULL);
    uint32_t v32 = ((v27 & 0x00ff00ffu) << 8u) | ((v27 & 0xff00ff00u) >> 8u);
    return v32 * 0x045d9f3bu ^ (v32 >> 16u);
}
