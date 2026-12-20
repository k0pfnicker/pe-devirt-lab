/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus re_lab/out/win_fn04_from_trace.ll */
/* Modus: inline (single-use + triviale Arg-Casts) */
#include <stdint.h>

__extension__ typedef unsigned __int128 u128_t;

uint32_t win_fn04_from_trace(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    uint32_t v3 = (uint32_t)(arg0 >> 20u) ^ (uint32_t)arg2;
    uint32_t v10 = (uint32_t)((arg0 - arg1) >> 16u) ^ (uint32_t)(arg2 >> 32u);
    uint64_t v17 = (uint64_t)v3 * 0x9e3779b1ULL + (uint64_t)v10 * 0x85ebca77ULL;
    uint32_t v27 = (v3 << 13u) ^ (v10 >> 7u) ^ (uint32_t)(v17 - ((uint64_t)(((u128_t)v17 * (u128_t)0x800000028000000dULL) >> 64u) >> 31u) * 0xfffffffbULL);
    uint32_t v32 = ((v27 << 8u) & 0xff00ff00u) | ((v27 >> 8u) & 0x00ff00ffu);
    return v32 * 0x045d9f3bu ^ (v32 >> 16u);
}
