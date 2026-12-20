/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus re_lab/out/fn04_mix_disk_params.ll */
/* Modus: inline (single-use + triviale Arg-Casts) */
#include <stdint.h>

__extension__ typedef unsigned __int128 u128_t;

uint32_t fn04_mix_disk_params(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    uint32_t v9 = (uint32_t)(arg0 >> 20u) ^ (uint32_t)arg2;
    uint32_t v15 = (uint32_t)((arg0 < arg1 ? 0ULL : arg0 - arg1) >> 16u) ^ (uint32_t)(arg2 >> 32u);
    uint64_t v25 = (uint64_t)v9 * 0x9e3779b1ULL + (uint64_t)v15 * 0x85ebca77ULL;
    uint32_t v50 = (v9 << 13u) ^ (v15 >> 7u) ^ (uint32_t)(v25 - ((uint64_t)(((u128_t)v25 * (u128_t)0x800000028000000dULL) >> 64u) >> 31u) * 0xfffffffbULL);
    uint32_t v68 = ((v50 << 8u) & 0xff00ff00u) | ((v50 >> 8u) & 0x00ff00ffu);
    return v68 * 0x045d9f3bu ^ (v68 >> 16u);
}
