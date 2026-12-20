/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus re_lab/out/fn02_hash_hwid_param.ll */
/* Modus: inline (single-use + triviale Arg-Casts) */
#include <stdint.h>
#include <stddef.h>

static inline uint64_t rotl64(uint64_t x, unsigned int r) {
    r &= 63u;
    return r ? (uint64_t)((x << r) | (x >> (64u - r))) : x;
}

uint64_t fn02_hash_hwid_param(const uint8_t *arg0, uint64_t arg1) {
    if (arg0 == NULL) {
        return 0x0000dead0000beefULL;
    }
    if (arg1 == 0ULL) {
        return 0x0000dead0000beefULL;
    }
    uint64_t phi14 = 0ULL;
    uint64_t phi15 = 0x9e3779b97f4a7c15ULL * arg1;
    while (phi14 < arg1) {
        uint64_t v19 = (uint64_t)arg0[phi14];
        uint64_t v34 = (v19 << ((unsigned int)((uint64_t)(uint8_t)(uint64_t)(((uint32_t)phi14 & 0x7u) << 3u) & 0x3fULL) & 63u)) ^ v19 * 0x2545f4914f6cdd1dULL ^ phi15;
        uint64_t v36 = rotl64(v34, 11u) + 0x94d049bb133111ebULL;
        uint64_t v37 = phi14 + 1ULL;
        phi14 = v37;
        phi15 = v36;
    }
    uint64_t v42 = ((phi15 >> 33u) ^ phi15) * 0xff51afd7ed558ccdULL;
    uint64_t v45 = ((v42 >> 29u) ^ v42) * 0xc4ceb9fe1a85ec53ULL;
    return (v45 >> 32u) ^ v45;
}
