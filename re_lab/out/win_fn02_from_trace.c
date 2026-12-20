/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus re_lab/out/win_fn02_from_trace.ll */
/* Modus: inline (single-use + triviale Arg-Casts) */
#include <stdint.h>

static inline uint64_t rotl64(uint64_t x, unsigned int r) {
    r &= 63u;
    return r ? (uint64_t)((x << r) | (x >> (64u - r))) : x;
}

uint64_t win_fn02_from_trace(const uint8_t *arg0) {
    uint64_t v2 = (uint64_t)arg0[13];
    uint64_t v8 = (uint64_t)arg0[12];
    uint64_t v14 = (uint64_t)arg0[11];
    uint64_t v20 = (uint64_t)arg0[10];
    uint64_t v26 = (uint64_t)arg0[9];
    uint64_t v32 = (uint64_t)arg0[8];
    uint64_t v37 = (uint64_t)arg0[7];
    uint64_t v43 = (uint64_t)arg0[6];
    uint64_t v49 = (uint64_t)arg0[5];
    uint64_t v55 = (uint64_t)arg0[4];
    uint64_t v61 = (uint64_t)arg0[3];
    uint64_t v67 = (uint64_t)arg0[2];
    uint64_t v73 = (uint64_t)arg0[1];
    uint64_t v79 = (uint64_t)arg0[0];
    uint64_t v82 = v79 ^ v79 * 0x2545f4914f6cdd1dULL ^ 0xa708a824f612c926ULL;
    uint64_t v85 = (v73 << 8u) ^ v73 * 0x2545f4914f6cdd1dULL ^ (rotl64(v82, 11u) + 0x94d049bb133111ebULL);
    uint64_t v88 = (v67 << 16u) ^ v67 * 0x2545f4914f6cdd1dULL ^ (rotl64(v85, 11u) + 0x94d049bb133111ebULL);
    uint64_t v91 = (v61 << 24u) ^ v61 * 0x2545f4914f6cdd1dULL ^ (rotl64(v88, 11u) + 0x94d049bb133111ebULL);
    uint64_t v94 = (v55 << 32u) ^ v55 * 0x2545f4914f6cdd1dULL ^ (rotl64(v91, 11u) + 0x94d049bb133111ebULL);
    uint64_t v97 = (v49 << 40u) ^ v49 * 0x2545f4914f6cdd1dULL ^ (rotl64(v94, 11u) + 0x94d049bb133111ebULL);
    uint64_t v100 = (v43 << 48u) ^ v43 * 0x2545f4914f6cdd1dULL ^ (rotl64(v97, 11u) + 0x94d049bb133111ebULL);
    uint64_t v103 = (v37 << 56u) ^ v37 * 0x2545f4914f6cdd1dULL ^ (rotl64(v100, 11u) + 0x94d049bb133111ebULL);
    uint64_t v106 = v32 ^ v32 * 0x2545f4914f6cdd1dULL ^ (rotl64(v103, 11u) + 0x94d049bb133111ebULL);
    uint64_t v109 = (v26 << 8u) ^ v26 * 0x2545f4914f6cdd1dULL ^ (rotl64(v106, 11u) + 0x94d049bb133111ebULL);
    uint64_t v112 = (v20 << 16u) ^ v20 * 0x2545f4914f6cdd1dULL ^ (rotl64(v109, 11u) + 0x94d049bb133111ebULL);
    uint64_t v115 = (v14 << 24u) ^ v14 * 0x2545f4914f6cdd1dULL ^ (rotl64(v112, 11u) + 0x94d049bb133111ebULL);
    uint64_t v118 = (v8 << 32u) ^ v8 * 0x2545f4914f6cdd1dULL ^ (rotl64(v115, 11u) + 0x94d049bb133111ebULL);
    uint64_t v121 = (v2 << 40u) ^ v2 * 0x2545f4914f6cdd1dULL ^ (rotl64(v118, 11u) + 0x94d049bb133111ebULL);
    uint64_t v123 = rotl64(v121, 11u) + 0x94d049bb133111ebULL;
    uint64_t v126 = ((v123 >> 33u) ^ v123) * 0xff51afd7ed558ccdULL;
    uint64_t v129 = ((v126 >> 29u) ^ v126) * 0xc4ceb9fe1a85ec53ULL;
    return (v129 >> 32u) ^ v129;
}
