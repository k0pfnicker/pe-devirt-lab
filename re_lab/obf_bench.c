#include "obf_bench.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

/*
 * Lokale volatile-Barrieren halten -O1 davon ab, MBA-Ausdruecke und opake
 * Praedikate sofort algebraisch zur Ausgangsformel einzufalten.
 * Alle Funktionen bleiben reentrant und frei von veränderlichem Globalzustand.
 */
static inline uint32_t mba_zero32(uint32_t x) {
    volatile uint32_t vx = x;
    volatile uint32_t nx = ~vx;
    return (vx + nx) + 1u;
}

static inline uint32_t mba_add32(uint32_t x, uint32_t y) {
    volatile uint32_t vx = x;
    volatile uint32_t vy = y;
    volatile uint32_t s_or = vx | vy;
    volatile uint32_t s_xor = vx ^ vy;
    return (2u * s_or) - s_xor;
}

static inline uint32_t mba_sub32(uint32_t x, uint32_t y) {
    volatile uint32_t vx = x;
    volatile uint32_t ny = ~y;
    return mba_add32(vx, mba_add32(ny, 1u));
}

static inline uint32_t mba_and32(uint32_t x, uint32_t y) {
    volatile uint32_t vx = x;
    volatile uint32_t vy = y;
    volatile uint32_t nxy = (~vx) | vy;
    volatile uint32_t nx = ~vx;
    volatile uint32_t core = nxy - nx;
    volatile uint32_t z = mba_zero32(vx);
    return (core + z) - (2u * (core & z));
}

static inline uint32_t mba_or32(uint32_t x, uint32_t y) {
    volatile uint32_t vx = x;
    volatile uint32_t vy = y;
    volatile uint32_t t0 = vx & (~vy);
    volatile uint32_t core = mba_add32(t0, vy);
    volatile uint32_t z = vx & (~vx);
    return mba_add32(core, z);
}

static inline uint32_t mba_xor32(uint32_t x, uint32_t y) {
    volatile uint32_t u_or = mba_or32(x, y);
    volatile uint32_t u_and = mba_and32(x, y);
    return mba_sub32(u_or, u_and);
}

static inline uint64_t mba_add64(uint64_t x, uint64_t y) {
    volatile uint64_t vx = x;
    volatile uint64_t vy = y;
    volatile uint64_t s_xor = vx ^ vy;
    volatile uint64_t s_and = vx & vy;
    return s_xor + (2ULL * s_and);
}

static inline uint64_t mba_sub64(uint64_t x, uint64_t y) {
    volatile uint64_t vx = x;
    volatile uint64_t ny = ~y;
    return mba_add64(vx, mba_add64(ny, 1ULL));
}

/* Klassische immer wahre opake Praedikate (mod 2^32) */
static inline int opq_even_prod(uint32_t x) {
    volatile uint32_t vx = x;
    volatile uint32_t p = vx * (vx + 1u);
    return (p & 1u) == 0u;
}

static inline int opq_taut_or_not(uint32_t y) {
    volatile uint32_t vy = y;
    return (vy | (~vy)) == (~0u);
}

static inline int opq_sq_mod4_ne2(uint32_t x) {
    volatile uint32_t vx = x;
    volatile uint32_t sq = vx * vx;
    return (sq & 3u) != 2u;
}

/* =========================================================================
 * 1) Clean Baselines
 * ========================================================================= */

BENCH_EXPORT_API BENCH_NOINLINE uint32_t clean_bitwise(uint32_t a, uint32_t b, uint32_t flag) {
    if (flag == 0u) {
        return a & b;
    } else if (flag == 1u) {
        return a | b;
    } else {
        return a ^ b;
    }
}

BENCH_EXPORT_API BENCH_NOINLINE uint32_t clean_mix(uint64_t total, uint64_t free_b, uint64_t fs_id) {
    uint64_t used = (total >= free_b) ? (total - free_b) : 0ULL;
    uint32_t hi = (uint32_t)((total >> 20) ^ (fs_id & 0xFFFFFFFFULL));
    uint32_t lo = (uint32_t)((used >> 16) ^ (fs_id >> 32));

    uint64_t poly = ((uint64_t)hi * 2654435761ULL) + ((uint64_t)lo * 2246822519ULL);
    uint32_t modv = (uint32_t)(poly % 0xFFFFFFFBULL);

    uint32_t mixed = modv ^ (hi << 13) ^ (lo >> 7);
    mixed = ((mixed & 0x00FF00FFu) << 8) | ((mixed & 0xFF00FF00u) >> 8);
    mixed = (mixed * 0x45D9F3Bu) ^ (mixed >> 16);
    return mixed;
}

/* =========================================================================
 * 2) Mehrschichtige MBA-Varianten
 * ========================================================================= */

BENCH_EXPORT_API BENCH_NOINLINE uint32_t mba_bitwise(uint32_t a, uint32_t b, uint32_t flag) {
    if (flag == 0u) {
        return mba_and32(a, b);
    } else if (flag == 1u) {
        return mba_or32(a, b);
    } else {
        return mba_xor32(a, b);
    }
}

BENCH_EXPORT_API BENCH_NOINLINE uint32_t mba_mix(uint64_t total, uint64_t free_b, uint64_t fs_id) {
    uint64_t used = (total >= free_b) ? mba_sub64(total, free_b) : 0ULL;
    uint32_t hi = mba_xor32((uint32_t)(total >> 20), (uint32_t)(fs_id & 0xFFFFFFFFULL));
    uint32_t lo = mba_xor32((uint32_t)(used >> 16), (uint32_t)(fs_id >> 32));

    uint64_t poly = mba_add64((uint64_t)hi * 2654435761ULL, (uint64_t)lo * 2246822519ULL);
    uint32_t modv = (uint32_t)(poly % 0xFFFFFFFBULL);

    uint32_t mixed = mba_xor32(mba_xor32(modv, hi << 13), lo >> 7);
    uint32_t lo_b = mba_and32(mixed, 0x00FF00FFu) << 8;
    uint32_t hi_b = mba_and32(mixed, 0xFF00FF00u) >> 8;
    mixed = mba_or32(lo_b, hi_b);
    mixed = mba_xor32(mixed * 0x45D9F3Bu, mixed >> 16);
    return mixed;
}

/* =========================================================================
 * 3) Control-Flow-Flattening (CFF) + Opaque Predicates + MBA-State-Kalkuel
 * ========================================================================= */

#define CFF_KEY_BW  0x5Au
#define CFF_KEY_MIX 0x3Cu

static inline uint32_t cff_next(uint32_t target_state, uint32_t key) {
    uint32_t encoded = mba_xor32(target_state, key);
    return encoded;
}

BENCH_EXPORT_API BENCH_NOINLINE uint32_t cff_bitwise(uint32_t a, uint32_t b, uint32_t flag) {
    enum {
        ST_ENTRY   = 0,
        ST_CHK_F1  = 1,
        ST_AND     = 2,
        ST_OR      = 3,
        ST_XOR     = 4,
        ST_BOGUS_A = 5,
        ST_BOGUS_B = 6,
        ST_EXIT    = 7
    };

    volatile uint32_t state_enc = cff_next(ST_ENTRY, CFF_KEY_BW);
    volatile uint32_t result = 0u;
    volatile uint32_t running = 1u;
    volatile uint32_t va = a;
    volatile uint32_t vb = b;
    volatile uint32_t vf = flag;

    while (running) {
        uint32_t st = mba_xor32(state_enc, CFF_KEY_BW);
        switch (st) {
            case ST_ENTRY:
                if (vf == 0u) {
                    state_enc = cff_next(opq_even_prod(va) ? ST_AND : ST_BOGUS_A, CFF_KEY_BW);
                } else {
                    state_enc = cff_next(opq_taut_or_not(vb) ? ST_CHK_F1 : ST_BOGUS_B, CFF_KEY_BW);
                }
                break;

            case ST_CHK_F1:
                if (vf == 1u) {
                    state_enc = cff_next(opq_sq_mod4_ne2(va ^ vb) ? ST_OR : ST_BOGUS_B, CFF_KEY_BW);
                } else {
                    state_enc = cff_next(opq_even_prod(vb) ? ST_XOR : ST_BOGUS_A, CFF_KEY_BW);
                }
                break;

            case ST_AND:
                result = mba_and32(va, vb);
                state_enc = cff_next(opq_taut_or_not(result) ? ST_EXIT : ST_BOGUS_A, CFF_KEY_BW);
                break;

            case ST_OR:
                result = mba_or32(va, vb);
                state_enc = cff_next(opq_even_prod(result) ? ST_EXIT : ST_BOGUS_B, CFF_KEY_BW);
                break;

            case ST_XOR:
                result = mba_xor32(va, vb);
                state_enc = cff_next(opq_sq_mod4_ne2(result) ? ST_EXIT : ST_BOGUS_A, CFF_KEY_BW);
                break;

            /* Unerreichbare Koeder-Bloecke hinter negierten opaken Praedikaten */
            case ST_BOGUS_A:
                result = mba_add32(va, 0xDEADBEEFu);
                state_enc = cff_next(ST_OR, CFF_KEY_BW);
                break;

            case ST_BOGUS_B:
                result = mba_xor32(vb, 0xCAFEBABEu);
                state_enc = cff_next(ST_AND, CFF_KEY_BW);
                break;

            case ST_EXIT:
            default:
                running = 0u;
                break;
        }
    }

    return result;
}

BENCH_EXPORT_API BENCH_NOINLINE uint32_t cff_mix(uint64_t total, uint64_t free_b, uint64_t fs_id) {
    enum {
        ST_USED    = 0,
        ST_SPLIT   = 1,
        ST_POLY    = 2,
        ST_MOD     = 3,
        ST_MIX     = 4,
        ST_BSWAP   = 5,
        ST_FINAL   = 6,
        ST_BOGUS_1 = 7,
        ST_BOGUS_2 = 8,
        ST_DONE    = 9
    };

    volatile uint32_t state_enc = cff_next(ST_USED, CFF_KEY_MIX);
    volatile uint32_t running = 1u;
    volatile uint64_t v_total = total;
    volatile uint64_t v_free = free_b;
    volatile uint64_t v_fs = fs_id;
    volatile uint64_t used = 0ULL;
    volatile uint64_t poly = 0ULL;
    volatile uint32_t hi = 0u;
    volatile uint32_t lo = 0u;
    volatile uint32_t modv = 0u;
    volatile uint32_t mixed = 0u;

    while (running) {
        uint32_t st = mba_xor32(state_enc, CFF_KEY_MIX);
        switch (st) {
            case ST_USED:
                used = (v_total >= v_free) ? mba_sub64(v_total, v_free) : 0ULL;
                state_enc = cff_next(
                    opq_even_prod((uint32_t)v_total) ? ST_SPLIT : ST_BOGUS_1, CFF_KEY_MIX
                );
                break;

            case ST_SPLIT:
                hi = mba_xor32((uint32_t)(v_total >> 20), (uint32_t)(v_fs & 0xFFFFFFFFULL));
                lo = mba_xor32((uint32_t)(used >> 16), (uint32_t)(v_fs >> 32));
                state_enc = cff_next(
                    opq_taut_or_not(hi ^ lo) ? ST_POLY : ST_BOGUS_2, CFF_KEY_MIX
                );
                break;

            case ST_POLY:
                poly = mba_add64((uint64_t)hi * 2654435761ULL, (uint64_t)lo * 2246822519ULL);
                state_enc = cff_next(
                    opq_sq_mod4_ne2((uint32_t)poly) ? ST_MOD : ST_BOGUS_1, CFF_KEY_MIX
                );
                break;

            case ST_MOD:
                modv = (uint32_t)(poly % 0xFFFFFFFBULL);
                state_enc = cff_next(
                    opq_even_prod(modv) ? ST_MIX : ST_BOGUS_2, CFF_KEY_MIX
                );
                break;

            case ST_MIX:
                mixed = mba_xor32(mba_xor32(modv, hi << 13), lo >> 7);
                state_enc = cff_next(
                    opq_taut_or_not(mixed) ? ST_BSWAP : ST_BOGUS_1, CFF_KEY_MIX
                );
                break;

            case ST_BSWAP: {
                uint32_t lo_b = mba_and32(mixed, 0x00FF00FFu) << 8;
                uint32_t hi_b = mba_and32(mixed, 0xFF00FF00u) >> 8;
                mixed = mba_or32(lo_b, hi_b);
                state_enc = cff_next(
                    opq_sq_mod4_ne2(mixed) ? ST_FINAL : ST_BOGUS_2, CFF_KEY_MIX
                );
                break;
            }

            case ST_FINAL:
                mixed = mba_xor32(mixed * 0x45D9F3Bu, mixed >> 16);
                state_enc = cff_next(
                    opq_even_prod(mixed) ? ST_DONE : ST_BOGUS_1, CFF_KEY_MIX
                );
                break;

            case ST_BOGUS_1:
                mixed = mba_add32(hi, 0x13579BDFu);
                state_enc = cff_next(ST_BSWAP, CFF_KEY_MIX);
                break;

            case ST_BOGUS_2:
                mixed = mba_xor32(lo, 0x2468ACE0u);
                state_enc = cff_next(ST_MIX, CFF_KEY_MIX);
                break;

            case ST_DONE:
            default:
                running = 0u;
                break;
        }
    }

    return mixed;
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
#endif
