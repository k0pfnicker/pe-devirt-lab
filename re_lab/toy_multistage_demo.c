/* Harmless 2-stage rolling-LCG data decryption & explicit wipe demo (Wave 27).
 *
 * Pure data transformation for dynamic Unicorn-2 write-epoch tracing research:
 *   - Stage 1: decrypts 64 B config array from .rdata into .bss (g_stage1_buf)
 *              using a rolling LCG keystream (seed 0x13579BDF).
 *   - Read:    extracts the 32-bit Stage-2 seed from g_stage1_buf[56..59].
 *   - Wipe:    explicitly zeroes g_stage1_buf[0..63] immediately afterwards so
 *              a naive post-mortem RAM dump at function exit misses Stage 1.
 *   - Stage 2: decrypts 64 B payload array from .rdata into .bss (g_stage2_buf)
 *              using the seed recovered from Stage 1 and returns its FNV-1a.
 *
 * Zero anti-debug, zero evasion, zero RWX shellcode, zero offensive APIs.
 */

#include <stdint.h>

#ifdef _WIN32
#define MS_EXPORT __declspec(dllexport)
#else
#define MS_EXPORT __attribute__((visibility("default")))
#endif

static const uint8_t G_ENC_STAGE1[64] = {
    0x91, 0xb7, 0x34, 0xe4, 0xf5, 0x72, 0x57, 0x2f, 0x17, 0x04, 0xf7, 0x65, 0x99, 0x0e, 0x9b, 0x9e,
    0x18, 0xf3, 0xd0, 0x10, 0x0c, 0x23, 0x56, 0xb7, 0x63, 0x32, 0x38, 0x2e, 0x32, 0xc0, 0x35, 0xa7,
    0x4b, 0x6a, 0x9a, 0x2d, 0x22, 0xb1, 0x85, 0x16, 0x9f, 0x74, 0xf3, 0x9e, 0xa6, 0x3a, 0xfa, 0x0a,
    0x73, 0xf9, 0xaf, 0x30, 0x0a, 0x0e, 0x4d, 0x35, 0xed, 0xd0, 0xcc, 0xe0, 0x4d, 0x95, 0x93, 0xce,
};

static const uint8_t G_ENC_STAGE2[64] = {
    0x0f, 0x56, 0x33, 0xbe, 0xf7, 0x0c, 0x1c, 0x7e, 0x81, 0xbd, 0xba, 0xdf, 0x79, 0x74, 0xb8, 0x42,
    0xb0, 0x84, 0x51, 0x40, 0xdd, 0xcb, 0xdc, 0x73, 0x41, 0x5b, 0xdb, 0xbc, 0x27, 0x02, 0x52, 0x61,
    0x11, 0x03, 0x32, 0xae, 0x63, 0x99, 0x59, 0x98, 0x1c, 0x4d, 0x7f, 0x6c, 0x24, 0xd1, 0x00, 0x69,
    0x57, 0x68, 0xaa, 0xa1, 0xa4, 0xa1, 0xe2, 0x2b, 0x82, 0x28, 0x40, 0x50, 0x16, 0x8f, 0x6c, 0xb9,
};

/* Staging buffers in .bss (ephemeral Stage 1, persistent Stage 2). */
static uint8_t g_stage1_buf[64];
static uint8_t g_stage2_buf[64];

static void lcg_decrypt_volatile(const uint8_t *src, volatile uint8_t *dst, uint32_t len, uint32_t seed) {
    uint32_t st = seed;
    for (uint32_t i = 0; i < len; ++i) {
        st = st * 1664525u + 1013904223u;
        dst[i] = (uint8_t)(src[i] ^ ((st >> 16) & 0xFFu));
    }
}

static uint32_t fnv1a_32_volatile(const volatile uint8_t *data, uint32_t len) {
    uint32_t h = 0x811C9DC5u;
    for (uint32_t i = 0; i < len; ++i) {
        h ^= (uint32_t)data[i];
        h *= 0x01000193u;
    }
    return h;
}

static uint32_t read_le32_volatile(const volatile uint8_t *p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

MS_EXPORT uint32_t ms_run_demo(uint32_t stage1_seed, uint32_t *out_stage1_fnv, uint32_t *out_stage2_fnv) {
    volatile uint8_t *s1 = g_stage1_buf;
    volatile uint8_t *s2 = g_stage2_buf;

    /* Epoch 1: Decrypt Stage 1 into ephemeral .bss buffer */
    lcg_decrypt_volatile(G_ENC_STAGE1, s1, 64u, stage1_seed);

    /* Epoch 2: Read Stage-1 plaintext (hash + Stage-2 rolling seed) */
    uint32_t s1_hash = fnv1a_32_volatile(s1, 64u);
    uint32_t stage2_seed = read_le32_volatile(s1 + 56u);

    /* Epoch 3: Explicitly wipe Stage 1 buffer with 0x00 before decrypting Stage 2 */
    for (uint32_t i = 0; i < 64u; ++i) {
        s1[i] = 0u;
    }

    /* Epoch 4: Decrypt Stage 2 using the seed extracted from Stage 1 */
    lcg_decrypt_volatile(G_ENC_STAGE2, s2, 64u, stage2_seed);
    uint32_t s2_hash = fnv1a_32_volatile(s2, 64u);

    if (out_stage1_fnv != 0) {
        *out_stage1_fnv = s1_hash;
    }
    if (out_stage2_fnv != 0) {
        *out_stage2_fnv = s2_hash;
    }
    return s2_hash;
}

MS_EXPORT uint32_t ms_get_buffer_ptrs(
    const uint8_t **out_enc1,
    const uint8_t **out_enc2,
    const uint8_t **out_s1,
    const uint8_t **out_s2
) {
    if (out_enc1 != 0) *out_enc1 = G_ENC_STAGE1;
    if (out_enc2 != 0) *out_enc2 = G_ENC_STAGE2;
    if (out_s1 != 0)   *out_s1 = g_stage1_buf;
    if (out_s2 != 0)   *out_s2 = g_stage2_buf;
    return 64u;
}
