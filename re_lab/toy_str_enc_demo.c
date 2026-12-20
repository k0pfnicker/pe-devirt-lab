/* Harmless 4-idiom string-obfuscation demo for Unicorn-2 harvesting (Wave 28).
 *
 * All decoded values are benign lab config/status strings; NONE appear in
 * plaintext on disk inside the compiled DLL:
 *   1. str_stack_build : byte-wise stack construction -> "DEMO_CONFIG_V2"
 *   2. str_xor_single  : single-byte XOR (0x5A)       -> "SAMPLE_PATH_OK"
 *   3. str_xor_rolling : rolling XOR+ADD (0x33 + i*7) -> "LAB_HASH_READY"
 *   4. str_table_decode: per-ID seed table (0 -> "VERSION_TAG_28",
 *                                           1 -> "MODE_SANDBOX_OK",
 *                                           other IDs -> 0)
 *
 * Zero anti-debug, zero evasion, zero offensive APIs.
 */

#include <stdint.h>

#ifdef _WIN32
#define STR_EXPORT __declspec(dllexport)
#else
#define STR_EXPORT __attribute__((visibility("default")))
#endif

static const uint8_t ENC_XOR_SINGLE[15] = {
    0x09, 0x1b, 0x17, 0x0a, 0x16, 0x1f, 0x05, 0x0a, 0x1b, 0x0e, 0x12, 0x05, 0x15, 0x11, 0x5a,
};

static const uint8_t ENC_XOR_ROLLING[15] = {
    0x7f, 0x7b, 0x03, 0x17, 0x07, 0x17, 0x0e, 0x2c, 0x34, 0x20, 0x3c, 0xc1, 0xc3, 0xd7, 0x95,
};

static const uint8_t ENC_TBL_0[15] = {
    0xf1, 0xf1, 0x93, 0x9d, 0x92, 0xa7, 0xbb, 0x5d, 0x5b, 0x5d, 0x6e, 0x69, 0x71, 0x68, 0x5d,
};

static const uint8_t ENC_TBL_1[16] = {
    0x20, 0x37, 0xc7, 0xcb, 0xc6, 0xf7, 0xee, 0xf4, 0x81, 0x92, 0x94, 0xbe, 0xae, 0xb3, 0x4c, 0x12,
};

typedef struct {
    const uint8_t *data;
    uint32_t total_len;
    uint8_t base_key;
    uint8_t step;
} StrTableEntry;

static const StrTableEntry STR_TABLE[2] = {
    { ENC_TBL_0, 15u, 0xa7u, 13u },
    { ENC_TBL_1, 16u, 0x6du, 11u },
};

STR_EXPORT uint32_t str_stack_build(char *out, uint32_t cap) {
    if (out == 0 || cap < 15u) {
        return 0u;
    }
    volatile uint8_t sb[16];
    sb[0]  = 0x44u; /* 'D' */
    sb[1]  = 0x45u; /* 'E' */
    sb[2]  = 0x4du; /* 'M' */
    sb[3]  = 0x4fu; /* 'O' */
    sb[4]  = 0x5fu; /* '_' */
    sb[5]  = 0x43u; /* 'C' */
    sb[6]  = 0x4fu; /* 'O' */
    sb[7]  = 0x4eu; /* 'N' */
    sb[8]  = 0x46u; /* 'F' */
    sb[9]  = 0x49u; /* 'I' */
    sb[10] = 0x47u; /* 'G' */
    sb[11] = 0x5fu; /* '_' */
    sb[12] = 0x56u; /* 'V' */
    sb[13] = 0x32u; /* '2' */
    sb[14] = 0x00u;
    uint32_t i = 0u;
    while (sb[i] != 0u && i + 1u < cap) {
        out[i] = (char)sb[i];
        ++i;
    }
    out[i] = '\0';
    return i;
}

STR_EXPORT uint32_t str_xor_single(char *out, uint32_t cap) {
    if (out == 0 || cap < 15u) {
        return 0u;
    }
    volatile uint8_t key = 0x5Au;
    uint32_t n = 0u;
    for (uint32_t i = 0u; i < 15u && i < cap; ++i) {
        uint8_t c = (uint8_t)(ENC_XOR_SINGLE[i] ^ key);
        out[i] = (char)c;
        if (c == 0u) {
            break;
        }
        ++n;
    }
    return n;
}

STR_EXPORT uint32_t str_xor_rolling(char *out, uint32_t cap) {
    if (out == 0 || cap < 15u) {
        return 0u;
    }
    volatile uint8_t key = 0x33u;
    uint32_t n = 0u;
    for (uint32_t i = 0u; i < 15u && i < cap; ++i) {
        uint8_t k = (uint8_t)((key + i * 7u) & 0xFFu);
        uint8_t c = (uint8_t)(ENC_XOR_ROLLING[i] ^ k);
        out[i] = (char)c;
        if (c == 0u) {
            break;
        }
        ++n;
    }
    return n;
}

STR_EXPORT uint32_t str_table_decode(uint32_t id, char *out, uint32_t cap) {
    if (out == 0 || id >= 2u) {
        return 0u;
    }
    const StrTableEntry *e = &STR_TABLE[id];
    if (cap < e->total_len) {
        return 0u;
    }
    uint32_t n = 0u;
    for (uint32_t i = 0u; i < e->total_len; ++i) {
        uint8_t k = (uint8_t)((e->base_key + i * e->step) & 0xFFu);
        uint8_t c = (uint8_t)(e->data[i] ^ k);
        out[i] = (char)c;
        if (c == 0u) {
            break;
        }
        ++n;
    }
    return n;
}
