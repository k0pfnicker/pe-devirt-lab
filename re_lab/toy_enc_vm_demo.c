/* Harmless encrypted-bytecode register VM with explicit wipe (Wave 30).
 *
 * Combines rolling-LCG data decryption + ephemeral .bss execution + explicit
 * 0x00 wipe so a post-mortem RAM or .rdata scan finds zero plaintext bytecode:
 *   - 64 B bytecode (16 x 4 B [op, dst, src, imm]) stored LCG-XOR encrypted
 *     in .rdata (G_ENC_BYTECODE).
 *   - At runtime, decrypted into .bss (g_vm_bc_ram), executed via a switch
 *     dispatcher across 9 opcodes (0x00..0x08), then immediately zero-wiped.
 *
 * Exports:
 *   - enc_vm_mode_run(a, b, mode) : runs the VM with mode-selected seed in r2
 *   - enc_vm_run(a, b)            : convenience wrapper for mode=0
 *
 * Zero anti-debug, zero evasion, zero RWX shellcode, zero offensive APIs.
 */

#include <stdint.h>

#ifdef _WIN32
#define EVM_EXPORT __declspec(dllexport)
#else
#define EVM_EXPORT __attribute__((visibility("default")))
#endif

static const uint8_t G_ENC_BYTECODE[64] = {
    0xf2, 0x8a, 0xea, 0xc9, 0x34, 0x97, 0xe4, 0xe3, 0x24, 0xf4, 0x05, 0xd7, 0x0a, 0x24, 0x4b, 0xec,
    0xa2, 0xed, 0x7a, 0x6b, 0x90, 0x31, 0xac, 0x71, 0x1f, 0x27, 0x28, 0x58, 0xf3, 0xa6, 0x7a, 0x01,
    0xb0, 0xd9, 0xb0, 0xd0, 0x0e, 0x24, 0x14, 0x66, 0xb0, 0x42, 0xde, 0xca, 0x26, 0xa6, 0x59, 0x6b,
    0xf8, 0x22, 0x33, 0x81, 0x3b, 0xd4, 0x0d, 0x13, 0x5f, 0x3c, 0x5e, 0x45, 0xca, 0xa8, 0x73, 0xbe,
};

static uint8_t g_vm_bc_ram[64];

static uint32_t evm_rotl32(uint32_t x, uint32_t r) {
    r &= 31u;
    return (x << r) | (x >> ((32u - r) & 31u));
}

EVM_EXPORT uint32_t enc_vm_mode_run(uint32_t a, uint32_t b, uint32_t mode) {
    volatile uint8_t *bc = g_vm_bc_ram;

    /* Epoch 1: LCG-rolling-XOR decrypt bytecode from .rdata into .bss */
    uint32_t st = 0xC0FFEE11u;
    for (uint32_t i = 0u; i < 64u; ++i) {
        st = st * 1664525u + 1013904223u;
        bc[i] = (uint8_t)(G_ENC_BYTECODE[i] ^ ((st >> 16) & 0xFFu));
    }

    /* Epoch 2: Execute 4-byte-stride register VM over decrypted .bss stream */
    uint32_t r[4];
    r[0] = a;
    r[1] = b;
    r[2] = (mode & 1u) ? 0x5A5A3C3Cu : 0x13579BDFu;
    r[3] = 0x2468ACE0u ^ (mode * 0x01010101u);

    uint32_t out = 0u;
    uint32_t pc = 0u;
    while (pc < 16u) {
        uint32_t off = pc * 4u;
        uint8_t op = bc[off + 0u];
        uint8_t dst = (uint8_t)(bc[off + 1u] & 3u);
        uint8_t src = (uint8_t)(bc[off + 2u] & 3u);
        uint8_t imm = bc[off + 3u];
        pc += 1u;

        switch (op) {
            case 0x00u: /* HALT */
                out = r[dst];
                pc = 16u;
                break;
            case 0x01u: /* MOV */
                r[dst] = r[src];
                break;
            case 0x02u: /* ADD_REG */
                r[dst] = r[dst] + r[src];
                break;
            case 0x03u: /* XOR_REG */
                r[dst] = r[dst] ^ r[src];
                break;
            case 0x04u: /* SUB_REG */
                r[dst] = r[dst] - r[src];
                break;
            case 0x05u: /* ROL_IMM */
                r[dst] = evm_rotl32(r[dst], (uint32_t)imm);
                break;
            case 0x06u: /* ADD_IMM */
                r[dst] = r[dst] + (uint32_t)imm;
                break;
            case 0x07u: /* XOR_IMM */
                r[dst] = r[dst] ^ (uint32_t)imm;
                break;
            case 0x08u: /* MIX_MUL */
                r[dst] = (r[dst] ^ (r[src] + (uint32_t)imm)) * 0x9E3779B1u;
                break;
            default:
                pc = 16u;
                break;
        }
    }

    /* Epoch 3: Immediately wipe decrypted VM bytecode with 0x00 */
    for (uint32_t i = 0u; i < 64u; ++i) {
        bc[i] = 0u;
    }
    return out;
}

EVM_EXPORT uint32_t enc_vm_run(uint32_t a, uint32_t b) {
    return enc_vm_mode_run(a, b, 0u);
}
