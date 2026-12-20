#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define NVM_EXPORT __declspec(dllexport)
#else
#define NVM_EXPORT __attribute__((visibility("default")))
#endif

#define NVM_NOINLINE __attribute__((noinline))

#define OUTER_REG_COUNT   4
#define OUTER_MAX_STEPS   128
#define INNER_STACK_CAP   32
#define INNER_MAX_STEPS   128

/* Outer VM: 4-Register-VM (vR0..vR3) */
enum {
    O_OP_LOAD_ARG   = 0x01, /* dst, arg_idx                         */
    O_OP_CALL_INNER = 0x02, /* inner_id, dst, src1, src2            */
    O_OP_ROTL32     = 0x03, /* dst, src1, src2                      */
    O_OP_ADD        = 0x04, /* dst, src1, src2                      */
    O_OP_CMP_EQ     = 0x05, /* src1, src2 -> zf = (r[s1] == r[s2])  */
    O_OP_JNZ        = 0x06, /* target_pc (jumps if zf == 0)         */
    O_OP_RET        = 0x07  /* src1 -> *out = r[s1]                 */
};

/* Inner VM: Stack-VM fuer MBA-Identitaeten */
enum {
    S_PUSH = 0x01, /* [imm32]  push imm32 */
    S_LOAD = 0x02, /* [idx8]   push args[idx] */
    S_AND  = 0x10, /* []       lhs & rhs */
    S_OR   = 0x11, /* []       lhs | rhs */
    S_NOT  = 0x12, /* []       ~top */
    S_SUB  = 0x13, /* []       lhs - rhs */
    S_XOR  = 0x14, /* []       lhs ^ rhs */
    S_RET  = 0x23  /* []       *out = pop(); halt */
};

enum {
    INNER_MBA_AND       = 0,
    INNER_MBA_OR        = 1,
    INNER_MBA_XOR       = 2,
    INNER_MBA_XOR_CONST = 3,
    INNER_PROG_COUNT    = 4
};

typedef struct OuterInsn {
    uint8_t op;
    uint8_t inner_id_or_target;
    uint8_t dst;
    uint8_t src1;
    uint8_t src2;
    uint8_t pad0;
    uint8_t pad1;
    uint8_t pad2;
} OuterInsn;

static inline uint32_t nvm_rotl32(uint32_t x, uint32_t r) {
    r &= 31U;
    return r ? ((x << r) | (x >> (32U - r))) : x;
}

static uint32_t read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

/*
 * Inner MBA #0: a & b == (a | b) - (a & ~b) - (~a & b)   [14 ops]
 * Disjunkte Bitmasken -> exakt fuer alle uint32_t ohne Borrow.
 */
static const uint8_t k_inner_and[] = {
    S_LOAD, 0, S_LOAD, 1, S_OR,
    S_LOAD, 0, S_LOAD, 1, S_NOT, S_AND, S_SUB,
    S_LOAD, 0, S_NOT, S_LOAD, 1, S_AND, S_SUB,
    S_RET
};

/*
 * Inner MBA #1: a | b == (a ^ b) - (0 - ((~a | b) - (~a)))   [14 ops]
 * (~a | b) - (~a) == a & b; (a ^ b) + (a & b) == a | b.
 */
static const uint8_t k_inner_or[] = {
    S_LOAD, 0, S_LOAD, 1, S_XOR,
    S_PUSH, 0x00, 0x00, 0x00, 0x00,
    S_LOAD, 0, S_NOT, S_LOAD, 1, S_OR,
    S_LOAD, 0, S_NOT, S_SUB,
    S_SUB, S_SUB,
    S_RET
};

/*
 * Inner MBA #2: a ^ b == (a & ~b) - (0 - (~a & b))   [12 ops]
 * Disjunkte Bitmasken -> exakt fuer alle uint32_t mod 2^32.
 */
static const uint8_t k_inner_xor[] = {
    S_LOAD, 0, S_LOAD, 1, S_NOT, S_AND,
    S_PUSH, 0x00, 0x00, 0x00, 0x00,
    S_LOAD, 0, S_NOT, S_LOAD, 1, S_AND,
    S_SUB, S_SUB,
    S_RET
};

/*
 * Inner MBA #3: a ^ c == (a - (a & c)) - ((a & c) - c)   [12 ops]
 * Entspricht der klassischen linearen MBA a + c - 2*(a & c).
 */
static const uint8_t k_inner_xor_const[] = {
    S_LOAD, 0, S_LOAD, 0, S_LOAD, 1, S_AND, S_SUB,
    S_LOAD, 0, S_LOAD, 1, S_AND, S_LOAD, 1, S_SUB,
    S_SUB,
    S_RET
};

typedef struct InnerProg {
    const uint8_t *code;
    size_t len;
} InnerProg;

static const InnerProg k_inner_progs[INNER_PROG_COUNT] = {
    { k_inner_and,       sizeof(k_inner_and) },
    { k_inner_or,        sizeof(k_inner_or) },
    { k_inner_xor,       sizeof(k_inner_xor) },
    { k_inner_xor_const, sizeof(k_inner_xor_const) }
};

/*
 * Outer program 1: nested_vm_mix(x)
 * Semantik: rotl32(x ^ 0xA3C59AC3, 7) + 0x9E3779B9
 * args = { x, 0xA3C59AC3, 7, 0x9E3779B9 }
 */
static const OuterInsn k_outer_mix[] = {
    /* 0 */ { O_OP_LOAD_ARG,   0,                 0, 0, 0, 0, 0, 0 }, /* vR0 = x */
    /* 1 */ { O_OP_LOAD_ARG,   0,                 1, 1, 0, 0, 0, 0 }, /* vR1 = 0xA3C59AC3 */
    /* 2 */ { O_OP_CALL_INNER, INNER_MBA_XOR_CONST, 0, 0, 1, 0, 0, 0 }, /* vR0 = inner_xor_const(vR0, vR1) */
    /* 3 */ { O_OP_LOAD_ARG,   0,                 2, 2, 0, 0, 0, 0 }, /* vR2 = 7 */
    /* 4 */ { O_OP_ROTL32,     0,                 0, 0, 2, 0, 0, 0 }, /* vR0 = rotl32(vR0, vR2) */
    /* 5 */ { O_OP_LOAD_ARG,   0,                 3, 3, 0, 0, 0, 0 }, /* vR3 = 0x9E3779B9 */
    /* 6 */ { O_OP_ADD,        0,                 0, 0, 3, 0, 0, 0 }, /* vR0 = vR0 + vR3 */
    /* 7 */ { O_OP_RET,        0,                 0, 0, 0, 0, 0, 0 }  /* return vR0 */
};

/*
 * Outer program 2: nested_vm_bitwise(a, b, flag)
 * Semantik: flag==0 -> a&b, flag==1 -> a|b, sonst -> a^b
 * args = { a, b, flag, 0, 1 }
 */
static const OuterInsn k_outer_bitwise[] = {
    /*  0 */ { O_OP_LOAD_ARG,   0,             0, 0, 0, 0, 0, 0 }, /* vR0 = a */
    /*  1 */ { O_OP_LOAD_ARG,   0,             1, 1, 0, 0, 0, 0 }, /* vR1 = b */
    /*  2 */ { O_OP_LOAD_ARG,   0,             2, 2, 0, 0, 0, 0 }, /* vR2 = flag */
    /*  3 */ { O_OP_LOAD_ARG,   0,             3, 3, 0, 0, 0, 0 }, /* vR3 = 0 */
    /*  4 */ { O_OP_CMP_EQ,     0,             0, 2, 3, 0, 0, 0 }, /* zf = (flag == 0) */
    /*  5 */ { O_OP_JNZ,        8,             0, 0, 0, 0, 0, 0 }, /* if !zf goto 8 */
    /*  6 */ { O_OP_CALL_INNER, INNER_MBA_AND, 0, 0, 1, 0, 0, 0 }, /* vR0 = inner_and(a, b) */
    /*  7 */ { O_OP_RET,        0,             0, 0, 0, 0, 0, 0 }, /* return vR0 */
    /*  8 */ { O_OP_LOAD_ARG,   0,             3, 4, 0, 0, 0, 0 }, /* vR3 = 1 */
    /*  9 */ { O_OP_CMP_EQ,     0,             0, 2, 3, 0, 0, 0 }, /* zf = (flag == 1) */
    /* 10 */ { O_OP_JNZ,        13,            0, 0, 0, 0, 0, 0 }, /* if !zf goto 13 */
    /* 11 */ { O_OP_CALL_INNER, INNER_MBA_OR,  0, 0, 1, 0, 0, 0 }, /* vR0 = inner_or(a, b) */
    /* 12 */ { O_OP_RET,        0,             0, 0, 0, 0, 0, 0 }, /* return vR0 */
    /* 13 */ { O_OP_CALL_INNER, INNER_MBA_XOR, 0, 0, 1, 0, 0, 0 }, /* vR0 = inner_xor(a, b) */
    /* 14 */ { O_OP_RET,        0,             0, 0, 0, 0, 0, 0 }  /* return vR0 */
};

static NVM_NOINLINE int inner_stack_vm_exec(const uint8_t *code,
                                            size_t code_len,
                                            const uint32_t *args,
                                            size_t arg_count,
                                            uint32_t *out_val) {
    uint32_t stack[INNER_STACK_CAP] = {0};
    int32_t sp = 0;
    size_t vip = 0U;
    uint32_t steps = 0U;

    if (!code || code_len == 0U || !args || !out_val) {
        return -1;
    }

    while (vip < code_len && steps < INNER_MAX_STEPS) {
        uint8_t op = code[vip++];
        ++steps;
        switch (op) {
            case S_PUSH:
                if (vip + 4U > code_len || sp >= INNER_STACK_CAP) {
                    return -2;
                }
                stack[sp++] = read_u32_le(code + vip);
                vip += 4U;
                break;

            case S_LOAD:
                if (vip + 1U > code_len || sp >= INNER_STACK_CAP) {
                    return -2;
                }
                {
                    uint8_t idx = code[vip++];
                    if ((size_t)idx >= arg_count) {
                        return -3;
                    }
                    stack[sp++] = args[idx];
                }
                break;

            case S_AND:
                if (sp < 2) {
                    return -4;
                }
                {
                    uint32_t rhs = stack[--sp];
                    uint32_t lhs = stack[--sp];
                    stack[sp++] = lhs & rhs;
                }
                break;

            case S_OR:
                if (sp < 2) {
                    return -4;
                }
                {
                    uint32_t rhs = stack[--sp];
                    uint32_t lhs = stack[--sp];
                    stack[sp++] = lhs | rhs;
                }
                break;

            case S_NOT:
                if (sp < 1) {
                    return -4;
                }
                stack[sp - 1] = ~stack[sp - 1];
                break;

            case S_SUB:
                if (sp < 2) {
                    return -4;
                }
                {
                    uint32_t rhs = stack[--sp];
                    uint32_t lhs = stack[--sp];
                    stack[sp++] = lhs - rhs;
                }
                break;

            case S_XOR:
                if (sp < 2) {
                    return -4;
                }
                {
                    uint32_t rhs = stack[--sp];
                    uint32_t lhs = stack[--sp];
                    stack[sp++] = lhs ^ rhs;
                }
                break;

            case S_RET:
                if (sp < 1) {
                    return -4;
                }
                *out_val = stack[--sp];
                return 0;

            default:
                return -5;
        }
    }
    return -6;
}

static NVM_NOINLINE int outer_reg_vm_exec(const OuterInsn *code,
                                          size_t insn_count,
                                          const uint32_t *args,
                                          size_t arg_count,
                                          uint32_t *out_val) {
    uint32_t vr[OUTER_REG_COUNT] = {0};
    size_t pc = 0U;
    uint32_t zf = 0U;
    uint32_t steps = 0U;

    if (!code || insn_count == 0U || !args || !out_val) {
        return -1;
    }

    while (pc < insn_count && steps < OUTER_MAX_STEPS) {
        OuterInsn insn = code[pc++];
        ++steps;
        switch (insn.op) {
            case O_OP_LOAD_ARG:
                if (insn.dst >= OUTER_REG_COUNT || (size_t)insn.src1 >= arg_count) {
                    return -2;
                }
                vr[insn.dst] = args[insn.src1];
                break;

            case O_OP_CALL_INNER:
                if (insn.inner_id_or_target >= INNER_PROG_COUNT
                    || insn.dst >= OUTER_REG_COUNT
                    || insn.src1 >= OUTER_REG_COUNT
                    || insn.src2 >= OUTER_REG_COUNT) {
                    return -3;
                }
                {
                    uint32_t inner_args[2] = { vr[insn.src1], vr[insn.src2] };
                    uint32_t res = 0U;
                    const InnerProg *prog = &k_inner_progs[insn.inner_id_or_target];
                    int rc = inner_stack_vm_exec(prog->code, prog->len, inner_args, 2U, &res);
                    if (rc != 0) {
                        return rc;
                    }
                    vr[insn.dst] = res;
                }
                break;

            case O_OP_ROTL32:
                if (insn.dst >= OUTER_REG_COUNT
                    || insn.src1 >= OUTER_REG_COUNT
                    || insn.src2 >= OUTER_REG_COUNT) {
                    return -2;
                }
                vr[insn.dst] = nvm_rotl32(vr[insn.src1], vr[insn.src2]);
                break;

            case O_OP_ADD:
                if (insn.dst >= OUTER_REG_COUNT
                    || insn.src1 >= OUTER_REG_COUNT
                    || insn.src2 >= OUTER_REG_COUNT) {
                    return -2;
                }
                vr[insn.dst] = vr[insn.src1] + vr[insn.src2];
                break;

            case O_OP_CMP_EQ:
                if (insn.src1 >= OUTER_REG_COUNT || insn.src2 >= OUTER_REG_COUNT) {
                    return -2;
                }
                zf = (vr[insn.src1] == vr[insn.src2]) ? 1U : 0U;
                break;

            case O_OP_JNZ:
                if ((size_t)insn.inner_id_or_target >= insn_count) {
                    return -4;
                }
                if (zf == 0U) {
                    pc = (size_t)insn.inner_id_or_target;
                }
                break;

            case O_OP_RET:
                if (insn.src1 >= OUTER_REG_COUNT) {
                    return -2;
                }
                *out_val = vr[insn.src1];
                return 0;

            default:
                return -5;
        }
    }
    return -6;
}

NVM_EXPORT NVM_NOINLINE uint32_t nested_vm_mix(uint32_t x) {
    uint32_t args[4] = { x, 0xA3C59AC3U, 7U, 0x9E3779B9U };
    uint32_t out = 0U;
    int rc = outer_reg_vm_exec(k_outer_mix,
                               sizeof(k_outer_mix) / sizeof(k_outer_mix[0]),
                               args, 4U, &out);
    return (rc == 0) ? out : 0U;
}

NVM_EXPORT NVM_NOINLINE uint32_t nested_vm_bitwise(uint32_t a, uint32_t b, uint32_t flag) {
    uint32_t args[5] = { a, b, flag, 0U, 1U };
    uint32_t out = 0U;
    int rc = outer_reg_vm_exec(k_outer_bitwise,
                               sizeof(k_outer_bitwise) / sizeof(k_outer_bitwise[0]),
                               args, 5U, &out);
    return (rc == 0) ? out : 0U;
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
#endif
