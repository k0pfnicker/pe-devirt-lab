#include "toy_reg_vm.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

#define RVM_INSN(op, dst, src1, src2) \
    (((uint32_t)(op)) | ((uint32_t)(dst) << 8) | ((uint32_t)(src1) << 16) | ((uint32_t)(src2) << 24))

static inline uint32_t rvm_rotl32(uint32_t x, uint32_t r) {
    r &= 31U;
    return r ? ((x << r) | (x >> (32U - r))) : x;
}

/*
 * Semantik exakt identisch zu toy_stack_vm.dll:vm_pure_mix(x):
 *   rotl32(x ^ 0xA3C59AC3, 7) + 0x9E3779B9
 * mit denselben MBA-Identitaeten:
 *   x ^ c   == (x + c) - 2*(x & c)
 *   x + ~x + 1 == 0 (opake Null vor Shift-Betrag 7)
 *   t + k   == 2*(t | k) - (t ^ k)
 */
static const uint32_t k_reg_pure_mix_code[] = {
    /*  0..1  */ RVM_INSN(REG_OP_LOAD_IMM, 4, 0, 0), 0xA3C59AC3U,
    /*  2..3  */ RVM_INSN(REG_OP_LOAD_IMM, 5, 0, 0), 0x9E3779B9U,
    /*  4..5  */ RVM_INSN(REG_OP_LOAD_IMM, 6, 0, 0), 2U,
    /*  6..7  */ RVM_INSN(REG_OP_LOAD_IMM, 7, 0, 0), 7U,
    /*  8     */ RVM_INSN(REG_OP_ADD,      1, 0, 4), /* r1 = x + c1 */
    /*  9     */ RVM_INSN(REG_OP_AND,      2, 0, 4), /* r2 = x & c1 */
    /* 10     */ RVM_INSN(REG_OP_MUL,      2, 2, 6), /* r2 = 2 * (x & c1) */
    /* 11     */ RVM_INSN(REG_OP_SUB,      1, 1, 2), /* r1 = x ^ c1 */
    /* 12     */ RVM_INSN(REG_OP_NOT,      2, 1, 0), /* r2 = ~r1 */
    /* 13     */ RVM_INSN(REG_OP_ADD,      2, 1, 2), /* r2 = 0xFFFFFFFF */
    /* 14..15 */ RVM_INSN(REG_OP_LOAD_IMM, 3, 0, 0), 1U,
    /* 16     */ RVM_INSN(REG_OP_ADD,      2, 2, 3), /* r2 = 0 (opake Null) */
    /* 17     */ RVM_INSN(REG_OP_ADD,      2, 2, 7), /* r2 = 7 */
    /* 18     */ RVM_INSN(REG_OP_ROTL32,   1, 1, 2), /* r1 = rotl32(r1, 7) */
    /* 19     */ RVM_INSN(REG_OP_OR,       2, 1, 5), /* r2 = r1 | c2 */
    /* 20     */ RVM_INSN(REG_OP_MUL,      2, 2, 6), /* r2 = 2 * (r1 | c2) */
    /* 21     */ RVM_INSN(REG_OP_XOR,      3, 1, 5), /* r3 = r1 ^ c2 */
    /* 22     */ RVM_INSN(REG_OP_SUB,      1, 2, 3), /* r1 = r1 + c2 */
    /* 23     */ RVM_INSN(REG_OP_RET,      0, 1, 0)
};

/*
 * Semantik exakt identisch zu toy_stack_vm.dll:vm_bitwise_func(a, b, flag):
 *   flag == 0: (~a | b) - (~a)   == a & b
 *   flag == 1: (a & ~b) + b      == a | b
 *   else:      (a | b) - (a & b) == a ^ b
 * Eingaben: r0=a, r1=b, r2=flag
 */
static const uint32_t k_reg_bitwise_code[] = {
    /*  0..1  */ RVM_INSN(REG_OP_LOAD_IMM, 3, 0, 0), 0U,
    /*  2     */ RVM_INSN(REG_OP_CMP_EQ,   0, 2, 3), /* zf = (flag == 0) */
    /*  3     */ RVM_INSN(REG_OP_JNZ,      8, 0, 0), /* -> word 8 */
    /*  4     */ RVM_INSN(REG_OP_NOT,      4, 0, 0), /* r4 = ~a */
    /*  5     */ RVM_INSN(REG_OP_OR,       5, 4, 1), /* r5 = ~a | b */
    /*  6     */ RVM_INSN(REG_OP_SUB,      6, 5, 4), /* r6 = a & b */
    /*  7     */ RVM_INSN(REG_OP_RET,      0, 6, 0),
    /*  8..9  */ RVM_INSN(REG_OP_LOAD_IMM, 3, 0, 0), 1U,
    /* 10     */ RVM_INSN(REG_OP_CMP_EQ,   0, 2, 3), /* zf = (flag == 1) */
    /* 11     */ RVM_INSN(REG_OP_JNZ,     16, 0, 0), /* -> word 16 */
    /* 12     */ RVM_INSN(REG_OP_NOT,      4, 1, 0), /* r4 = ~b */
    /* 13     */ RVM_INSN(REG_OP_AND,      5, 0, 4), /* r5 = a & ~b */
    /* 14     */ RVM_INSN(REG_OP_ADD,      6, 5, 1), /* r6 = a | b */
    /* 15     */ RVM_INSN(REG_OP_RET,      0, 6, 0),
    /* 16     */ RVM_INSN(REG_OP_OR,       4, 0, 1), /* r4 = a | b */
    /* 17     */ RVM_INSN(REG_OP_AND,      5, 0, 1), /* r5 = a & b */
    /* 18     */ RVM_INSN(REG_OP_SUB,      6, 4, 5), /* r6 = a ^ b */
    /* 19     */ RVM_INSN(REG_OP_RET,      0, 6, 0)
};

RVM_EXPORT_API RVM_NOINLINE int reg_vm_exec(const uint32_t *code,
                                            size_t word_count,
                                            const uint32_t *init_regs,
                                            size_t init_count,
                                            RegVmTraceCallback cb,
                                            void *ctx,
                                            uint32_t *out_result,
                                            uint32_t *out_vops) {
    uint32_t r[REG_VM_REG_COUNT] = {0};
    uint32_t pc = 0U;
    uint32_t zf = 0U;
    uint32_t steps = 0U;

    if (!code || word_count == 0U || !out_result) {
        return REG_VM_ERR_NULL;
    }
    if (init_regs) {
        size_t n = (init_count < REG_VM_REG_COUNT) ? init_count : REG_VM_REG_COUNT;
        for (size_t i = 0U; i < n; ++i) {
            r[i] = init_regs[i];
        }
    }

    while (steps < REG_VM_MAX_STEPS) {
        if (pc >= word_count) {
            return REG_VM_ERR_OOB_PC;
        }
        uint32_t cur_pc = pc;
        uint32_t insn = code[pc++];
        uint8_t op   = (uint8_t)(insn & 0xFFU);
        uint8_t dst  = (uint8_t)((insn >> 8) & 0xFFU);
        uint8_t src1 = (uint8_t)((insn >> 16) & 0xFFU);
        uint8_t src2 = (uint8_t)((insn >> 24) & 0xFFU);
        uint32_t res = 0U;
        int is_branch = 0;

        switch (op) {
            case REG_OP_LOAD_IMM:
                if (dst >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                if (pc >= word_count) {
                    return REG_VM_ERR_OOB_PC;
                }
                r[dst] = code[pc++];
                res = r[dst];
                break;

            case REG_OP_MOV:
                if (dst >= REG_VM_REG_COUNT || src1 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                r[dst] = r[src1];
                res = r[dst];
                break;

            case REG_OP_ADD:
                if (dst >= REG_VM_REG_COUNT || src1 >= REG_VM_REG_COUNT || src2 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                r[dst] = r[src1] + r[src2];
                res = r[dst];
                break;

            case REG_OP_SUB:
                if (dst >= REG_VM_REG_COUNT || src1 >= REG_VM_REG_COUNT || src2 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                r[dst] = r[src1] - r[src2];
                res = r[dst];
                break;

            case REG_OP_XOR:
                if (dst >= REG_VM_REG_COUNT || src1 >= REG_VM_REG_COUNT || src2 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                r[dst] = r[src1] ^ r[src2];
                res = r[dst];
                break;

            case REG_OP_AND:
                if (dst >= REG_VM_REG_COUNT || src1 >= REG_VM_REG_COUNT || src2 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                r[dst] = r[src1] & r[src2];
                res = r[dst];
                break;

            case REG_OP_OR:
                if (dst >= REG_VM_REG_COUNT || src1 >= REG_VM_REG_COUNT || src2 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                r[dst] = r[src1] | r[src2];
                res = r[dst];
                break;

            case REG_OP_NOT:
                if (dst >= REG_VM_REG_COUNT || src1 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                r[dst] = ~r[src1];
                res = r[dst];
                break;

            case REG_OP_ROTL32:
                if (dst >= REG_VM_REG_COUNT || src1 >= REG_VM_REG_COUNT || src2 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                r[dst] = rvm_rotl32(r[src1], r[src2]);
                res = r[dst];
                break;

            case REG_OP_MUL:
                if (dst >= REG_VM_REG_COUNT || src1 >= REG_VM_REG_COUNT || src2 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                r[dst] = r[src1] * r[src2];
                res = r[dst];
                break;

            case REG_OP_CMP_EQ:
                if (src1 >= REG_VM_REG_COUNT || src2 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                zf = (r[src1] == r[src2]) ? 1U : 0U;
                res = zf;
                is_branch = 1;
                break;

            case REG_OP_JNZ:
                is_branch = 1;
                if (!zf) {
                    if (dst >= word_count) {
                        return REG_VM_ERR_OOB_PC;
                    }
                    pc = (uint32_t)dst;
                }
                res = pc;
                break;

            case REG_OP_JMP:
                is_branch = 1;
                if (dst >= word_count) {
                    return REG_VM_ERR_OOB_PC;
                }
                pc = (uint32_t)dst;
                res = pc;
                break;

            case REG_OP_RET:
                if (src1 >= REG_VM_REG_COUNT) {
                    return REG_VM_ERR_BAD_REG;
                }
                *out_result = r[src1];
                ++steps;
                if (cb) {
                    RegVmTraceEvent ev = {cur_pc, op, dst, src1, src2, steps - 1U, r[src1], 0, zf};
                    cb(&ev, ctx);
                }
                if (out_vops) {
                    *out_vops = steps;
                }
                return REG_VM_OK;

            default:
                return REG_VM_ERR_BAD_OPCODE;
        }

        if (cb) {
            RegVmTraceEvent ev = {cur_pc, op, dst, src1, src2, steps, res, is_branch, zf};
            cb(&ev, ctx);
        }
        ++steps;
    }

    return REG_VM_ERR_STEP_LIMIT;
}

RVM_EXPORT_API RVM_NOINLINE uint32_t reg_vm_pure_mix(uint32_t x) {
    uint32_t init[1] = {x};
    uint32_t res = 0U;
    int rc = reg_vm_exec(
        k_reg_pure_mix_code,
        sizeof(k_reg_pure_mix_code) / sizeof(k_reg_pure_mix_code[0]),
        init, 1U, NULL, NULL, &res, NULL
    );
    return (rc == REG_VM_OK) ? res : 0U;
}

RVM_EXPORT_API RVM_NOINLINE uint32_t reg_vm_bitwise_func(uint32_t a, uint32_t b, uint32_t flag) {
    uint32_t init[3] = {a, b, flag};
    uint32_t res = 0U;
    int rc = reg_vm_exec(
        k_reg_bitwise_code,
        sizeof(k_reg_bitwise_code) / sizeof(k_reg_bitwise_code[0]),
        init, 3U, NULL, NULL, &res, NULL
    );
    return (rc == REG_VM_OK) ? res : 0U;
}

RVM_EXPORT_API const char *reg_vm_opcode_name(uint8_t op) {
    switch (op) {
        case REG_OP_LOAD_IMM: return "REG_OP_LOAD_IMM";
        case REG_OP_MOV:      return "REG_OP_MOV";
        case REG_OP_ADD:      return "REG_OP_ADD";
        case REG_OP_SUB:      return "REG_OP_SUB";
        case REG_OP_XOR:      return "REG_OP_XOR";
        case REG_OP_AND:      return "REG_OP_AND";
        case REG_OP_OR:       return "REG_OP_OR";
        case REG_OP_NOT:      return "REG_OP_NOT";
        case REG_OP_ROTL32:   return "REG_OP_ROTL32";
        case REG_OP_MUL:      return "REG_OP_MUL";
        case REG_OP_CMP_EQ:   return "REG_OP_CMP_EQ";
        case REG_OP_JNZ:      return "REG_OP_JNZ";
        case REG_OP_JMP:      return "REG_OP_JMP";
        case REG_OP_RET:      return "REG_OP_RET";
        default:              return "REG_OP_UNKNOWN";
    }
}

RVM_EXPORT_API const uint32_t *reg_vm_get_pure_mix_code(size_t *out_words) {
    if (out_words) {
        *out_words = sizeof(k_reg_pure_mix_code) / sizeof(k_reg_pure_mix_code[0]);
    }
    return k_reg_pure_mix_code;
}

RVM_EXPORT_API const uint32_t *reg_vm_get_bitwise_code(size_t *out_words) {
    if (out_words) {
        *out_words = sizeof(k_reg_bitwise_code) / sizeof(k_reg_bitwise_code[0]);
    }
    return k_reg_bitwise_code;
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
#endif
