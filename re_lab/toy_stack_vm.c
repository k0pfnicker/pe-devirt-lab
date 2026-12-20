#include "toy_stack_vm.h"

#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

/* Little-Endian-Bytecode-Helfer */
#define LE32(v) \
    (uint8_t)((uint32_t)(v) & 0xFFu), \
    (uint8_t)(((uint32_t)(v) >> 8) & 0xFFu), \
    (uint8_t)(((uint32_t)(v) >> 16) & 0xFFu), \
    (uint8_t)(((uint32_t)(v) >> 24) & 0xFFu)

#define E_PUSH(v)      OP_PUSH, LE32(v)
#define E_LOAD_ARG(i)  OP_LOAD_ARG, (uint8_t)(i)
#define E_LOAD_REG(r)  OP_LOAD_REG, (uint8_t)(r)
#define E_STORE_REG(r) OP_STORE_REG, (uint8_t)(r)
#define E_JZ(addr)     OP_JZ, LE32(addr)
#define E_JMP(addr)    OP_JMP, LE32(addr)

/* Globaler optionaler Trace-Hook (single-threaded Forschungstarget) */
static VmTraceCallback g_trace_cb = NULL;
static void           *g_trace_ctx = NULL;

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint32_t rotl32(uint32_t x, uint32_t s) {
    uint32_t n = s & 31u;
    if (n == 0u) {
        return x;
    }
    return (x << n) | (x >> (32u - n));
}

VM_EXPORT_API const char *vm_opcode_name(uint8_t op) {
    switch (op) {
        case OP_PUSH:      return "OP_PUSH";
        case OP_LOAD_ARG:  return "OP_LOAD_ARG";
        case OP_LOAD_REG:  return "OP_LOAD_REG";
        case OP_STORE_REG: return "OP_STORE_REG";
        case OP_DUP:       return "OP_DUP";
        case OP_POP:       return "OP_POP";
        case OP_NOP:       return "OP_NOP";
        case OP_ADD:       return "OP_ADD";
        case OP_SUB:       return "OP_SUB";
        case OP_XOR:       return "OP_XOR";
        case OP_AND:       return "OP_AND";
        case OP_OR:        return "OP_OR";
        case OP_NOT:       return "OP_NOT";
        case OP_ROTL32:    return "OP_ROTL32";
        case OP_MUL:       return "OP_MUL";
        case OP_CMP:       return "OP_CMP";
        case OP_JZ:        return "OP_JZ";
        case OP_JMP:       return "OP_JMP";
        case OP_RET:       return "OP_RET";
        default:           return "OP_INVALID";
    }
}

VM_EXPORT_API uint8_t vm_opcode_len(uint8_t op) {
    switch (op) {
        case OP_PUSH:
        case OP_JZ:
        case OP_JMP:
            return 5;
        case OP_LOAD_ARG:
        case OP_LOAD_REG:
        case OP_STORE_REG:
            return 2;
        case OP_DUP:
        case OP_POP:
        case OP_NOP:
        case OP_ADD:
        case OP_SUB:
        case OP_XOR:
        case OP_AND:
        case OP_OR:
        case OP_NOT:
        case OP_ROTL32:
        case OP_MUL:
        case OP_CMP:
        case OP_RET:
            return 1;
        default:
            return 0;
    }
}

/*
 * Bytecode 1: vm_pure_mix(uint32_t x)
 * Semantik (mod 2^32):
 *   t = x ^ 0xA3C59AC3u;
 *   t = rotl32(t, 7u);
 *   return t + 0x9E3779B9u;
 *
 * Eingesetzte MBA-Identitaeten & Rauschen:
 *   - Dead-Store r6 = ((x ^ 0x5A5A5A5Au) * 3u) + 1u (nie gelesen)
 *   - Junk-Push/Pop (0xDEADBEEFu) und OP_NOP
 *   - MBA-XOR:    x ^ c == (x + c) - 2 * (x & c)
 *   - Opaque Zero: z = (t + ~t) + 1 == 0  -> Shift = z + 7 == 7
 *   - MBA-ADD:    u + k == 2 * (u | k) - (u ^ k)
 *   - Dead-Store r7 = (res * 0x1337u) (nie gelesen)
 *   - Junk-Push/Pop (0xCAFEBABEu)
 */
static const uint8_t k_bytecode_pure_mix[] = {
    /* 0x0000: r0 = arg0 (x) */
    E_LOAD_ARG(0),
    E_STORE_REG(0),

    /* 0x0004: Dead-Store r6 = ((r0 ^ 0x5A5A5A5Au) * 3u) + 1u */
    E_LOAD_REG(0),
    E_PUSH(0x5A5A5A5Au),
    OP_XOR,
    E_PUSH(3u),
    OP_MUL,
    E_PUSH(1u),
    OP_ADD,
    E_STORE_REG(6),

    /* 0x001A: Junk NOP + PUSH/POP */
    OP_NOP,
    E_PUSH(0xDEADBEEFu),
    OP_POP,

    /* 0x0021: MBA-XOR: r1 = (r0 + C1) - 2 * (r0 & C1), C1 = 0xA3C59AC3u */
    E_LOAD_REG(0),
    E_PUSH(0xA3C59AC3u),
    OP_ADD,
    E_LOAD_REG(0),
    E_PUSH(0xA3C59AC3u),
    OP_AND,
    E_PUSH(2u),
    OP_MUL,
    OP_SUB,
    E_STORE_REG(1),

    /* 0x003A: Opaque Zero z = (r1 + ~r1) + 1; r2 = rotl32(r1, z + 7) */
    E_LOAD_REG(1),
    E_LOAD_REG(1),
    E_LOAD_REG(1),
    OP_NOT,
    OP_ADD,
    E_PUSH(1u),
    OP_ADD,
    E_PUSH(7u),
    OP_ADD,
    OP_ROTL32,
    E_STORE_REG(2),

    /* 0x0051: MBA-ADD: r3 = 2 * (r2 | C2) - (r2 ^ C2), C2 = 0x9E3779B9u */
    E_LOAD_REG(2),
    E_PUSH(0x9E3779B9u),
    OP_OR,
    E_PUSH(2u),
    OP_MUL,
    E_LOAD_REG(2),
    E_PUSH(0x9E3779B9u),
    OP_XOR,
    OP_SUB,
    E_STORE_REG(3),

    /* 0x006A: Dead-Store r7 = r3 * 0x1337u + Junk PUSH/POP */
    E_LOAD_REG(3),
    E_PUSH(0x1337u),
    OP_MUL,
    E_STORE_REG(7),
    E_PUSH(0xCAFEBABEu),
    OP_POP,

    /* 0x007A: return r3 */
    E_LOAD_REG(3),
    OP_NOP,
    OP_RET
};

/*
 * Bytecode 2: vm_bitwise_func(uint32_t a, uint32_t b, uint32_t flag)
 * Semantik (wie hackyboiz-Beispiel):
 *   if (flag == 0u)      return a & b;
 *   else if (flag == 1u) return a | b;
 *   else                 return a ^ b;
 *
 * Sprungziele (exakt geprueft durch toy_vm_trace):
 *   L_CHECK_F1 = 0x0026
 *   L_XOR      = 0x0039
 *   L_AND      = 0x0061
 *   L_OR       = 0x0088
 *   L_END      = 0x00AA
 *
 * Eingesetzte MBA-Identitaeten (jeweils OHNE den Ziel-Opcode im Kern!):
 *   - flag == 0 (L_AND): a & b == (~a | b) - (~a)
 *                        + Dead-Store r6 = ~(~a | ~b) * 3u (De Morgan)
 *   - flag == 1 (L_OR):  a | b == ((a & ~b) + b) + (a & ~a)
 *                        + Dead-Store r6 = ~(~a & ~b) (De Morgan)
 *   - else      (L_XOR): a ^ b == (a | b) - ~(~a | ~b)
 *                        + Dead-Store r6 = (a + b) * 0x1337u
 */
enum {
    BW_LBL_CHECK_F1 = 0x0026u,
    BW_LBL_XOR      = 0x0039u,
    BW_LBL_AND      = 0x0061u,
    BW_LBL_OR       = 0x0088u,
    BW_LBL_END      = 0x00AAu
};

static const uint8_t k_bytecode_bitwise[] = {
    /* 0x0000: Argumente in r0=a, r1=b, r2=flag */
    E_LOAD_ARG(0),
    E_STORE_REG(0),
    E_LOAD_ARG(1),
    E_STORE_REG(1),
    E_LOAD_ARG(2),
    E_STORE_REG(2),

    /* 0x000C: Dead-Store r7 = (r0 + r1) ^ 0x12345678u */
    E_LOAD_REG(0),
    E_LOAD_REG(1),
    OP_ADD,
    E_PUSH(0x12345678u),
    OP_XOR,
    E_STORE_REG(7),

    /* 0x0019: if (flag == 0) goto L_AND */
    E_LOAD_REG(2),
    E_PUSH(0u),
    OP_CMP,
    E_JZ(BW_LBL_AND),

    /* 0x0026 (BW_LBL_CHECK_F1): if (flag == 1) goto L_OR */
    E_LOAD_REG(2),
    E_PUSH(1u),
    OP_CMP,
    E_JZ(BW_LBL_OR),

    /* 0x0033: else goto L_XOR (expliziter JMP fuer klares CFG-Profil) */
    OP_NOP,
    E_JMP(BW_LBL_XOR),

    /* 0x0039 (BW_LBL_XOR): r3 = (a | b) - ~(~a | ~b); Dead-Store r6 */
    E_LOAD_REG(0),
    E_LOAD_REG(1),
    OP_OR,
    E_LOAD_REG(0),
    OP_NOT,
    E_LOAD_REG(1),
    OP_NOT,
    OP_OR,
    OP_NOT,
    OP_SUB,
    E_STORE_REG(3),

    E_LOAD_REG(0),
    E_LOAD_REG(1),
    OP_ADD,
    E_PUSH(0x1337u),
    OP_MUL,
    E_STORE_REG(6),

    E_PUSH(0x0BADF00Du),
    OP_POP,
    E_JMP(BW_LBL_END),

    /* 0x0061 (BW_LBL_AND): r3 = (~a | b) - (~a); Dead-Store r6 = ~(~a | ~b) * 3 */
    E_LOAD_REG(0),
    OP_NOT,
    E_LOAD_REG(1),
    OP_OR,
    E_LOAD_REG(0),
    OP_NOT,
    OP_SUB,
    E_STORE_REG(3),

    E_LOAD_REG(0),
    OP_NOT,
    E_LOAD_REG(1),
    OP_NOT,
    OP_OR,
    OP_NOT,
    E_PUSH(3u),
    OP_MUL,
    E_STORE_REG(6),

    E_PUSH(0x11223344u),
    OP_POP,
    E_JMP(BW_LBL_END),

    /* 0x0088 (BW_LBL_OR): r3 = ((a & ~b) + b) + (a & ~a); Dead-Store r6 = ~(~a & ~b) */
    E_LOAD_REG(0),
    E_LOAD_REG(1),
    OP_NOT,
    OP_AND,
    E_LOAD_REG(1),
    OP_ADD,
    E_LOAD_REG(0),
    E_LOAD_REG(0),
    OP_NOT,
    OP_AND,
    OP_ADD,
    E_STORE_REG(3),

    E_LOAD_REG(0),
    OP_NOT,
    E_LOAD_REG(1),
    OP_NOT,
    OP_AND,
    OP_NOT,
    E_STORE_REG(6),

    OP_NOP,
    E_JMP(BW_LBL_END),

    /* 0x00AA (BW_LBL_END): return r3 */
    E_LOAD_REG(3),
    OP_DUP,
    OP_POP,
    OP_RET
};

/* Compile-Time-Pruefung der Sprungziel-Marken in k_bytecode_bitwise */
_Static_assert(sizeof(k_bytecode_bitwise) == 0x00AFu, "k_bytecode_bitwise size mismatch");
_Static_assert(sizeof(k_bytecode_pure_mix) == 0x007Eu, "k_bytecode_pure_mix size mismatch");

VM_EXPORT_API VM_NOINLINE void vm_set_trace_hook(VmTraceCallback cb, void *ctx) {
    g_trace_cb = cb;
    g_trace_ctx = ctx;
}

VM_EXPORT_API const uint8_t *vm_get_pure_mix_bytecode(size_t *out_len) {
    if (out_len) {
        *out_len = sizeof(k_bytecode_pure_mix);
    }
    return k_bytecode_pure_mix;
}

VM_EXPORT_API const uint8_t *vm_get_bitwise_bytecode(size_t *out_len) {
    if (out_len) {
        *out_len = sizeof(k_bytecode_bitwise);
    }
    return k_bytecode_bitwise;
}

VM_EXPORT_API VM_NOINLINE int vm_exec(const uint8_t *code,
                                      size_t code_len,
                                      const uint32_t *args,
                                      size_t argc,
                                      VmTraceCallback cb,
                                      void *ctx,
                                      uint32_t *out_result) {
    uint32_t stack[TOY_VM_STACK_CAP];
    uint32_t regs[TOY_VM_REG_COUNT];
    int32_t  sp = 0;
    uint32_t vip = 0;
    uint32_t zf = 0;
    uint32_t step = 0;

    if (!code || !out_result || (argc > 0 && !args) || argc > TOY_VM_MAX_ARGS) {
        return VM_ERR_NULL;
    }

    memset(stack, 0, sizeof(stack));
    memset(regs, 0, sizeof(regs));

    for (;;) {
        VmTraceEvent ev;
        uint8_t op;
        uint8_t ilen;
        uint32_t next_vip;
        int halted = 0;

        if (step >= TOY_VM_MAX_STEPS) {
            return VM_ERR_STEP_LIMIT;
        }
        if ((size_t)vip >= code_len) {
            return VM_ERR_OOB_VIP;
        }

        op = code[vip];
        ilen = vm_opcode_len(op);
        if (ilen == 0) {
            return VM_ERR_BAD_OPCODE;
        }
        if ((size_t)vip + ilen > code_len) {
            return VM_ERR_OOB_VIP;
        }

        next_vip = vip + ilen;

        if (cb) {
            memset(&ev, 0, sizeof(ev));
            ev.vip = vip;
            ev.opcode = op;
            ev.step = step;
            memcpy(ev.regs_before, regs, sizeof(regs));
            ev.sp_before = sp;
            ev.tos_before = (sp > 0) ? stack[sp - 1] : 0u;
            ev.zf_before = zf;
            ev.insn_len = ilen;
            memcpy(ev.insn_bytes, code + vip, ilen);
            ev.fallthrough = next_vip;
        }

        switch (op) {
            case OP_PUSH: {
                uint32_t imm = read_le32(code + vip + 1);
                if (sp >= TOY_VM_STACK_CAP) return VM_ERR_STACK_OVF;
                stack[sp++] = imm;
                if (cb) { ev.has_imm = 1; ev.imm = imm; ev.result = imm; }
                break;
            }
            case OP_LOAD_ARG: {
                uint8_t idx = code[vip + 1];
                uint32_t val;
                if (idx >= argc) return VM_ERR_BAD_INDEX;
                if (sp >= TOY_VM_STACK_CAP) return VM_ERR_STACK_OVF;
                val = args[idx];
                stack[sp++] = val;
                if (cb) { ev.has_imm = 1; ev.imm = idx; ev.result = val; }
                break;
            }
            case OP_LOAD_REG: {
                uint8_t r = code[vip + 1];
                uint32_t val;
                if (r >= TOY_VM_REG_COUNT) return VM_ERR_BAD_INDEX;
                if (sp >= TOY_VM_STACK_CAP) return VM_ERR_STACK_OVF;
                val = regs[r];
                stack[sp++] = val;
                if (cb) { ev.has_imm = 1; ev.imm = r; ev.result = val; }
                break;
            }
            case OP_STORE_REG: {
                uint8_t r = code[vip + 1];
                uint32_t val;
                if (r >= TOY_VM_REG_COUNT) return VM_ERR_BAD_INDEX;
                if (sp < 1) return VM_ERR_STACK_UNDF;
                val = stack[--sp];
                regs[r] = val;
                if (cb) { ev.has_imm = 1; ev.imm = r; ev.result = val; }
                break;
            }
            case OP_DUP: {
                uint32_t val;
                if (sp < 1) return VM_ERR_STACK_UNDF;
                if (sp >= TOY_VM_STACK_CAP) return VM_ERR_STACK_OVF;
                val = stack[sp - 1];
                stack[sp++] = val;
                if (cb) { ev.result = val; }
                break;
            }
            case OP_POP: {
                uint32_t val;
                if (sp < 1) return VM_ERR_STACK_UNDF;
                val = stack[--sp];
                if (cb) { ev.result = val; }
                break;
            }
            case OP_NOP:
                break;

            case OP_ADD:
            case OP_SUB:
            case OP_XOR:
            case OP_AND:
            case OP_OR:
            case OP_ROTL32:
            case OP_MUL: {
                uint32_t rhs, lhs, res = 0;
                if (sp < 2) return VM_ERR_STACK_UNDF;
                rhs = stack[--sp];
                lhs = stack[--sp];
                switch (op) {
                    case OP_ADD:    res = lhs + rhs; break;
                    case OP_SUB:    res = lhs - rhs; break;
                    case OP_XOR:    res = lhs ^ rhs; break;
                    case OP_AND:    res = lhs & rhs; break;
                    case OP_OR:     res = lhs | rhs; break;
                    case OP_ROTL32: res = rotl32(lhs, rhs); break;
                    case OP_MUL:    res = lhs * rhs; break;
                    default: break;
                }
                stack[sp++] = res;
                if (cb) {
                    ev.has_binop = 1;
                    ev.lhs = lhs;
                    ev.rhs = rhs;
                    ev.result = res;
                }
                break;
            }
            case OP_NOT: {
                uint32_t val, res;
                if (sp < 1) return VM_ERR_STACK_UNDF;
                val = stack[--sp];
                res = ~val;
                stack[sp++] = res;
                if (cb) {
                    ev.has_unary = 1;
                    ev.lhs = val;
                    ev.result = res;
                }
                break;
            }
            case OP_CMP: {
                uint32_t rhs, lhs;
                if (sp < 2) return VM_ERR_STACK_UNDF;
                rhs = stack[--sp];
                lhs = stack[--sp];
                zf = (lhs == rhs) ? 1u : 0u;
                if (cb) {
                    ev.is_branch = 1;
                    ev.has_binop = 1;
                    ev.lhs = lhs;
                    ev.rhs = rhs;
                    if ((size_t)next_vip + 5u <= code_len && code[next_vip] == OP_JZ) {
                        ev.has_vbraddr = 1;
                        ev.vbraddr = read_le32(code + next_vip + 1);
                    }
                }
                break;
            }
            case OP_JZ: {
                uint32_t target = read_le32(code + vip + 1);
                int taken = (zf != 0u) ? 1 : 0;
                if ((size_t)target >= code_len) return VM_ERR_OOB_VIP;
                if (taken) {
                    next_vip = target;
                }
                if (cb) {
                    ev.is_branch = 1;
                    ev.has_imm = 1;
                    ev.imm = target;
                    ev.taken = taken;
                    ev.has_vbraddr = 1;
                    ev.vbraddr = target;
                }
                break;
            }
            case OP_JMP: {
                uint32_t target = read_le32(code + vip + 1);
                if ((size_t)target >= code_len) return VM_ERR_OOB_VIP;
                next_vip = target;
                if (cb) {
                    ev.is_branch = 1;
                    ev.has_imm = 1;
                    ev.imm = target;
                    ev.taken = 1;
                    ev.has_vbraddr = 1;
                    ev.vbraddr = target;
                }
                break;
            }
            case OP_RET: {
                uint32_t val;
                if (sp < 1) return VM_ERR_STACK_UNDF;
                val = stack[--sp];
                *out_result = val;
                halted = 1;
                if (cb) {
                    ev.result = val;
                    ev.halted = 1;
                }
                break;
            }
            default:
                return VM_ERR_BAD_OPCODE;
        }

        if (cb) {
            ev.sp = sp;
            ev.tos = (sp > 0) ? stack[sp - 1] : 0u;
            ev.zf_after = zf;
            ev.next_vip = halted ? vip : next_vip;
            cb(&ev, ctx);
        }

        if (halted) {
            return VM_OK;
        }
        vip = next_vip;
        step++;
    }
}

VM_EXPORT_API VM_NOINLINE uint32_t vm_pure_mix(uint32_t x) {
    uint32_t args[1];
    uint32_t out = 0;
    args[0] = x;
    if (vm_exec(k_bytecode_pure_mix, sizeof(k_bytecode_pure_mix),
                args, 1, g_trace_cb, g_trace_ctx, &out) != VM_OK) {
        return 0u;
    }
    return out;
}

VM_EXPORT_API VM_NOINLINE uint32_t vm_bitwise_func(uint32_t a, uint32_t b, uint32_t flag) {
    uint32_t args[3];
    uint32_t out = 0;
    args[0] = a;
    args[1] = b;
    args[2] = flag;
    if (vm_exec(k_bytecode_bitwise, sizeof(k_bytecode_bitwise),
                args, 3, g_trace_cb, g_trace_ctx, &out) != VM_OK) {
        return 0u;
    }
    return out;
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
#endif
