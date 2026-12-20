#ifndef TOY_STACK_VM_H
#define TOY_STACK_VM_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define VM_EXPORT_API __declspec(dllexport)
#else
#define VM_EXPORT_API __attribute__((visibility("default")))
#endif

#if defined(__GNUC__) || defined(__clang__)
#define VM_NOINLINE __attribute__((noinline))
#else
#define VM_NOINLINE
#endif

#define TOY_VM_STACK_CAP 64
#define TOY_VM_REG_COUNT 8
#define TOY_VM_MAX_ARGS  4
#define TOY_VM_MAX_STEPS 4096

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    /* Stack-, Register- und Struktur-Opcodes */
    OP_PUSH      = 0x01, /* [imm32]  push imm32 */
    OP_LOAD_ARG  = 0x02, /* [idx8]   push args[idx8] */
    OP_LOAD_REG  = 0x03, /* [reg8]   push regs[reg8] */
    OP_STORE_REG = 0x04, /* [reg8]   regs[reg8] = pop() */
    OP_DUP       = 0x05, /* []       push tos */
    OP_POP       = 0x06, /* []       discard tos */
    OP_NOP       = 0x07, /* []       no-op */

    /* Arithmetik & Bitoperationen (mod 2^32, lhs unter rhs auf dem Stack) */
    OP_ADD       = 0x10, /* []       push(lhs + rhs) */
    OP_SUB       = 0x11, /* []       push(lhs - rhs) */
    OP_XOR       = 0x12, /* []       push(lhs ^ rhs) */
    OP_AND       = 0x13, /* []       push(lhs & rhs) */
    OP_OR        = 0x14, /* []       push(lhs | rhs) */
    OP_NOT       = 0x15, /* []       push(~val) */
    OP_ROTL32    = 0x16, /* []       push(rotl32(lhs, rhs & 31)) */
    OP_MUL       = 0x17, /* []       push(lhs * rhs) */

    /* Vergleich & Kontrollfluss */
    OP_CMP       = 0x20, /* []       zf = (lhs == rhs); lt = (lhs < rhs) */
    OP_JZ        = 0x21, /* [vip32]  if (zf) vip = vip32 */
    OP_JMP       = 0x22, /* [vip32]  vip = vip32 */
    OP_RET       = 0x23  /* []       return pop() */
} VmOpcode;

typedef enum {
    VM_OK              =  0,
    VM_ERR_NULL        = -1,
    VM_ERR_OOB_VIP     = -2,
    VM_ERR_BAD_OPCODE  = -3,
    VM_ERR_STACK_OVF   = -4,
    VM_ERR_STACK_UNDF  = -5,
    VM_ERR_BAD_INDEX   = -6,
    VM_ERR_STEP_LIMIT  = -7
} VmStatus;

/*
 * Trace-Ereignis pro ausgefuehrter VM-Instruktion.
 * Pflichtfelder gemaess Spezifikation: vip, opcode, sp, tos, is_branch.
 * Zusatzfelder erleichtern das symbolische Lifting (Wave 9) analog zu
 * hackyboiz' r:/i:-Traces inklusive vbraddr an OP_CMP/OP_JZ.
 */
typedef struct {
    uint32_t vip;
    uint8_t  opcode;
    int32_t  sp;        /* Stack-Pointer nach Ausfuehrung (0 = leer) */
    uint32_t tos;       /* Top-of-Stack nach Ausfuehrung (0 falls leer) */
    int      is_branch; /* 1 bei OP_CMP, OP_JZ, OP_JMP (Kontrollfluss-Instruktion) */

    uint32_t step;
    uint32_t regs_before[TOY_VM_REG_COUNT];
    int32_t  sp_before;
    uint32_t tos_before;
    uint32_t zf_before;
    uint32_t zf_after;
    uint32_t imm;
    int      has_imm;
    uint8_t  insn_len;
    uint8_t  insn_bytes[5];
    uint32_t lhs;
    uint32_t rhs;
    uint32_t result;
    int      has_binop;
    int      has_unary;
    int      taken;
    int      has_vbraddr;
    uint32_t vbraddr;     /* Sprungziel bei OP_JZ/OP_JMP bzw. gepaartem OP_CMP->OP_JZ */
    uint32_t fallthrough; /* Naechste sequentielle Instruktion */
    uint32_t next_vip;    /* Tatsaechlich naechster VIP */
    int      halted;
} VmTraceEvent;

typedef void (*VmTraceCallback)(const VmTraceEvent *ev, void *ctx);

/* Exportierte VM-API */
VM_EXPORT_API VM_NOINLINE void vm_set_trace_hook(VmTraceCallback cb, void *ctx);
VM_EXPORT_API VM_NOINLINE int  vm_exec(const uint8_t *code,
                                       size_t code_len,
                                       const uint32_t *args,
                                       size_t argc,
                                       VmTraceCallback cb,
                                       void *ctx,
                                       uint32_t *out_result);

/* Zwei MBA-obfuskierte Ziel-Funktionen */
VM_EXPORT_API VM_NOINLINE uint32_t vm_pure_mix(uint32_t x);
VM_EXPORT_API VM_NOINLINE uint32_t vm_bitwise_func(uint32_t a, uint32_t b, uint32_t flag);

/* Metadaten fuer Tracing, Disassembly und Wave-9-Lifter */
VM_EXPORT_API const char    *vm_opcode_name(uint8_t op);
VM_EXPORT_API uint8_t        vm_opcode_len(uint8_t op);
VM_EXPORT_API const uint8_t *vm_get_pure_mix_bytecode(size_t *out_len);
VM_EXPORT_API const uint8_t *vm_get_bitwise_bytecode(size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* TOY_STACK_VM_H */
