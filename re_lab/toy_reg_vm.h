#ifndef TOY_REG_VM_H
#define TOY_REG_VM_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define RVM_EXPORT_API __declspec(dllexport)
#else
#define RVM_EXPORT_API __attribute__((visibility("default")))
#endif

#if defined(__GNUC__) || defined(__clang__)
#define RVM_NOINLINE __attribute__((noinline))
#else
#define RVM_NOINLINE
#endif

#define REG_VM_REG_COUNT 8
#define REG_VM_MAX_STEPS 4096

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 32-Bit-Fixformat-Instruktion: [opcode, dst, src1, src2]
 * Bei REG_OP_LOAD_IMM folgt unmittelbar ein 32-Bit-Immediate-Wort.
 */
typedef enum {
    REG_OP_LOAD_IMM = 0x01, /* r[dst] = code[++pc]              (8 B / 2 Woerter) */
    REG_OP_MOV      = 0x02, /* r[dst] = r[src1]                 (4 B) */

    REG_OP_ADD      = 0x10, /* r[dst] = r[src1] + r[src2]       (4 B) */
    REG_OP_SUB      = 0x11, /* r[dst] = r[src1] - r[src2]       (4 B) */
    REG_OP_XOR      = 0x12, /* r[dst] = r[src1] ^ r[src2]       (4 B) */
    REG_OP_AND      = 0x13, /* r[dst] = r[src1] & r[src2]       (4 B) */
    REG_OP_OR       = 0x14, /* r[dst] = r[src1] | r[src2]       (4 B) */
    REG_OP_NOT      = 0x15, /* r[dst] = ~r[src1]                (4 B) */
    REG_OP_ROTL32   = 0x16, /* r[dst] = rotl32(r[src1], r[src2]) (4 B) */
    REG_OP_MUL      = 0x17, /* r[dst] = r[src1] * r[src2]       (4 B) */

    REG_OP_CMP_EQ   = 0x20, /* zf = (r[src1] == r[src2])        (4 B) */
    REG_OP_JNZ      = 0x21, /* if (!zf) pc = dst                (4 B) */
    REG_OP_JMP      = 0x22, /* pc = dst                         (4 B) */
    REG_OP_RET      = 0x23  /* *out = r[src1]; halt             (4 B) */
} RegVmOpcode;

typedef enum {
    REG_VM_OK             =  0,
    REG_VM_ERR_NULL       = -1,
    REG_VM_ERR_OOB_PC     = -2,
    REG_VM_ERR_BAD_OPCODE = -3,
    REG_VM_ERR_BAD_REG    = -4,
    REG_VM_ERR_STEP_LIMIT = -5
} RegVmStatus;

typedef struct {
    uint32_t pc;
    uint8_t  opcode;
    uint8_t  dst;
    uint8_t  src1;
    uint8_t  src2;
    uint32_t step;
    uint32_t result;
    int      is_branch;
    uint32_t zf_after;
} RegVmTraceEvent;

typedef void (*RegVmTraceCallback)(const RegVmTraceEvent *ev, void *ctx);

RVM_EXPORT_API RVM_NOINLINE int reg_vm_exec(const uint32_t *code,
                                            size_t word_count,
                                            const uint32_t *init_regs,
                                            size_t init_count,
                                            RegVmTraceCallback cb,
                                            void *ctx,
                                            uint32_t *out_result,
                                            uint32_t *out_vops);

RVM_EXPORT_API RVM_NOINLINE uint32_t reg_vm_pure_mix(uint32_t x);
RVM_EXPORT_API RVM_NOINLINE uint32_t reg_vm_bitwise_func(uint32_t a, uint32_t b, uint32_t flag);

RVM_EXPORT_API const char     *reg_vm_opcode_name(uint8_t op);
RVM_EXPORT_API const uint32_t *reg_vm_get_pure_mix_code(size_t *out_words);
RVM_EXPORT_API const uint32_t *reg_vm_get_bitwise_code(size_t *out_words);

#ifdef __cplusplus
}
#endif

#endif /* TOY_REG_VM_H */
