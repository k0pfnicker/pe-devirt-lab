/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus re_lab/out/toy_nested_vm_x64_bitwise_merged.ll */
/* Modus: inline (single-use + triviale Arg-Casts) */
#include <stdint.h>

uint32_t toy_nested_vm_x64_bitwise_merged(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    if ((uint32_t)arg2 == 0u) {
        return (uint32_t)arg0 & (uint32_t)arg1;
    } else if ((uint32_t)arg2 == 1u) {
        return (uint32_t)arg0 | (uint32_t)arg1;
    } else {
        return (uint32_t)arg0 ^ (uint32_t)arg1;
    }
}
