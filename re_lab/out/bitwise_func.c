/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus re_lab/out/bitwise_func.ll */
/* Modus: inline (single-use + triviale Arg-Casts) */
#include <stdint.h>

uint32_t vm_bitwise_func(uint32_t arg0, uint32_t arg1, uint32_t arg2) {
    if (arg2 == 0u) {
        return arg0 & arg1;
    } else if (arg2 == 1u) {
        return arg0 | arg1;
    } else {
        return arg0 ^ arg1;
    }
}
