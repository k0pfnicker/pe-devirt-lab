; Automatisch geliftet von re_lab/mini_lifter.py aus: pure_mix.trace
; Pipeline: Trace (T') -> Symbolische Stack-VM -> MBA-Fixpunkt -> CFG-Merge -> SSA LLVM IR
declare i32 @llvm.fshl.i32(i32, i32, i32)

define i32 @vm_pure_mix(i32 %arg0) {
entry: ; pure_mix.trace | guard: entry
  %v0 = xor i32 %arg0, 2747636419
  %v1 = call i32 @llvm.fshl.i32(i32 %v0, i32 %v0, i32 7)
  %v2 = add i32 %v1, 2654435769
  ret i32 %v2
}
