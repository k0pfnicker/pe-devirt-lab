; Deobfuskiert von re_lab/mba_trace_deobf.py aus obf_cff_bitwise_f0.trace (T'=713 x64-Schritte)
; Pipeline: Trace -> [rsp]-SymMem + CFF/Opaque-Drop -> MBA-Fixpunkt -> CSE -> SSA LLVM IR
; Pfadbedingung (Trace): trunc32(arg2) == 0x0 (jne 0x200001bc9 @ 0x200001b84)
define i32 @obf_cff_bitwise_f0(i64 %arg0, i64 %arg1) {
entry: ; kollabiert von 713 Instruktionen (3 CFF-Iters, 2 JT-Dispatches)
  %v0 = trunc i64 %arg0 to i32
  %v1 = trunc i64 %arg1 to i32
  %v2 = and i32 %v0, %v1
  ret i32 %v2
}
