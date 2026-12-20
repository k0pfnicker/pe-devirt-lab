; Deobfuskiert von re_lab/mba_trace_deobf.py aus obf_mba_bitwise_f0.trace (T'=34 x64-Schritte)
; Pipeline: Trace -> [rsp]-SymMem + CFF/Opaque-Drop -> MBA-Fixpunkt -> CSE -> SSA LLVM IR
define i32 @obf_mba_bitwise_f0(i64 %arg0, i64 %arg1) {
entry: ; kollabiert von 34 Instruktionen (0 CFF-Iters, 0 JT-Dispatches)
  %v0 = trunc i64 %arg0 to i32
  %v1 = trunc i64 %arg1 to i32
  %v2 = and i32 %v0, %v1
  ret i32 %v2
}
