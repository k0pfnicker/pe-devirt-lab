; Automatisch geliftet von re_lab/mini_lifter.py aus: bitwise_f0.trace, bitwise_f1.trace, bitwise_f2.trace
; Pipeline: Trace (T') -> Symbolische Stack-VM -> MBA-Fixpunkt -> CFG-Merge -> SSA LLVM IR
define i32 @vm_bitwise_func(i32 %arg0, i32 %arg1, i32 %arg2) {
entry: ; OP_JZ @ 0x0021 -> vbraddr 0x0061
  %cmp0 = icmp eq i32 %arg2, 0
  br i1 %cmp0, label %bb_0061, label %bb_0026
bb_0061: ; bitwise_f0.trace | guard: arg2 == 0x00000000
  %v1 = and i32 %arg0, %arg1
  br label %merge_00ae
bb_0026: ; OP_JZ @ 0x002e -> vbraddr 0x0088
  %cmp2 = icmp eq i32 %arg2, 1
  br i1 %cmp2, label %bb_0088, label %bb_0039
bb_0088: ; bitwise_f1.trace | guard: arg2 != 0x00000000 && arg2 == 0x00000001
  %v3 = or i32 %arg0, %arg1
  br label %merge_00ae
bb_0039: ; bitwise_f2.trace | guard: arg2 != 0x00000000 && arg2 != 0x00000001
  %v4 = xor i32 %arg0, %arg1
  br label %merge_00ae
merge_00ae: ; gemeinsamer OP_RET-Join
  %ret5 = phi i32 [ %v1, %bb_0061 ], [ %v3, %bb_0088 ], [ %v4, %bb_0039 ]
  ret i32 %ret5
}
