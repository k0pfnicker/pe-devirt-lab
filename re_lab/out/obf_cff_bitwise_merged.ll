; Multi-Trace-Merge von re_lab/cff_multi_trace_merge.py aus re_lab/obf_bench.dll (cff_bitwise)
; Pfade: flag=0 (713), flag=1 (948), flag=2 (1009) -> gesamt 2670 x64-Schritte -> 15 LLVM-IR-Instruktionen
; Pipeline: Live-Traces -> mba_trace_deobf -> Guard-Decision-Tree -> CSE/SSA LLVM IR
; Pfadbedingungen:
;  if_eq0: trunc32(arg2) == 0x0 -> (and32 trunc32(arg0) trunc32(arg1)) [ST_ENTRY -> ST_AND -> ST_EXIT]
;  if_eq1: trunc32(arg2) != 0x0 && trunc32(arg2) == 0x1 -> (or32 trunc32(arg0) trunc32(arg1)) [ST_ENTRY -> ST_CHK_F1 -> ST_OR -> ST_EXIT]
;  else: trunc32(arg2) != 0x0 && trunc32(arg2) != 0x1 -> (xor32 trunc32(arg0) trunc32(arg1)) [ST_ENTRY -> ST_CHK_F1 -> ST_XOR -> ST_EXIT]
define i32 @obf_cff_bitwise_merged(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; Guard @ 0x200001b84 (cmp @ 0x200001b7c): trunc32(arg2) == 0x0
  %t0 = trunc i64 %arg0 to i32
  %t1 = trunc i64 %arg1 to i32
  %t2 = trunc i64 %arg2 to i32
  %c0 = icmp eq i32 %t2, 0
  br i1 %c0, label %if_eq0, label %chk_eq1
if_eq0: ; flag=0 (713 Schritte) | ST_ENTRY -> ST_AND -> ST_EXIT
  %v0 = and i32 %t0, %t1
  br label %merge
chk_eq1: ; Guard @ 0x200001c09 (cmp @ 0x200001c01): trunc32(arg2) == 0x1
  %c1 = icmp eq i32 %t2, 1
  br i1 %c1, label %if_eq1, label %else
if_eq1: ; flag=1 (948 Schritte) | ST_ENTRY -> ST_CHK_F1 -> ST_OR -> ST_EXIT
  %v1 = or i32 %t0, %t1
  br label %merge
else: ; flag=2 (1009 Schritte) | ST_ENTRY -> ST_CHK_F1 -> ST_XOR -> ST_EXIT
  %v2 = xor i32 %t0, %t1
  br label %merge
merge: ; gemeinsamer Exit-Join (3 Pfade)
  %ret = phi i32 [ %v0, %if_eq0 ], [ %v1, %if_eq1 ], [ %v2, %else ]
  ret i32 %ret
}
