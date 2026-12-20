; Vollautomatisch via re_lab/symexec_to_llvm_ir.py (mini_symexec -> UNSAT-Pruning -> CFG-Merge -> SSA LLVM IR)
; SymExec: states=5, forks=2, reachable=3, pruned_UNSAT=0
; Geprunte UNSAT-Zweige: keine
; Pfadbedingungen:
;  if_eq0: trunc32(arg2) == 0x0 -> (and32 trunc32(arg0) trunc32(arg1)) [P0]
;  if_eq1: trunc32(arg2) != 0x0 && trunc32(arg2) == 0x1 -> (or32 trunc32(arg0) trunc32(arg1)) [P1]
;  else: trunc32(arg2) != 0x0 && trunc32(arg2) != 0x1 -> (xor32 trunc32(arg0) trunc32(arg1)) [P2]
define i32 @symexec_bitwise_merged(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; Guard @ 0x0 (cmp @ 0x0): trunc32(arg2) == 0x0
  %t0 = trunc i64 %arg0 to i32
  %t1 = trunc i64 %arg1 to i32
  %t2 = trunc i64 %arg2 to i32
  %c0 = icmp eq i32 %t2, 0
  br i1 %c0, label %if_eq0, label %chk_eq1
if_eq0: ; flag=0 (40 Schritte) | P0
  %v0 = and i32 %t0, %t1
  br label %merge
chk_eq1: ; Guard @ 0x1 (cmp @ 0x1): trunc32(arg2) == 0x1
  %c1 = icmp eq i32 %t2, 1
  br i1 %c1, label %if_eq1, label %else
if_eq1: ; flag=1 (45 Schritte) | P1
  %v1 = or i32 %t0, %t1
  br label %merge
else: ; flag=2 (46 Schritte) | P2
  %v2 = xor i32 %t0, %t1
  br label %merge
merge: ; gemeinsamer Exit-Join (3 Pfade)
  %ret = phi i32 [ %v0, %if_eq0 ], [ %v1, %if_eq1 ], [ %v2, %else ]
  ret i32 %ret
}
