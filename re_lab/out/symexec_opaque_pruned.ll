; Vollautomatisch via re_lab/symexec_to_llvm_ir.py (mini_symexec -> UNSAT-Pruning -> CFG-Merge -> SSA LLVM IR)
; SymExec: states=6, forks=4, reachable=2, pruned_UNSAT=3
; Geprunte UNSAT-Zweige: 0x00000000 == 0x1 [opaque_even_consec_prod]; 0xffffffff == 0x0 [opaque_taut_or_not]; arg2 == 0x1 [contradiction_eq_eq]
; Gefilterte tautologische/redundante Guards: 0x00000000 != 0x1, 0xffffffff != 0x0, arg2 != 0x1
; Pfadbedingungen:
;  if_eq0: trunc32(arg2) == 0x0 -> (and32 trunc32(arg0) trunc32(arg1)) [P1]
;  else: trunc32(arg2) != 0x0 -> (or32 trunc32(arg0) trunc32(arg1)) [P0]
define i32 @symexec_opaque_pruned(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; Guard @ 0x0 (cmp @ 0x0): trunc32(arg2) == 0x0
  %t0 = trunc i64 %arg0 to i32
  %t1 = trunc i64 %arg1 to i32
  %t2 = trunc i64 %arg2 to i32
  %c0 = icmp eq i32 %t2, 0
  br i1 %c0, label %if_eq0, label %else
if_eq0: ; flag=0 (29 Schritte) | P1
  %v0 = and i32 %t0, %t1
  br label %merge
else: ; flag=1 (25 Schritte) | P0
  %v1 = or i32 %t0, %t1
  br label %merge
merge: ; gemeinsamer Exit-Join (2 Pfade)
  %ret = phi i32 [ %v0, %if_eq0 ], [ %v1, %else ]
  ret i32 %ret
}
