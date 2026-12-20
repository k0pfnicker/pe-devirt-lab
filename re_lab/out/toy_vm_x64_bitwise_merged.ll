; Black-Box-Multi-Trace-Devirtualisierung von re_lab/toy_vm_x64_devirt.py aus re_lab/toy_stack_vm.dll (vm_bitwise_func)
; Pfade: flag=0 (2551), flag=1 (2856), flag=2 (2937) -> gesamt T'_x64=8344 -> 15 LLVM-IR-Instruktionen
; Pipeline: 3x Live-x64-Trace -> ByteSymMem + SymCond(vbraddr) -> CFG-Merge -> SSA LLVM IR
; Pfadbedingungen:
;  if_eq0: trunc32(arg2) == 0x0 -> (and32 trunc32(arg0) trunc32(arg1))
;  if_eq1: trunc32(arg2) != 0x0 && trunc32(arg2) == 0x1 -> (or32 trunc32(arg0) trunc32(arg1))
;  else: trunc32(arg2) != 0x0 && trunc32(arg2) != 0x1 -> (xor32 trunc32(arg0) trunc32(arg1))
define i32 @toy_vm_x64_bitwise_merged(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; vbraddr Guard @ 0x200001ca3 (cmp @ 0x200001c17): trunc32(arg2) == 0x0
  %t0 = trunc i64 %arg0 to i32
  %t1 = trunc i64 %arg1 to i32
  %t2 = trunc i64 %arg2 to i32
  %c0 = icmp eq i32 %t2, 0
  br i1 %c0, label %if_eq0, label %chk_eq1
if_eq0: ; flag=0 (2551 x64-Schritte)
  %v0 = and i32 %t0, %t1
  br label %merge
chk_eq1: ; vbraddr Guard @ 0x200001ca3 (cmp @ 0x200001c17): trunc32(arg2) == 0x1
  %c1 = icmp eq i32 %t2, 1
  br i1 %c1, label %if_eq1, label %else
if_eq1: ; flag=1 (2856 x64-Schritte)
  %v1 = or i32 %t0, %t1
  br label %merge
else: ; flag=2 (2937 x64-Schritte)
  %v2 = xor i32 %t0, %t1
  br label %merge
merge: ; gemeinsamer Exit-Join (3 Pfade)
  %ret = phi i32 [ %v0, %if_eq0 ], [ %v1, %if_eq1 ], [ %v2, %else ]
  ret i32 %ret
}
