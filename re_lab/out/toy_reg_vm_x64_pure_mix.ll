; Black-Box-Devirtualisierung von re_lab/reg_vm_x64_devirt.py aus re_lab/toy_reg_vm.dll (reg_vm_pure_mix)
; Kollabiert von T'_x64=758 nativen x86-64-Interpreter-Instruktionen -> 5 LLVM-IR-Insts
; Pipeline: Live-x64-Trace -> ByteSymMem + SymCond -> MBA-Fixpunkt -> @llvm.fshl -> SSA LLVM IR
declare i32 @llvm.fshl.i32(i32, i32, i32)
define i32 @toy_reg_vm_x64_pure_mix(i64 %arg0) {
entry: ; 19 Reg-VM-Opcodes, 19 Reg-JT-Hits
  %v0 = trunc i64 %arg0 to i32
  %v1 = xor i32 %v0, 2747636419
  %v2 = call i32 @llvm.fshl.i32(i32 %v1, i32 %v1, i32 7)
  %v3 = add i32 %v2, 2654435769
  ret i32 %v3
}
