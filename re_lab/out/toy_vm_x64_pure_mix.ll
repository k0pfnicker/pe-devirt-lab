; Black-Box-Devirtualisierung von re_lab/toy_vm_x64_devirt.py aus re_lab/toy_stack_vm.dll (vm_pure_mix)
; Kollabiert von T'_x64=3436 nativen x86-64-Interpreter-Instruktionen -> 5 LLVM-IR-Insts
; Pipeline: Live-x64-Trace -> ByteSymMem + SymCond -> MBA-Fixpunkt -> @llvm.fshl -> SSA LLVM IR
declare i32 @llvm.fshl.i32(i32, i32, i32)
define i32 @toy_vm_x64_pure_mix(i64 %arg0) {
entry: ; 53 VM-Opcodes, 16 ALU-JT-Hits
  %v0 = trunc i64 %arg0 to i32
  %v1 = xor i32 %v0, 2747636419
  %v2 = call i32 @llvm.fshl.i32(i32 %v1, i32 %v1, i32 7)
  %v3 = add i32 %v2, 2654435769
  ret i32 %v3
}
