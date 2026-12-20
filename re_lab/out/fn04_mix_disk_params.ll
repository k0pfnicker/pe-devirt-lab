; Automatisch geliftet von re_lab/x64_ir_lifter.py aus vmp_c_demo_sdk.dll (42 x86-64-Instruktionen)
; Pipeline: mingw-objdump -d -> Basic Blocks -> x64-Semantik -> SSA (Braun-Phi) -> DCE -> LLVM IR
define i32 @fn04_mix_disk_params(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; VA 0x180001b4c
  %v0 = sub i64 %arg0, %arg1 ; sub %rdx,%r8
  %cf2 = icmp ult i64 %arg0, %arg1 ; cmovb %rdx,%r8
  %v3 = select i1 %cf2, i64 0, i64 %v0
  %v4 = lshr i64 %arg0, 20 ; shr $0x14,%rax
  %v5 = trunc i64 %v4 to i32
  %v7 = trunc i64 %arg2 to i32
  %v9 = xor i32 %v5, %v7 ; xor %r9d,%ecx
  %v11 = lshr i64 %v3, 16 ; shr $0x10,%r8
  %v12 = lshr i64 %arg2, 32 ; shr $0x20,%r9
  %v13 = trunc i64 %v12 to i32
  %v14 = trunc i64 %v11 to i32
  %v15 = xor i32 %v14, %v13 ; xor %r9d,%r8d
  %v18 = zext i32 %v9 to i64
  %v20 = mul i64 %v18, 2654435761 ; imul %rax,%r9
  %v22 = zext i32 %v15 to i64
  %v24 = mul i64 %v22, 2246822519 ; imul %rdx,%rax
  %v25 = add i64 %v20, %v24 ; add %rax,%r9
  %v26 = zext i64 %v25 to i128 ; mul %rdx
  %v27 = zext i64 9223372047592194061 to i128
  %v28 = mul i128 %v26, %v27
  %v30 = lshr i128 %v28, 64
  %v31 = trunc i128 %v30 to i64
  %v32 = lshr i64 %v31, 31 ; shr $0x1f,%rdx
  %v34 = mul i64 %v32, 4294967291 ; imul %rax,%rdx
  %v35 = sub i64 %v25, %v34 ; sub %rdx,%r9
  %v39 = shl i32 %v9, 13 ; shl $0xd,%eax
  %v42 = lshr i32 %v15, 7 ; shr $0x7,%r8d
  %v46 = xor i32 %v39, %v42 ; xor %r8d,%eax
  %v48 = trunc i64 %v35 to i32
  %v50 = xor i32 %v46, %v48 ; xor %r9d,%eax
  %v55 = shl i32 %v50, 8 ; shl $0x8,%edx
  %v58 = and i32 %v55, 4278255360 ; and $0xff00ff00,%edx
  %v61 = lshr i32 %v50, 8 ; shr $0x8,%eax
  %v64 = and i32 %v61, 16711935 ; and $0xff00ff,%eax
  %v68 = or i32 %v58, %v64 ; or %eax,%edx
  %v71 = mul i32 %v68, 73244475 ; imul $0x45d9f3b,%edx,%eax
  %v74 = lshr i32 %v68, 16 ; shr $0x10,%edx
  %v78 = xor i32 %v71, %v74 ; xor %edx,%eax
  ret i32 %v78 ; ret
}
