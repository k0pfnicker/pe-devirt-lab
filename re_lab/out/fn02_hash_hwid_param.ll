; Automatisch geliftet von re_lab/x64_ir_lifter.py aus vmp_c_demo_sdk.dll (49 x86-64-Instruktionen)
; Pipeline: mingw-objdump -d -> Basic Blocks -> x64-Semantik -> SSA (Braun-Phi) -> DCE -> LLVM IR
declare i64 @llvm.fshl.i64(i64, i64, i64)

define i64 @fn02_hash_hwid_param(ptr %arg0, i64 %arg1) {
entry: ; VA 0x180001972
  %cmp0 = icmp eq ptr %arg0, null ; je 180001a2c <fn02_hash_hwid_param+0xba>
  br i1 %cmp0, label %bb_180001a2c, label %bb_180001988 ; je 180001a2c <fn02_hash_hwid_param+0xba>
bb_180001988: ; VA 0x180001988
  %cmp4 = icmp eq i64 %arg1, 0 ; je 180001a2c <fn02_hash_hwid_param+0xba>
  br i1 %cmp4, label %bb_180001a2c, label %bb_180001991 ; je 180001a2c <fn02_hash_hwid_param+0xba>
bb_180001991: ; VA 0x180001991
  %v8 = mul i64 11400714819323198485, %arg1 ; imul %rdx,%rsi
  br label %bb_1800019c0
bb_1800019c0: ; VA 0x1800019c0
  %phi14 = phi i64 [ 0, %bb_180001991 ], [ %v37, %bb_1800019c0 ]
  %phi15 = phi i64 [ %v8, %bb_180001991 ], [ %v36, %bb_1800019c0 ]
  %v16 = getelementptr i8, ptr %arg0, i64 %phi14 ; movzbl (%r10,%rdx,1),%r8d
  %v17 = load i8, ptr %v16
  %v19 = zext i8 %v17 to i64
  %v20 = trunc i64 %phi14 to i32
  %v23 = and i32 %v20, 7 ; and $0x7,%ecx
  %v26 = shl i32 %v23, 3 ; shl $0x3,%ecx
  %v27 = zext i32 %v26 to i64
  %v28 = trunc i64 %v27 to i8
  %v29 = zext i8 %v28 to i64
  %v30 = and i64 %v29, 63
  %v31 = shl i64 %v19, %v30 ; shl %cl,%rax
  %v32 = mul i64 %v19, 2685821657736338717 ; imul %rbx,%r8
  %v33 = xor i64 %v31, %v32 ; xor %r8,%rax
  %v34 = xor i64 %v33, %phi15 ; xor %rsi,%rax
  %v35 = call i64 @llvm.fshl.i64(i64 %v34, i64 %v34, i64 11) ; rol $0xb,%rax
  %v36 = add i64 %v35, 10723151780598845931
  %v37 = add i64 %phi14, 1 ; add $0x1,%rdx
  %cmp38 = icmp ult i64 %v37, %arg1 ; jb 1800019c0 <fn02_hash_hwid_param+0x4e>
  br i1 %cmp38, label %bb_1800019c0, label %bb_1800019ee ; jb 1800019c0 <fn02_hash_hwid_param+0x4e>
bb_1800019ee: ; VA 0x1800019ee
  %v40 = lshr i64 %v36, 33 ; shr $0x21,%rax
  %v41 = xor i64 %v40, %v36 ; xor %rsi,%rax
  %v42 = mul i64 %v41, 18397679294719823053 ; imul %rdx,%rax
  %v43 = lshr i64 %v42, 29 ; shr $0x1d,%rdx
  %v44 = xor i64 %v43, %v42 ; xor %rax,%rdx
  %v45 = mul i64 %v44, 14181476777654086739 ; imul %rax,%rdx
  %v46 = lshr i64 %v45, 32 ; shr $0x20,%rax
  %v47 = xor i64 %v46, %v45 ; xor %rdx,%rax
  br label %bb_180001a28
bb_180001a28: ; VA 0x180001a28
  %phi48 = phi i64 [ %v47, %bb_1800019ee ], [ 244834610757359, %bb_180001a2c ]
  ret i64 %phi48 ; ret
bb_180001a2c: ; VA 0x180001a2c
  br label %bb_180001a28 ; jmp 180001a28 <fn02_hash_hwid_param+0xb6>
}
