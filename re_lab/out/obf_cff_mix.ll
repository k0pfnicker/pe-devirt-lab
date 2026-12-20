; Deobfuskiert von re_lab/mba_trace_deobf.py aus live:cff_mix (T'=2486 x64-Schritte)
; Pipeline: Trace -> [rsp]-SymMem + CFF/Opaque-Drop -> MBA-Fixpunkt -> CSE -> SSA LLVM IR
; Pfadbedingung (Trace): arg0 >= arg1 (jae 0x2000020f0 @ 0x200002074)
define i32 @obf_cff_mix(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; kollabiert von 2486 Instruktionen (8 CFF-Iters, 7 JT-Dispatches)
  %v0 = lshr i64 %arg2, 32
  %v1 = trunc i64 %v0 to i32
  %v2 = sub i64 %arg0, %arg1
  %v3 = lshr i64 %v2, 16
  %v4 = trunc i64 %v3 to i32
  %v5 = xor i32 %v1, %v4
  %v6 = lshr i32 %v5, 7
  %v7 = trunc i64 %arg2 to i32
  %v8 = lshr i64 %arg0, 20
  %v9 = trunc i64 %v8 to i32
  %v10 = xor i32 %v7, %v9
  %v11 = shl i32 %v10, 13
  %v12 = zext i32 %v10 to i64
  %v13 = mul i64 %v12, 2654435761
  %v14 = zext i32 %v5 to i64
  %v15 = mul i64 %v14, 2246822519
  %v16 = add i64 %v13, %v15
  %v17 = zext i64 %v16 to i128
  %v18 = zext i64 9223372047592194061 to i128
  %v19 = mul i128 %v17, %v18
  %v20 = lshr i128 %v19, 64
  %v21 = trunc i128 %v20 to i64
  %v22 = lshr i64 %v21, 31
  %v23 = mul i64 %v22, 4294967291
  %v24 = sub i64 %v16, %v23
  %v25 = trunc i64 %v24 to i32
  %v26 = xor i32 %v11, %v25
  %v27 = xor i32 %v6, %v26
  %v28 = and i32 %v27, 16711935
  %v29 = shl i32 %v28, 8
  %v30 = and i32 %v27, 4278255360
  %v31 = lshr i32 %v30, 8
  %v32 = or i32 %v29, %v31
  %v33 = mul i32 %v32, 73244475
  %v34 = lshr i32 %v32, 16
  %v35 = xor i32 %v33, %v34
  ret i32 %v35
}
