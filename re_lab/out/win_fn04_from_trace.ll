; Automatisch geliftet von re_lab/x64_trace_to_ir.py direkt aus win_fn04_x64.trace (T'=42 Schritte)
; Pipeline: r:/i:-Trace -> Symbolischer Pfad-AST -> Fixpunkt-Simplifikation -> CSE -> SSA LLVM IR
; Pfadbedingung (Trace): arg0 >= arg1 (cmovb not taken) @ 0x200001b60
define i32 @win_fn04_from_trace(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; einzelner beobachteter Ausfuehrungspfad (42 x64-Schritte)
  %v0 = lshr i64 %arg0, 20
  %v1 = trunc i64 %v0 to i32
  %v2 = trunc i64 %arg2 to i32
  %v3 = xor i32 %v1, %v2
  %v4 = shl i32 %v3, 13
  %v5 = sub i64 %arg0, %arg1
  %v6 = lshr i64 %v5, 16
  %v7 = trunc i64 %v6 to i32
  %v8 = lshr i64 %arg2, 32
  %v9 = trunc i64 %v8 to i32
  %v10 = xor i32 %v7, %v9
  %v11 = lshr i32 %v10, 7
  %v12 = xor i32 %v4, %v11
  %v13 = zext i32 %v3 to i64
  %v14 = mul i64 %v13, 2654435761
  %v15 = zext i32 %v10 to i64
  %v16 = mul i64 %v15, 2246822519
  %v17 = add i64 %v14, %v16
  %v18 = zext i64 %v17 to i128
  %v19 = zext i64 9223372047592194061 to i128
  %v20 = mul i128 %v18, %v19
  %v21 = lshr i128 %v20, 64
  %v22 = trunc i128 %v21 to i64
  %v23 = lshr i64 %v22, 31
  %v24 = mul i64 %v23, 4294967291
  %v25 = sub i64 %v17, %v24
  %v26 = trunc i64 %v25 to i32
  %v27 = xor i32 %v12, %v26
  %v28 = shl i32 %v27, 8
  %v29 = and i32 %v28, 4278255360
  %v30 = lshr i32 %v27, 8
  %v31 = and i32 %v30, 16711935
  %v32 = or i32 %v29, %v31
  %v33 = mul i32 %v32, 73244475
  %v34 = lshr i32 %v32, 16
  %v35 = xor i32 %v33, %v34
  ret i32 %v35
}
