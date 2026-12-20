# RE-Lab Welle 3: Natives Windows-x64 → SSA-LLVM-IR Lifting (`fn04` & `fn02`)

Dieses Dokument beschreibt [x64_ir_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/x64_ir_lifter.py) sowie die Testsuite [test_x64_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_x64_lifter.py), die **echte x86-64-Maschinencode-Disassemblies** unserer eigenen ungeschützten Windows-DLL (`vmp_c_demo_sdk.dll`, `x86_64-w64-mingw32-objdump -d`) direkt in typisiertes, minimales **SSA LLVM IR (`.ll`)** heben und per eigenem IR-Interpreter bit-exakt verifizieren.

> **Abgrenzung:** Ausschließlich eigene ungeschützte DLL (`vmp_c_demo_sdk.dll`), Python-3-Standardbibliothek + `x86_64-w64-mingw32-objdump`, **kein** `pip`-Install, **kein** VMProtect-Disassembly.

---

## 1. Architektur & Pipeline

```mermaid
flowchart LR
    A["vmp_c_demo_sdk.dll (fn04 / fn02)"] --> B["objdump -d Parser (AT&T)"]
    B --> C["Basic-Block- & CFG-Aufbau"]
    C --> D["Liveness + Origin-Propagation (ptr)"]
    D --> E["x64-Semantik-Lifter (Zero-Ext, Flags, i128 mul)"]
    E --> F["Braun-Trivial-Phi + zext/trunc-Peephole + DCE"]
    F --> G["SSA LLVM IR (.ll, opaque ptr)"]
    G --> H["Typ-SSA-Validator + IR-Interpreter"]
```

- **Automatische Signatur-Erkennung (ohne Funktionsname-Hardcoding):**
  - Parameteranzahl ergibt sich aus `live_in[entry]` über die Microsoft-x64-ABI-Register (`rcx`, `rdx`, `r8`, `r9`).
  - Eine blockübergreifende Origin-Fixpunktanalyse erkennt, dass `%rcx` über `mov %rcx,%r10` in `movzbl (%r10,%rdx,1),%r8d` als Speicherbasis dient → **`ptr %arg0`** (mit direktem `icmp eq ptr %arg0, null` und `getelementptr i8, ptr %arg0, i64 %phi14`, ohne `inttoptr`).
  - Die Rückgabebreite (`i32` vs. `i64`) folgt aus der Schreibbreite der letzten Zuweisung an `%rax`/`%eax` vor `ret`.
- **Strikte Semantik:** Unbekannte Mnemonics oder Operandenformen lösen sofort `UnsupportedInstructionError` aus (kein stilles Raten). `push`/`pop` von Callee-Saved-Registern und `lea (%rsp),%rbp` werden als ABI-Framing balanciert geprüft (`push_depth == pop_depth`).
- **Sounde Bereinigung:**
  1. **Braun-et-al.-Trivial-Phi-Elimination:** entfernt alle loop-invarianten Platzhalter-Phis (`%r10`, `%r9`, `%rbx`, `%r11` in `fn02`), sodass exakt **2 loop-carried `phi`** in `bb_1800019c0` und **1 Return-`phi`** in `bb_180001a28` verbleiben.
  2. **Redundantes `zext`/`trunc`-Peephole-Folding:** entfernt `trunc i64 (zext i32 x to i64) to i32 → x` sowie konstante `zext i32 <imm> to i64 → <imm>` (reduzierte `fn04` von `81` auf **`39` IR-Instruktionen**, `fn02` auf **`39` IR-Instruktionen**).
  3. **Dead-Code-Elimination (DCE):** entfernt unbenutzte Register-Zwischenwerte (z. B. das unbenutzte Low-64-Bit-Produkt von `mul %rdx` in `fn04`).

---

## 2. Metriken & Instruktionsabdeckung

| Funktion | Signatur (erkannt) | x64-Insn (`objdump -d`) | Blöcke | `phi`-Knoten | IR-Insn (nach Peephole/DCE) | Ausgabe |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `fn04_mix_disk_params` | `(i64 %arg0, i64 %arg1, i64 %arg2) -> i32` | `42` | `1` | `0` | **`39`** | [out/fn04_mix_disk_params.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/fn04_mix_disk_params.ll) |
| `fn02_hash_hwid_param` | `(ptr %arg0, i64 %arg1) -> i64` | `49` *(48 + 1 `nopl`)* | `7` | **`3`** | **`39`** | [out/fn02_hash_hwid_param.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/fn02_hash_hwid_param.ll) |

**Abgedeckte x86-64-Mnemonics (mit exakten Häufigkeiten):**
- **`fn04` (`14` Mnemonics):** `mov (13)`, `shr (7)`, `xor (5)`, `imul (4)`, `and (2)`, `shl (2)`, `sub (2)`, `add (1)`, `cmovb (1)`, `cmp (1)`, `movabs (1)`, `mul (1)`, `or (1)`, `ret (1)`.
- **`fn02` (`20` Mnemonics):** `mov (8)`, `movabs (6)`, `xor (5)`, `imul (4)`, `pop (3)`, `push (3)`, `shr (3)`, `je (2)`, `lea (2)`, `shl (2)`, `test (2)`, `add (1)`, `and (1)`, `cmp (1)`, `jb (1)`, `jmp (1)`, `movzbl (1)`, `nopl (1)`, `ret (1)`, `rol (1)`.

*(Schlüsselabbildungen: `cmovb` → `icmp ult` + `select i1`; 64-Bit-`mul %rdx` für Magic-Multiplier `% 0xFFFFFFFB` → `zext i64 to i128` + `mul i128` + `lshr i128, 64` + `trunc`; `rol $0xb, %rax` → `@llvm.fshl.i64` bzw. `--rotate-mode shifts` mit `shl`/`lshr`/`or`; `movzbl (%r10,%rdx,1),%r8d` → `getelementptr i8, ptr` + `load i8` + `zext`; 32-Bit-Schreibzugriffe → explizite Zero-Extension auf `i64`.)*

---

## 3. Generiertes SSA LLVM IR

### 3.1 [out/fn04_mix_disk_params.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/fn04_mix_disk_params.ll)

```llvm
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
```

### 3.2 [out/fn02_hash_hwid_param.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/fn02_hash_hwid_param.ll)

```llvm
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
```

---

## 4. Typisierte SSA-Validierung & Verifikation ([test_x64_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_x64_lifter.py))

```text
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_x64_lifter.py -v
Ran 4 tests in 1.879s — OK
```

| Test | Umfang | Beispiel / Ergebnis |
| :--- | :--- | :---: |
| `test_01_fn04_ssa_and_2000_random_vectors` | Typ-SSA-Check (`i1/i32/i64/i128`, Dominatoren) + direkter IR-Interpreter gegen `sys_ops.c` (`9` Randwerte inkl. `total < free` & `0xFFFFFFFFFFFFFFFF` + **2.000** Zufallstupel) | `fn04(511033999360, 497145589760, 0x12345678) = 0xb45b88f5` (`ok`) |
| `test_02_fn02_ssa_loop_and_2000_random_buffers` | Typ-SSA-Check (`ptr`, `null`, `gep`/`load i8`, `3` `phi`, kein `inttoptr`) + IR-Interpreter (`NULL`, `len==0`, `1..64` B Zufallspuffer × **2.000**) | `fn02(b"TEST-HWID-1234", 14) = 0x45e11f44aba47ae8` (`ok`) |
| `test_03_rotate_mode_shifts_and_strict_unknown_opcode` | `--rotate-mode shifts` (ohne `@llvm.fshl.i64`, `500` Zufallspuffer) + Negativtest `ud2` → `UnsupportedInstructionError` | `ok` |
| `test_04_cli_json_temp_output` | CLI `--dll --func --out --json` in `tempfile.TemporaryDirectory()` + SSA-Prüfung | `ok` |

---

## 5. Einordnung: `x64_ir_lifter.py` vs. `mini_lifter.py` vs. Triton / McSema / Remill

| Werkzeug | Eingabe | ISA-Abdeckung | Speicher / Flags / ABI | Stärke / Grenze |
| :--- | :--- | :--- | :--- | :--- |
| **`mini_lifter.py`** *(Welle 2)* | Dynamische `r:/i:`-Traces der eigenen Stack-VM (`T'`) | 19 eigene VM-Opcodes | Reines Register-/Stack-Modell | Enthält allgemeinen MBA-Fixpunkt-Simplifier & `vbraddr`-CFG-Merge, aber kein natives x64 |
| **`x64_ir_lifter.py`** *(Welle 3)* | Statisches `mingw-objdump -d` echter x64-DLL-Funktionen | Explizites Teilset (`fn04`/`fn02`, strikter Fehler bei unbekanntem Opcode) | `ptr`-Origin-Inferenz, `CF`/`ZF`, `i128` `mul`, Braun-Phi, 32-Bit-Zero-Ext | Direkt lesbares, minimales SSA-IR ohne Drittpakete; noch kein Stack-Spill, SIMD, indirekte Calls oder Z3/LLVM-`opt` |
| **`Triton`** | Einzelne Instruktionen / dynamische Traces | Breites x86/x64/AArch64-Modell | Vollständiger symbolischer Speicher & AST, Z3-Anbindung | Stark für Pfad-Exploration & dynamische Devirtualisierung; erfordert Trace-/Emulations-Treiber |
| **`Remill` / `McSema`** | Ganze Binaries / CFGs | Nahezu vollständige x86-64/AArch64-Semantik | Vollständige `State`-Struct, Flags, SSE/AVX, Win64/SysV-ABI | Industrielles Lifting in echtes LLVM IR; deutlich größerer Overhead (braucht `opt`/Speicher-Promotion für Lesbarkeit) |
