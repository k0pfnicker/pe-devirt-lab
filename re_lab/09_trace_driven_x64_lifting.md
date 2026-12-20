# RE-Lab Welle 4: Dynamischer Windows-x64-Trace → Symbolischer AST → SSA LLVM IR

Dieses Dokument beschreibt [x64_trace_to_ir.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/x64_trace_to_ir.py) und [test_x64_trace_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_x64_trace_lifter.py), die den `hackyboiz`-Kreislauf schließen: Beide `.ll`-Dateien werden **ausschließlich** aus den echten relozierten `r:`/`i:`-Ausführungstraces ([win_fn04_x64.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/win_fn04_x64.trace), [win_fn02_x64.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/win_fn02_x64.trace), `0x20000xxxx`) rekonstruiert — **ohne** Zugriff auf `vmp_c_demo_sdk.dll` oder `objdump`.

> **Abgrenzung:** Ausschließlich Python-3-Standardbibliothek, keine Drittpakete/`pip`-Installation, kein VMProtect-Disassembly, keine `__pycache__`-Reste.

---

## 1. Pipeline & Symbolische Pfad-Rekonstruktion

1. **Trace-Parser (`re_lab.win_x64_emu_trace.v1`):** Liest `# META_JSON:` sowie jedes `(r_before, i, r_after)`-Tripel in Intel-Syntax direkt aus der `.trace`-Datei.
2. **Symbolischer Zustand & Speicher-Tracking:**
   - Startbelegung nach Microsoft-x64-ABI: `rcx → arg0`, `rdx → arg1`, `r8 → arg2`, `r9 → arg3`.
   - `push`/`pop` laufen über einen durch konkretes `rsp` indizierten symbolischen Stack (Callee-Saved-Frames fallen dadurch automatisch wieder heraus).
   - `movzx r8d, byte ptr [r10+rdx*1]` erzeugt symbolische Byte-Loads `LoadByte(arg0, i)` (`i = 0..13`) → `getelementptr i8, ptr %arg0, i64 i` + `load i8`.
   - `mul rdx` wird als exaktes `mulhi_u64` über `i128` abgebildet (`zext i64 to i128` → `mul i128` → `lshr 64` → `trunc i64`).
3. **Pfadbedingungen & Spezialisierung (allgemein, ohne Funktionsname-Hardcoding):**
   - `cmovb r8, rdx ; cond=0` protokolliert die Ungleichung `arg0 >= arg1` (beide Argumente bleiben symbolisch).
   - `je ; taken=0` protokolliert `arg0 != 0` und `arg1 != 0`.
   - Ein Schleifenausstieg `cmp <sym_const>, <arg_k>; jb ; taken=0` mit `ZF=1` spezialisiert `arg_k` auf den exakt beobachteten Schleifenwert (`arg1 == 14`) — damit ist der entrollte 14-Byte-Slice für **jeden** 14-Byte-Puffer exakt!
4. **Fixpunkt-Simplifier & CSE-IR-Emitter:**
   - Faltet alle konstanten Schleifenzähler (`rdx = 0..14`), Shift-Berechnungen (`(i & 7) << 3 → 0, 8, 16, 24, 32, 40, 48, 56, ...`), `14 * 0x9e3779b97f4a7c15 → 0xa708a824f612c926`, `shl(..., 0) → x` sowie redundante `zext`/`trunc`-Paare.
   - Memoriert jeden DAG-Knoten (`expr → %ssa`) beim LLVM-IR-Schreiben (**Common Subexpression Elimination**), sodass mehrfach referenzierte Teilterme (z. B. `acc ^ (acc >> 33)`) nur einmal emittiert werden.

---

## 2. AST-Knoten-Reduktion & Vergleich: Dynamic Trace IR vs. Static CFG IR

| Ziel | Trace (`T'` Schritte) | Raw-AST (Tree / DAG) | Vereinfachter AST (Tree / DAG) | Reduktion (Tree / DAG) | Iters | Trace-IR (`out/win_*_from_trace.ll`) | Statisches CFG-IR (`out/fn0*.ll`) | `byte_loads` | Ergebnis (`match`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `win_fn04_from_trace` | `42` | `511 / 84` | **`351 / 50`** | **−31,3 % / −40,5 %** | `2` | `1` Block, `0` `phi`, **`37` Insn** (`i64×3 → i32`) | `1` Block, `0` `phi`, `39` Insn (`select i1`) | `0` | `0xb45b88f5` (`True`) |
| `win_fn02_from_trace` | `229` | `8.345 / 304` | **`2.025 / 146`** | **−75,7 % / −52,0 %** | `2` | `1` Block, `0` `phi`, **`133` Insn** (`ptr → i64`) | `7` Blöcke, `3` `phi`, `39` Insn (`ptr, i64 → i64`) | `14` | `0x45e11f44aba47ae8` (`True`) |

**Kernunterschiede Dynamic Trace IR vs. Static CFG IR:**

| Dimension | Dynamic Trace IR (`x64_trace_to_ir.py`) | Static CFG IR (`x64_ir_lifter.py`) |
| :--- | :--- | :--- |
| **Quelle** | Konkrete `r:`/`i:`-Traces (`T'`), **ohne** Binary/Disassembler | Statisches `mingw-objdump -d` der DLL |
| **Verzweigungen (`fn04`)** | Einpfad-Spezialisierung (`arg0 >= arg1`): **2 Insn kürzer** (kein `icmp ult`/`select`) — weicht bei `total < free` ab | Vollständig für alle `total`/`free`-Paare (`select i1`) |
| **Schleifen (`fn02`)** | Vollständig entrollter 14-Byte-DAG (`133` Insn, `0` Branches/Shifts/Counter, `arg1 == 14` spezialisiert) | Kompakter `7`-Block-CFG mit `3` `phi`-Knoten (`39` Insn) für beliebiges `len` |
| **Obfuskations-Resistenz** | Eliminiert tote Dispatcher-, Junk-, Stack- und Index-Berechnungen automatisch auf dem ausgeführten Pfad | Benötigt explizite CFG-/Jump-Table- und Anti-CFF-Analyse |

---

## 3. Generiertes LLVM IR

### 3.1 [out/win_fn04_from_trace.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/win_fn04_from_trace.ll) *(vollständig, 37 IR-Instruktionen)*

```llvm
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
```

### 3.2 [out/win_fn02_from_trace.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/win_fn02_from_trace.ll) *(Auszug, 133 IR-Instruktionen)*

```llvm
; Pfadbedingung (Trace): arg0 != 0 (je not taken) @ 0x200001982
; Pfadbedingung (Trace): arg1 != 0 (je not taken) @ 0x20000198b
; Pfadbedingung (Trace): arg1 == 14 (loop exit ZF=1) @ 0x2000019ec
; Spezialisierte Trace-Konstanten (aus Loop-Exit ZF=1): arg1=14
declare i64 @llvm.fshl.i64(i64, i64, i64)

define i64 @win_fn02_from_trace(ptr %arg0) {
entry: ; einzelner beobachteter Ausfuehrungspfad (229 x64-Schritte)
  %p0 = getelementptr i8, ptr %arg0, i64 13
  %b1 = load i8, ptr %p0
  %v2 = zext i8 %b1 to i64
  %v3 = shl i64 %v2, 40
  %v4 = mul i64 %v2, 2685821657736338717
  %v5 = xor i64 %v3, %v4
  ... ; insgesamt 14 symbolische Byte-Loads (arg0[0..13], Shift-Betraege 0/8/16/24/32/40/48/56 gefaltet)
  %v121 = xor i64 %v5, %v120
  %v122 = call i64 @llvm.fshl.i64(i64 %v121, i64 %v121, i64 11)
  %v123 = add i64 %v122, 10723151780598845931
  %v124 = lshr i64 %v123, 33
  %v125 = xor i64 %v124, %v123
  %v126 = mul i64 %v125, 18397679294719823053
  %v127 = lshr i64 %v126, 29
  %v128 = xor i64 %v127, %v126
  %v129 = mul i64 %v128, 14181476777654086739
  %v130 = lshr i64 %v129, 32
  %v131 = xor i64 %v130, %v129
  ret i64 %v131
}
```

*(Die 14 Byte-Loads werden bei rekursiver Post-Order-Traversierung des `acc`-DAGs in umgekehrter Index-Reihenfolge `13 → 0` ausgegeben — alle Loads sind seiteneffektfrei auf einem unveränderten `ptr %arg0`, sodass die Reihenfolge semantisch identisch ist.)*

---

## 4. Verifikation ([test_x64_trace_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_x64_trace_lifter.py))

```text
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_x64_trace_lifter.py -v
Ran 3 tests in 0.797s — OK
```

| Test | Umfang | Ergebnis |
| :--- | :--- | :---: |
| `test_01_fn04_trace_ssa_and_2000_tuples` | Typ-SSA-Check + Vergleich `win_fn04_from_trace.ll` vs. `fn04_mix_disk_params.ll` vs. `sys_ops.c` auf `8` Randwerten + **2.000** Zufallstupeln (`total >= free`) + Kontroll-Nachweis der erwarteten Abweichung bei `total < free` (`(100, 200, 0x12345678)`) | `ok` |
| `test_02_fn02_trace_ssa_and_500_random_14b_buffers` | Typ-SSA-Check (`ptr %arg0`, `14` `load i8`) + Vergleich `win_fn02_from_trace.ll` vs. `fn02_hash_hwid_param.ll` vs. `sys_ops.c` auf `b"TEST-HWID-1234"` (`0x45e11f44aba47ae8`), `4` Randpuffern + **500** zufälligen 14-Byte-Puffern | `ok` |
| `test_03_rotate_mode_shifts_and_cli_json` | `--rotate-mode shifts` (SSA-validiert, `100` 14-Byte-Puffer) + CLI-Test `--trace --out --func --json` | `ok` |

---

## 5. Wie fehlende Pfade via Multi-Trace + `vbraddr` ergänzt werden

1. **Zweiter `cmovb`-Pfad in `fn04` (`total < free`):** Analog zu `vbraddr` an `OP_CMP`/`OP_JZ` in [mini_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mini_lifter.py) wird die Pfadbedingung `arg0 < arg1` (`cmovb cond=1 @ 0x200001b60`) per SMT-Solver (z. B. Z3) negiert und ein zweiter Trace (etwa `total=100, free=200`) aufgezeichnet. Der Merger verbindet beide Slices wieder über `icmp ult i64 %arg0, %arg1` + `select i1` (oder `br i1`/`phi`).
2. **Variable Länge & Null-Checks in `fn02` (`len == 0`, `hwid == NULL`, `len = 1, 2, ...`):**
   - Flippen der beiden `je`-Guards (`0x200001982`, `0x20000198b`) liefert zwei Early-Exit-Slices mit Rückgabewert `0xdead0000beef`.
   - Erkennen einer **Back-Edge** (`0x2000019ec → 0x2000019c0`) im Trace markiert das Grundblock-Muster als Schleife: Statt `N` Kopien zu entrollen, hebt der Lifter genau **eine** Schleifeniteration symbolisch gegen Induktionsvariablen (`phi i64 %i`, `phi i64 %acc`) und vergleicht mit dem nicht-spezialisierten Abbruch-Guard `icmp ult i64 %i_next, %arg1` (exakt wie in [out/fn02_hash_hwid_param.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/fn02_hash_hwid_param.ll)).
