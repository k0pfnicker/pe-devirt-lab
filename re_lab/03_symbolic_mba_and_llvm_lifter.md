# RE-Lab Welle 2: Symbolische Ausführung, MBA-Simplifier & SSA-LLVM-IR-Lifter

Dieses Dokument beschreibt den rein mit der Python-3-Standardbibliothek umgesetzten Trace-zu-LLVM-IR-Lifter [mini_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mini_lifter.py) sowie die zugehörige Testsuite [test_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_lifter.py) auf Basis der deterministischen Traces unserer eigenen Lehr-Stack-VM ([02_custom_stack_vm_and_mba.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/02_custom_stack_vm_and_mba.md)).

> **Abgrenzung:** Ausschließlich eigene Artefakte (`re_lab/traces/*.trace`), keine Drittpakete/`pip`-Installation, kein VMProtect-Disassembly.

---

## 1. Architektur (`hackyboiz`-Pipeline in Stdlib-Python)

```mermaid
flowchart LR
    A["r:/i:-Traces (T') + vbraddr"] --> B["Trace-Parser (ParsedTrace)"]
    B --> C["Symbolische Stack-VM (Arg/Const/Not/BinOp)"]
    C --> D["Fixpunkt-MBA-Simplifier (mod 2^32)"]
    D --> E["Multi-Branch-CFG-Merger (OP_CMP/OP_JZ)"]
    E --> F["SSA LLVM IR (.ll)"]
    F --> G["SSA-Validator + IR-Interpreter (test_lifter.py)"]
```

- **Kein Hardcoding:** Weder `execute_trace_symbolically()` noch `simplify()` fragen Funktionsnamen oder spezifische Zielkonstanten (`0xA3C59AC3`, `0x9E3779B9`) ab. Alle Vereinfachungen basieren auf allgemeinen, modulo $2^{32}$ exakten Booleschen und Mixed-Boolean-Arithmetic-(MBA)-Identitäten.
- **Automatische Dead-Store-/Junk-Eliminierung (`VM(T)` → `T`):** Da nur die aus `OP_RET` bzw. `OP_CMP` erreichbaren symbolischen Ausdrücke in das Ergebnis einfließen, verschwinden `r6`/`r7`-Dead-Stores, `OP_NOP`, `PUSH ...; POP` und `DUP; POP` ohne Sonderregeln bereits in der symbolischen Ausführung.
- **Zwei Rotations-Backends:** Default `--rotate-mode fshl` emittiert `call i32 @llvm.fshl.i32(...)`; alternativ erzeugt `--rotate-mode shifts` explizite `shl`/`lshr`/`or`-Instruktionen (beide im Test-Interpreter gegen 2.000 Zufallswerte verifiziert).

---

## 2. AST-Reduktion & Äquivalenz (`T'` → Raw-AST → Fixpunkt-AST)

| Trace / Pfad | Symbolische Pfadbedingung | `T'` (VM-Ops) | Raw-AST (Tree / DAG) | Vereinfachter AST (Tree / DAG) | Reduktion (Tree / DAG) | Iters | Ziel-Ausdruck | Trace-Wert (`match`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- | :---: |
| `pure_mix.trace` | `entry` | `53` | `75 / 19` | **`7 / 7`** | **−90,7 % / −63,2 %** | `2` | `(rotl32((arg0 ^ 0xa3c59ac3), 0x00000007) + 0x9e3779b9)` | `0x971dd791` (`True`) |
| `bitwise_f0.trace` | `arg2 == 0x00000000` | `40` | `7 / 5` | **`3 / 3`** | **−57,1 % / −40,0 %** | `3` | `(arg0 & arg1)` | `0x00f00000` (`True`) |
| `bitwise_f1.trace` | `arg2 != 0x00000000 && arg2 == 0x00000001` | `45` | `11 / 8` | **`3 / 3`** | **−72,7 % / −62,5 %** | `2` | `(arg0 \| arg1)` | `0xfff0ffff` (`True`) |
| `bitwise_f2.trace` | `arg2 != 0x00000000 && arg2 != 0x00000001` | `46` | `10 / 8` | **`3 / 3`** | **−70,0 % / −62,5 %** | `2` | `(arg0 ^ arg1)` | `0xff00ffff` (`True`) |

**Warum `pure_mix` im Raw-Tree auf `75` Knoten wächst:** Der Zwischenwert `t` (`r1`) wird in der Opaque-Zero-Sequenz `((t + ~t) + 1) + 7` dreimal dupliziert und zusammen mit `t` als Basiswert an `OP_ROTL32` sowie danach zweifach in `2*(u | C2) - (u ^ C2)` eingesetzt. Die Regel `x + ~x -> 0xFFFFFFFF` löst das Opaque Zero über anschließendes Constant Folding (`0xFFFFFFFF + 1 -> 0`, `0 + 7 -> 7`) automatisch auf — komplett ohne Sonderregel für `OP_ROTL32`.

### 2.1 Verwendete allgemeine Rewrite-Familien (mod $2^{32}$)

- **Kanonisierung & Konstantenfaltung:** Kommutative Operanden (`add`, `mul`, `xor`, `and`, `or`) werden per `sort_key()` geordnet (Konstanten wandern nach rechts); assoziative Ketten `(x op c1) op c2` werden gefaltet; `~~x -> x`, `x & ~x -> 0`, `x | ~x -> 0xFFFFFFFF`, `x ^ x -> 0`, `x + ~x -> 0xFFFFFFFF`, Absorption `x & (x | y) -> x` / `x | (x & y) -> x`, sowie De-Morgan-Vereinfachungen `~(~x | ~y) -> x & y` / `~(~x & ~y) -> x | y`.
- **Lineare 2-Variablen-MBA-Identitäten** (mit Erkennung von `2*x`, `x*2`, `x << 1`, `x + x` in beliebiger Operandenreihenfolge):
  - `(a + b) - 2*(a & b) -> a ^ b`, `(a | b) - (a & b) -> a ^ b`, `(a | b) & ~(a & b) -> a ^ b`
  - `2*(a | b) - (a ^ b) -> a + b`, `(a | b) + (a & b) -> a + b`, `(a ^ b) + 2*(a & b) -> a + b`
  - `(~a | b) - (~a) -> a & b` (allgemein `(x | y) - x -> ~x & y`), `(a + b) - (a | b) -> a & b`, `a - (a & ~b) -> a & b`
  - `(a & ~b) + b -> a | b`, `(a + b) - (a & b) -> a | b`, `(a ^ b) + (a & b) -> a | b`

*(In der ersten Entwurfsrunde blockierte ein Bug in `_match_mba_add()` die Regel `(a & ~b) + b -> a | b`, weil `p_and` fälschlich aus `second` statt `first` gelesen wurde — nach der Umstellung auf `p_and_first` kollabierte `bitwise_f1` direkt von `6` auf `3` Knoten.)*

---

## 3. Generiertes SSA LLVM IR (`.ll`)

### 3.1 [out/pure_mix.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/pure_mix.ll)

```llvm
; Automatisch geliftet von re_lab/mini_lifter.py aus: pure_mix.trace
; Pipeline: Trace (T') -> Symbolische Stack-VM -> MBA-Fixpunkt -> CFG-Merge -> SSA LLVM IR
declare i32 @llvm.fshl.i32(i32, i32, i32)

define i32 @vm_pure_mix(i32 %arg0) {
entry: ; pure_mix.trace | guard: entry
  %v0 = xor i32 %arg0, 2747636419
  %v1 = call i32 @llvm.fshl.i32(i32 %v0, i32 %v0, i32 7)
  %v2 = add i32 %v1, 2654435769
  ret i32 %v2
}
```

*(Dezimalkonstanten: `2747636419 = 0xa3c59ac3`, `2654435769 = 0x9e3779b9`.)*

### 3.2 [out/bitwise_func.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/bitwise_func.ll)

```llvm
; Automatisch geliftet von re_lab/mini_lifter.py aus: bitwise_f0.trace, bitwise_f1.trace, bitwise_f2.trace
; Pipeline: Trace (T') -> Symbolische Stack-VM -> MBA-Fixpunkt -> CFG-Merge -> SSA LLVM IR
define i32 @vm_bitwise_func(i32 %arg0, i32 %arg1, i32 %arg2) {
entry: ; OP_JZ @ 0x0021 -> vbraddr 0x0061
  %cmp0 = icmp eq i32 %arg2, 0
  br i1 %cmp0, label %bb_0061, label %bb_0026
bb_0061: ; bitwise_f0.trace | guard: arg2 == 0x00000000
  %v1 = and i32 %arg0, %arg1
  br label %merge_00ae
bb_0026: ; OP_JZ @ 0x002e -> vbraddr 0x0088
  %cmp2 = icmp eq i32 %arg2, 1
  br i1 %cmp2, label %bb_0088, label %bb_0039
bb_0088: ; bitwise_f1.trace | guard: arg2 != 0x00000000 && arg2 == 0x00000001
  %v3 = or i32 %arg0, %arg1
  br label %merge_00ae
bb_0039: ; bitwise_f2.trace | guard: arg2 != 0x00000000 && arg2 != 0x00000001
  %v4 = xor i32 %arg0, %arg1
  br label %merge_00ae
merge_00ae: ; gemeinsamer OP_RET-Join
  %ret5 = phi i32 [ %v1, %bb_0061 ], [ %v3, %bb_0088 ], [ %v4, %bb_0039 ]
  ret i32 %ret5
}
```

---

## 4. Verifikation ([test_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_lifter.py))

```text
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_lifter.py -v
Ran 5 tests in 0.472s — OK
```

| Test | Umfang | Ergebnis |
| :--- | :--- | :---: |
| `test_01_pure_mix_reduction_and_equivalence` | `raw > 50 → 7` Knoten, Trace `0x12345678 → 0x971dd791`, 8 Randwerte + **2.000** Zufallswerte (Raw-AST vs. Simplifier vs. Referenz) | `ok` |
| `test_02_bitwise_reduction_and_equivalence` | Alle 3 Pfade exakt `and`/`or`/`xor` (`3` Knoten), **2.000** Zufallstupel `(a, b)` pro Pfad | `ok` |
| `test_03_general_mba_identities_without_hardcoding` | 13 allgemeine MBA-/Algebra-Testfälle (inkl. vertauschter Operanden, `shl 1`, Opaque Zero, `~~x`, Assoziativ-Folding) | `ok` |
| `test_04_ssa_validator_and_ir_interpreter_on_outputs` | Strenger SSA-Validator (Single Assignment, iterative Dominator-Analyse, exakte `phi`-Predecessors, Terminators) + direkter Python-Interpreter auf dem **Text** von `pure_mix.ll` und `bitwise_func.ll` (**2.000** Zufallswerte je Funktion + Trace-Werte + Randwerte) | `ok` |
| `test_05_rotate_mode_shifts_and_cli_json` | `--rotate-mode shifts` (`shl`/`lshr`/`or` ohne `@llvm.fshl.i32`, SSA-validiert, 2.000 Zufallswerte) + CLI-Test `--traces/--out/--func/--json` | `ok` |

---

## 5. Grenzen im Vergleich zu Triton, Z3 und LLVM `opt`

| Aspekt | `mini_lifter.py` (Stdlib-Demo) | Produktive Stack (`Triton` + `Z3` + `LLVM opt`) |
| :--- | :--- | :--- |
| **MBA-Äquivalenz** | Feste, sounde Rewrite-Regeln (Fixpunkt über 2-Variablen-Identitäten) | SMT-Synthese/Beweis (Z3) + `msynth`/`SiMBA`/Katalog-Synthese für beliebige nicht-lineare bzw. $k$-Variablen-MBAs |
| **CFG-Rekonstruktion** | Baumförmiger Merge aus beobachteten `OP_CMP`/`OP_JZ`-Pfaden (`vbraddr`); erfordert beide Richtungen je Branch | Automatisches Pfad-Flipping per SMT-Solver, Schleifen-Erkennung (`Back-Edges`), `Switch`/Jump-Tables, indirekte Calls |
| **Speicher & Seiteneffekte** | Reines Register-/Stack-Modell (`r0..r7`, kein Heap/Memory Aliasing) | Symbolischer Byte-Speicher (Array-Theorie/Alias-Analyse), Aufrufkonventionen und API-Side-Effects |
| **IR-Optimierung & Validierung** | Eigener Minimal-SSA-Validator & Interpreter (aktuell kein `llvm-as`/`opt` auf dem Host installiert) | Echte Typ-/Verifier-Prüfung per `opt -passes=verify,instcombine,simplifycfg` und Rückkompilierung via `llc`/`clang` |
