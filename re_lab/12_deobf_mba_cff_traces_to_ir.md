# RE-Lab Welle 5: End-to-End Deobfuskation — MBA- & CFF-x64-Traces → minimales SSA LLVM IR

Dieses Dokument beschreibt den End-to-End-Deobfuskator [mba_trace_deobf.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mba_trace_deobf.py) und die Testsuite [test_mba_trace_deobf.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_mba_trace_deobf.py). Ohne Funktionsnamen-Hardcoding werden echte, mit MinGW-w64 GCC `-O1` kompilierte MBA-, CFF-, Jump-Table- und Opaque-Predicate-Traces aus `re_lab/obf_bench.dll` (`T'` bis **`2.486`** x64-Schritte, bis **`186` Billionen** rohe AST-Baumknoten!) auf minimales, typisiertes **SSA LLVM IR** reduziert.

> **Abgrenzung:** Ausschließlich eigene Artefakte (`re_lab/obf_bench.dll` / `re_lab/traces/obf_*.trace`), Python-3-Standardbibliothek (plus lesender Import von `emu_obf_trace.py` für den Live-Trace von `cff_mix`), kein `pip`-Install, kein VMProtect-Disassembly, keine `__pycache__`-Reste.

---

## 1. Kollaps-Ergebnisse (`T'` → Raw-AST → Simplified-AST → SSA LLVM IR)

| Ziel / Quelle | `T'` (x64-Schritte) | CFF-Iters / JT-Disp. | Raw-AST (Tree / DAG) | Vereinfachter AST (Tree / DAG) | Tree-Kollaps / DAG-Red. | Fixpunkt-Iters | IR-Insn | `T' → IR` Reduktion | Ergebnis (`match`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`obf_mba_bitwise_f0`** ([trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/obf_mba_bitwise_f0.trace)) | `34` | `0 / 0` | `159 / 43` | **`5 / 5`** | `31,8×` / `−88,4 %` | `3` | **`4`** | **−88,24 %** (`8,50×`) | `0xf00000` (`True`) |
| **`obf_cff_bitwise_f0`** ([trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/obf_cff_bitwise_f0.trace)) | **`713`** | `3 / 2` | `221 / 53` | **`5 / 5`** | `44,2×` / `−90,6 %` | `3` | **`4`** | **−99,44 %** (`178,25×`) | `0xf00000` (`True`) |
| **`obf_mba_mix`** ([trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/obf_mba_mix.trace), Statistik) | `676` | `0 / 0` | `186.344.320.704.899 / 877` | **`359 / 52`** | **`5,19×10¹¹×`** / `−94,1 %` | `4` | **`39`** | **−94,23 %** (`17,33×`) | `0xb45b88f5` (`True`) |
| **`obf_cff_mix`** (`live:cff_mix` via `emu_obf_trace.py`) | **`2.486`** | `8 / 7` | `177.922.635.990.757 / 858` | **`351 / 50`** | **`5,07×10¹¹×`** / `−94,2 %` | `4` | **`37`** | **−98,51 %** (`67,19×`) | `0xb45b88f5` (`True`) |

**Bemerkenswerte Beobachtungen:**
- **`obf_cff_mix`** kollabiert von **`2.486`** x64-Schritten (inkl. `8` CFF-Dispatcher-Iterationen, `7` `.rdata`-Jump-Table-Sprüngen und `21` verschachtelten `mba_xor32`-Aufrufen) auf exakt **`351 / 50 / 37`** — identische AST-Tree-, DAG- und IR-Größe wie das völlig unobfuskierte [out/win_fn04_from_trace.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/win_fn04_from_trace.ll)!
- **`obf_mba_mix`** liegt mit `39` statt `37` IR-Instruktionen exakt `2` Instruktionen höher, weil GCC `-O1` bei `mba_mix` modulo $2^{32}$ den Term `poly - q * 0xFFFFFFFB` als `poly + q * 5` (mit `trunc`/`zext`) kodierte — mathematisch identisch (`5 ≡ −0xFFFFFFFB mod 2³²`).
- **Hash-Consing als Performance-Schlüssel:** Ohne Hash-Consing explodierten `hash()`/`__eq__()`/`sort_key()` bei der `186`-Billionen-Baumtiefe von `mba_mix`/`cff_mix` exponentiell. Mit internierten `Expr`-Knoten (`nid: int`, `O(1)`-Identitätsgleichheit `a is b`, `O(1)`-`sort_key()`) laufen alle 4 Targets + die komplette `unittest`-Suite in **`0,387 s`**.

---

## 2. Pipeline & angewandte allgemeine Rewrite-Regeln

1. **Konkret-indiziertes Stack-Memory-Tracking (`[rsp+disp]`):** Jeder Stack-Schreibzugriff (inkl. verschachtelter `mba_xor32`-Calls mit getrennten Frames) landet unter der aus `r:` berechneten effektiven Adresse `ea` in `sym_mem`. Konstante `.rdata`-Lesungen (Jump-Tables `0x200005050`/`0x20000506c`) werden direkt aus dem PE-Image als `Const` geladen.
2. **Automatisches Eliminieren von CFF-State, Jump-Tables & Opaque Predicates:**
   - Konstante State-Werte, `movsxd`, `sbb`, `sete`/`setne` und `cmove` werden bei auflösbaren Operanden exakt ausgewertet; nicht ins finale `RAX` fließende Dispatcher-Schleifen und Decoy-Pfade verschwinden automatisch beim Rückgriff auf `regs["rax"]` am Top-Level-`ret`.
   - `((x * (x + 1)) & 1) -> 0` (`OPQ_EVEN_PROD`), `(y | ~y) -> mask` (`OPQ_TAUT_OR_NOT`) und `cmp ((x * x) & 3), 2 -> ZF=0` (`OPQ_SQ_MOD4_NE2`, in `obf_cff_mix` explizit `opaque_folded=2`; die übrigen Prädikate fallen bereits beim Constant Folding in `simplify_expr()` weg).
   - Nicht-triviale Pfadbedingungen bleiben transparent als Header-Kommentar erhalten (`trunc32(arg2) == 0x0`, `arg0 >= arg1`).
3. **Algebraischer & MBA-Fixpunkt-Simplifier (mod $2^{32}$ und $2^{64}$, `3–4` Iterationen):**
   - **Boolean / Algebra:** `~~x → x`, `x & ~x → 0`, `x | ~x → mask`, `x + ~x → mask` (Opaque Zero), `x ^ x → 0`, `x - x → 0`, Absorption, De Morgan `~(~x | ~y) → x & y`, assoziatives Konstantenfalten, `zext`/`trunc`-Roundtrip-Elimination.
   - **2-Variablen-MBA:** `(a + b) - 2*(a & b) → a ^ b`, `2*(a | b) - (a ^ b) → a + b`, `(a | b) - (a & b) → a ^ b`, `(~a | b) - (~a) → a & b`, `(a & ~b) + b → a | b`, `(a & ~b) + (~a & b) → a ^ b`, `(a | b) - (~a & b) → a`, `(a + b) - (a | b) → a & b`, `(a + b) - (a & b) → a | b`.
   - **3 Schlüsselmuster aus GCC-`-O1`-`mba_xor32`:** `a + (~b + 1) → a - b` (Zweierkomplement-Negation), `a ^ (~a & b) → a | b` (disjunktes XOR → OR) und `2*x - x → x` — diese 3 allgemeinen Regeln kollabierten `obf_cff_mix.ll` von `89` auf **`37` IR-Instruktionen**!

---

## 3. Generierte SSA-LLVM-IR-Artefakte

### 3.1 [out/obf_mba_bitwise_f0.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/obf_mba_bitwise_f0.ll) (`34 → 4` Insn)

```llvm
; Deobfuskiert von re_lab/mba_trace_deobf.py aus obf_mba_bitwise_f0.trace (T'=34 x64-Schritte)
; Pipeline: Trace -> [rsp]-SymMem + CFF/Opaque-Drop -> MBA-Fixpunkt -> CSE -> SSA LLVM IR
define i32 @obf_mba_bitwise_f0(i64 %arg0, i64 %arg1) {
entry: ; kollabiert von 34 Instruktionen (0 CFF-Iters, 0 JT-Dispatches)
  %v0 = trunc i64 %arg0 to i32
  %v1 = trunc i64 %arg1 to i32
  %v2 = and i32 %v0, %v1
  ret i32 %v2
}
```

### 3.2 [out/obf_cff_bitwise_f0.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/obf_cff_bitwise_f0.ll) (`713 → 4` Insn)

```llvm
; Deobfuskiert von re_lab/mba_trace_deobf.py aus obf_cff_bitwise_f0.trace (T'=713 x64-Schritte)
; Pipeline: Trace -> [rsp]-SymMem + CFF/Opaque-Drop -> MBA-Fixpunkt -> CSE -> SSA LLVM IR
; Pfadbedingung (Trace): trunc32(arg2) == 0x0 (jne 0x200001bc9 @ 0x200001b84)
define i32 @obf_cff_bitwise_f0(i64 %arg0, i64 %arg1) {
entry: ; kollabiert von 713 Instruktionen (3 CFF-Iters, 2 JT-Dispatches)
  %v0 = trunc i64 %arg0 to i32
  %v1 = trunc i64 %arg1 to i32
  %v2 = and i32 %v0, %v1
  ret i32 %v2
}
```

### 3.3 [out/obf_cff_mix.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/obf_cff_mix.ll) (`2.486 → 37` Insn)

Vollständig bereinigtes `fn04`/`clean_mix`-Äquivalent (`arg0 >= arg1`, `sub`, `lshr`, `xor`, `mul`, `mul i128` Magic-Multiplier `% 0xFFFFFFFB`, Byte-Swap `0x00FF00FF`/`0xFF00FF00`, `mul 0x45d9f3b`, `xor`, `ret`) — exakt dieselben `37` Instruktionen wie [out/win_fn04_from_trace.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/win_fn04_from_trace.ll).

---

## 4. Verifikation ([test_mba_trace_deobf.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_mba_trace_deobf.py))

```text
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_mba_trace_deobf.py -v
Ran 3 tests in 0.387s — OK
```

| Test | Geprüfter Umfang | Ergebnis |
| :--- | :--- | :---: |
| `test_01_mba_and_cff_bitwise_f0_collapse_and_1000_tuples` | Typ-SSA-Validator auf beiden `.ll`, `<= 5` Insn (`4`), keine Rest-Ops (`xor`/`sub`/`add`/`or`/`mul`), `0xf00000` + **1.000** zufällige 64-Bit-Paare + `4` Randwerte | `ok` |
| `test_02_cff_mix_collapse_and_1000_tuples` | Typ-SSA-Validator, `<= 50` Insn (`37`), `0xb45b88f5` + **1.000** zufällige 64-Bit-Tupel (`total >= free`) + `5` Randwerte gegen `ref_fn04` und `win_fn04_from_trace.ll` | `ok` |
| `test_03_suite_metrics_and_general_rewrite_rules` | Alle 4 Suite-Ziele `match=True`, `cff_mix` Raw-Tree `> 10¹² → 351` (`37` IR), `cff_bitwise_f0` `713 → 4`, `5` allgemeine Rewrite-Regel-Direkttests | `ok` |

---

## 5. Parallelen zum `hackyboiz`-Ansatz

| `hackyboiz`-Baustein | Entsprechung in `re_lab` (Wellen 1–5) |
| :--- | :--- |
| `T' = T + VM(T)` auf fremder VM-Trace | `obf_cff_bitwise_f0` (`713` Schritte) & `live:cff_mix` (`2.486` Schritte) auf eigener `obf_bench.dll` |
| Stack-/Register-Emulation (`r:`/`i:`) | `ObfBenchEmulator` (`emu_obf_trace.py`) + konkret-indiziertes `[rsp]`-SymMem in `mba_trace_deobf.py` |
| Triton-AST + Simplifikation | Hash-gekonster `Expr`-DAG (`O(1)` Interning) + Fixpunkt-MBA-Rewriting (`177,9 Bill. → 351`) |
| SSA-LLVM-IR-Ausgabe | CSE-dedupliziertes `.ll` (`4` bzw. `37` Insn), typ-validiert und per Interpreter auf `1.000+` Vektoren bewiesen |
| Nächster Schritt für Multi-Path | Kombination mit `vbraddr`-Pfad-Merging (wie in [mini_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mini_lifter.py)) und Z3/SMT für beliebige nicht-lineare MBAs |
