# 15 – Multi-Trace-CFG-Merge und LLVM-IR-Rekonstruktion (`cff_bitwise`)

Dieser Bericht dokumentiert den Abschluss von **RE-Lab Welle 6** für die verzweigte CFF+MBA-Funktion `cff_bitwise` in unserer eigenen Lehr-DLL `re_lab/obf_bench.dll`:
Alle drei Live-Ausführungspfade (`flag=0`, `flag=1`, `flag=2`; zusammen **2.670 x86-64-Schritte**) werden über [`emu_obf_trace.py`](emu_obf_trace.py) emuliert, einzeln durch [`mba_trace_deobf.py`](mba_trace_deobf.py) algebraisch deobfuskiert, generisch anhand ihrer symbolischen Verzweigungsbedingungen (`cmp`/`test` + `Jcc`) zu einem binären Entscheidungsbaum verschmolzen und als **einheitliches typisiertes SSA LLVM IR** ([`out/obf_cff_bitwise_merged.ll`](out/obf_cff_bitwise_merged.ll)) sowie als **rekonstruiertes C11-Pseudo-C** (`--emit-c`) ausgegeben.

> **Abgrenzung:** Alle Analysen laufen rein lokal mit der Python-3-Standardbibliothek auf unserem eigenen Kompilat `re_lab/obf_bench.dll` (`target_base=0x200000000`). Keine echten DLLs/SOs werden nativ ausgeführt, keine VMProtect-Binaries analysiert, und [`mba_trace_deobf.py`](mba_trace_deobf.py) sowie [`emu_obf_trace.py`](emu_obf_trace.py) bleiben unverändert (Read-only-Importe).

---

## 1. Artefakte dieser Welle

| Datei | Größe | Zeilen | Zweck |
|---|---:|---:|---|
| [`cff_multi_trace_merge.py`](cff_multi_trace_merge.py) | 40.696 B | 1.035 | Multi-Trace-Orchestrator, generische Guard-Extraktion, Entscheidungsbaum-Merge, SSA-IR- und Pseudo-C-Emitter (`--emit-c`, `--json`, `--out`, `--out-c`) |
| [`test_cff_merge.py`](test_cff_merge.py) | 9.674 B | 246 | `unittest`-Suite (strenge SSA-/Dominator-/Phi-Prüfung, 1.500 deterministische Zufallsvektoren, Randwerte, Fehlerfälle, CLI-Modi) |
| [`out/obf_cff_bitwise_merged.ll`](out/obf_cff_bitwise_merged.ll) | 1.599 B | 30 | Verschmolzenes Multi-Branch-SSA-LLVM-IR (6 Basic Blocks, 1 `phi i32`, 15 IR-Instruktionen) |
| [`15_multi_trace_cfg_and_llvm_merge.md`](15_multi_trace_cfg_and_llvm_merge.md) | — | — | Dieser Bericht |

---

## 2. Pipeline-Architektur

1. **Live-Trace-Erfassung:** `ObfBenchEmulator.run_obf("cff_bitwise", [0xF0F0AA55, 0x0FF055AA, flag], record_trace=True)` liefert für `flag ∈ {0, 1, 2}` das `r:`/`i:`-Trace-Format direkt im Speicher.
2. **Einzelpfad-MBA-Deobfuskierung:** Jeder Trace läuft unverändert durch `mba_trace_deobf.deobfuscate_trace(...)` (Hash-consed AST-DAG, `[rsp]`-indiziertes `sym_mem`, Fixpunkt-Vereinfachung mod $2^{32}$ / $2^{64}$).
3. **Generische Guard-Extraktion (`extract_symbolic_guards`):** Ein zweiter symbolischer Durchlauf **ohne Argument-Spezialisierung** verfolgt `cmp`/`test` + `je`/`jne`/`ja`/`jae`/`jb`/`jbe` über den gesamten Trace und normalisiert nicht-konstante, nicht-opake Bedingungen auf kanonische `GuardKey(jcc_addr, cmp_addr, pred ∈ {"eq","ult"}, lhs, rhs)`-Schlüssel. Kein Funktionsname, keine feste Stack-Adresse und kein Konstantenwert (`0`/`1`/`2`) ist hartkodiert.
4. **Entscheidungsbaum-Merge (`build_decision_tree`):** Rekursives Splitting der Pfadmenge am jeweils frühesten gemeinsamen `GuardKey`, der echte `True`-/`False`-Teilmengen erzeugt. Widersprüchliche oder nicht trennbare Pfade brechen laut mit `ValueError` ab.
5. **Entry-CSE & Codegen:** Gemeinsame Argument-Casts (`trunc i64 %arg0..%arg2 to i32`) werden in `entry` gehoistet, sodass sie alle Verzweigungen dominieren. Das Ergebnis wird sowohl als gültiges SSA-LLVM-IR (Label-Syntax kompatibel mit [`test_x64_lifter.py`](test_x64_lifter.py)) als auch über `--emit-c` als kompilierbares C11-Pseudo-C ausgegeben.

---

## 3. Kennzahlen: Einzelpfade vs. Multi-Trace-Merge

Eingabekonstanten der Live-Emulation: `a = 0xF0F0AA55`, `b = 0x0FF055AA`.

| Pfad | x64-Schritte ($T'$) | Eindeutige Adressen | Helper-Calls | CFF-Iters | JT-Dispatches | CFF-Zustandsfolge | AST Tree (roh → simp) | AST DAG (roh → simp) | Fixpunkt-Iters | Ergebnis (`RAX`) | Vereinfachter Ausdruck |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---|---|
| `flag=0` | 713 | 200 | 6 | 3 | 2 | `ST_ENTRY → ST_AND → ST_EXIT` (`[0, 2, 7]`) | 221 → 5 (`-97,74 %`) | 53 → 5 (`-90,57 %`) | 3 | `0x00f00000` | `(and32 trunc32(arg0) trunc32(arg1))` |
| `flag=1` | 948 | 226 | 8 | 4 | 3 | `ST_ENTRY → ST_CHK_F1 → ST_OR → ST_EXIT` (`[0, 1, 3, 7]`) | 442 → 5 (`-98,87 %`) | 66 → 5 (`-92,42 %`) | 3 | `0xfff0ffff` | `(or32 trunc32(arg0) trunc32(arg1))` |
| `flag=2` | 1.009 | 188 | 9 | 4 | 3 | `ST_ENTRY → ST_CHK_F1 → ST_XOR → ST_EXIT` (`[0, 1, 4, 7]`) | 3.499 → 5 (`-99,86 %`) | 145 → 5 (`-96,55 %`) | 4 | `0xff00ffff` | `(xor32 trunc32(arg0) trunc32(arg1))` |
| **Summe / Merge** | **2.670** | — | **23** | **11** | **8** | **3 Pfade + 1 `phi`-Join** | **4.162 → 15 (`-99,64 %`, 277,5×)** | **264 → 15 (`-94,32 %`, 17,6×)** | — | **3/3 `match`** | **15 LLVM-IR-Insts (`-99,44 %`, 178,0×)** |

### Vergleich: Einzelpfad-IR vs. Multi-Branch-Merge

| Artefakt | Quell-Schritte | IR-Instruktionen | Reduktion | Parameter | Abdeckung |
|---|---:|---:|---:|---|---|
| [`out/obf_cff_bitwise_f0.ll`](out/obf_cff_bitwise_f0.ll) (Welle 5) | 713 | 4 | `-99,44 %` | `(i64 %arg0, i64 %arg1)` | Nur `flag=0` (`arg2` eliminiert) |
| [`out/obf_cff_bitwise_merged.ll`](out/obf_cff_bitwise_merged.ll) (Welle 6) | **2.670** | **15** | **`-99,44 %`** | `(i64 %arg0, i64 %arg1, i64 %arg2)` | **Alle 3 Zweige (`0`, `1`, `else`)** |

---

## 4. Zurückgewonnene Guards und opake Prädikate

### 4.1 Nicht-triviale Verzweigungsbedingungen (Guards)

| Rang | `cmp`-Adresse | `Jcc`-Adresse | Normalisierte Bedingung | `flag=0` | `flag=1` | `flag=2` |
|---:|---|---|---|---|---|---|
| 0 | `0x200001b7c` | `0x200001b84` | `trunc32(arg2) == 0x0` | `True` (`jne taken=0`) | `False` (`jne taken=1`) | `False` (`jne taken=1`) |
| 1 | `0x200001c01` | `0x200001c09` | `trunc32(arg2) == 0x1` | *(nicht erreicht)* | `True` (`je taken=1`) | `False` (`je taken=0`) |

> **Hinweis zu `mba_trace_deobf.py`:** Der bestehende Ein-Pfad-Deobfuskator protokolliert `guards` nur für `jne taken=0` (daher in `flag=0` befüllt, in `flag=1` und `flag=2` leer `[]`). Durch `extract_symbolic_guards` in [`cff_multi_trace_merge.py`](cff_multi_trace_merge.py) werden beide Entscheidungsstellen vollständig und ohne Eingriff in [`mba_trace_deobf.py`](mba_trace_deobf.py) zurückgewonnen.

### 4.2 Einordnung der opaken Prädikate (`mba_trace_deobf` vs. `extract_symbolic_guards`)

In [`obf_bench.c`](obf_bench.c) liegen entlang der drei Pfade **8** Quellcode-Aufrufe von `opq_*` (`flag=0`: 2, `flag=1`: 3, `flag=2`: 3). Die beiden Zähler messen unterschiedliche Ebenen:

- **`opaque_folded_mba_deobf = 2`** (`flag=0`: 0, `flag=1`: 1, `flag=2`: 1): zählt nur die Stellen, an denen `flag_is_opaque_zf()` direkt auf `sa == sb` oder `_is_square_mod4_ne2` trifft. Algebraisch bereits zu Konstanten kollabierte Terme wie `(x*(x+1)) & 1 -> 0` oder `x | ~x -> 0xFFFFFFFF` werden vorher innerhalb von `simplify_expr()` gefaltet und erscheinen dort nicht als Treffer.
- **`opaque_sites_detected = 10`** (`flag=0`: 3, `flag=1`: 3, `flag=2`: 4): zählt zusätzlich jede Stelle, an der ein ursprünglich `Arg`-abhängiger Vergleichsoperand ohne Spezialisierung zu einer Konstanten vereinfacht wird (`const_folded_from_sym`):
  - `flag=0`: `0x200001bab` (`sbb`), `0x200001d1f` (`sete`), `0x200001d5c` (`ja` — Dispatcher `cmp eax, 0x6`)
  - `flag=1`: `0x200001be1` (`setne`), `0x200001c6f` (`sete`, `sq_mod4_ne2`), `0x200001d5c` (`ja` — branchloses `opq_even_prod(result)` in `ST_OR`)
  - `flag=2`: `0x200001be1` (`setne`), `0x200001d5c` (`ja` — `ST_CHK_F1 -> ST_XOR`), `0x200001ece` (`setne`, `sq_mod4_ne2`), `0x200001d5c` (`ja` — `ST_XOR -> ST_EXIT`)

Die zusätzlichen zwei Fundstellen gegenüber den 8 Quellaufrufen entstehen an `0x200001d5c`, weil der von den opaken Prädikaten gespeiste, symbolische CFF-Zustand `st` erst am Dispatcher-Vergleich `cmp eax, 0x6` algebraisch auf den konkreten Zustandswert (z. B. `ST_EXIT = 7`) zusammenfällt.

---

## 5. Verschmolzener Kontrollflussgraph (CFG)

```mermaid
flowchart TD
    E["entry: trunc a, b, f -> i32<br/>icmp eq i32 %t2, 0"]
    E -- "true (flag=0)" --> B0["if_eq0: %v0 = and i32 %t0, %t1<br/>(713 x64: ST_ENTRY -> ST_AND -> ST_EXIT)"]
    E -- "false (flag!=0)" --> C1["chk_eq1:<br/>icmp eq i32 %t2, 1"]
    C1 -- "true (flag=1)" --> B1["if_eq1: %v1 = or i32 %t0, %t1<br/>(948 x64: ST_ENTRY -> ST_CHK_F1 -> ST_OR -> ST_EXIT)"]
    C1 -- "false (else / flag=2)" --> B2["else: %v2 = xor i32 %t0, %t1<br/>(1.009 x64: ST_ENTRY -> ST_CHK_F1 -> ST_XOR -> ST_EXIT)"]
    B0 --> M["merge:<br/>%ret = phi i32 [ %v0, %if_eq0 ], [ %v1, %if_eq1 ], [ %v2, %else ]<br/>ret i32 %ret"]
    B1 --> M
    B2 --> M
```

Alle CFF-Dispatcher-Schleifen (`0x200001d54`–`0x200001d6b`), die Jump-Table-Indirektion (`0x200005050`), die unerreichbaren Köderblöcke (`ST_BOGUS_A`, `ST_BOGUS_B`) sowie sämtliche MBA-Helferaufrufe sind vollständig eliminiert.

---

## 6. Vollständige Ausgaben

### 6.1 [`re_lab/out/obf_cff_bitwise_merged.ll`](out/obf_cff_bitwise_merged.ll)

```llvm
; Multi-Trace-Merge von re_lab/cff_multi_trace_merge.py aus re_lab/obf_bench.dll (cff_bitwise)
; Pfade: flag=0 (713), flag=1 (948), flag=2 (1009) -> gesamt 2670 x64-Schritte -> 15 LLVM-IR-Instruktionen
; Pipeline: Live-Traces -> mba_trace_deobf -> Guard-Decision-Tree -> CSE/SSA LLVM IR
; Pfadbedingungen:
;  if_eq0: trunc32(arg2) == 0x0 -> (and32 trunc32(arg0) trunc32(arg1)) [ST_ENTRY -> ST_AND -> ST_EXIT]
;  if_eq1: trunc32(arg2) != 0x0 && trunc32(arg2) == 0x1 -> (or32 trunc32(arg0) trunc32(arg1)) [ST_ENTRY -> ST_CHK_F1 -> ST_OR -> ST_EXIT]
;  else: trunc32(arg2) != 0x0 && trunc32(arg2) != 0x1 -> (xor32 trunc32(arg0) trunc32(arg1)) [ST_ENTRY -> ST_CHK_F1 -> ST_XOR -> ST_EXIT]
define i32 @obf_cff_bitwise_merged(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; Guard @ 0x200001b84 (cmp @ 0x200001b7c): trunc32(arg2) == 0x0
  %t0 = trunc i64 %arg0 to i32
  %t1 = trunc i64 %arg1 to i32
  %t2 = trunc i64 %arg2 to i32
  %c0 = icmp eq i32 %t2, 0
  br i1 %c0, label %if_eq0, label %chk_eq1
if_eq0: ; flag=0 (713 Schritte) | ST_ENTRY -> ST_AND -> ST_EXIT
  %v0 = and i32 %t0, %t1
  br label %merge
chk_eq1: ; Guard @ 0x200001c09 (cmp @ 0x200001c01): trunc32(arg2) == 0x1
  %c1 = icmp eq i32 %t2, 1
  br i1 %c1, label %if_eq1, label %else
if_eq1: ; flag=1 (948 Schritte) | ST_ENTRY -> ST_CHK_F1 -> ST_OR -> ST_EXIT
  %v1 = or i32 %t0, %t1
  br label %merge
else: ; flag=2 (1009 Schritte) | ST_ENTRY -> ST_CHK_F1 -> ST_XOR -> ST_EXIT
  %v2 = xor i32 %t0, %t1
  br label %merge
merge: ; gemeinsamer Exit-Join (3 Pfade)
  %ret = phi i32 [ %v0, %if_eq0 ], [ %v1, %if_eq1 ], [ %v2, %else ]
  ret i32 %ret
}
```

### 6.2 Rekonstruiertes Pseudo-C (`cff_multi_trace_merge.py --emit-c`)

```c
/* Rekonstruiertes Pseudo-C von re_lab/cff_multi_trace_merge.py aus re_lab/obf_bench.dll (cff_bitwise) */
/* Quelle: 3 Live-Traces (flag=0: 713, flag=1: 948, flag=2: 1009; gesamt 2670 x64-Schritte -> 15 LLVM-IR-Insts) */
#include <stdint.h>

uint32_t obf_cff_bitwise_merged(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    if ((uint32_t)arg2 == 0u) {
        return (uint32_t)arg0 & (uint32_t)arg1;
    } else if ((uint32_t)arg2 == 1u) {
        return (uint32_t)arg0 | (uint32_t)arg1;
    } else {
        return (uint32_t)arg0 ^ (uint32_t)arg1;
    }
}
```

Ein isolierter Syntax-Check via `gcc -std=c11 -Wall -Wextra -Werror -fsyntax-only -x c -` lief ohne Warnungen oder Fehler durch (`GCC SYNTAX OK`).

---

## 7. Verifikation

Aufruf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_cff_merge.py -v`

| Testfall | Geprüfte Invariante | Ergebnis |
|---|---|---|
| `test_01_merged_ir_ssa_structure_and_reproducibility` | `parse_llvm_ir` + `validate_typed_ssa` (Dominatoren, Typen, exakte `phi`-Vorgänger), Blockfolge `entry → if_eq0 → chk_eq1 → if_eq1 → else → merge`, 15 IR-Instruktionen (`<= 20`), keine CFF-/MBA-/Opaque-Reste, byte-exakte Reproduzierbarkeit gegen Live-Merge | `ok` |
| `test_02_semantic_equivalence_edges_and_1500_random` | Konkrete Trace-Resultate (`0x00f00000`, `0xfff0ffff`, `0xff00ffff`), 13 Randwerte inkl. gesetzter oberer 32 Bits in `arg0/arg1/arg2` sowie **1.500 deterministische 64-Bit-Zufallstupel** (`Random(2026122006)`) mit `flag`-Zyklus `{0, 1, 2, 3, 42, 0xFFFFFFFF}` | `ok` |
| `test_03_live_metrics_guards_and_error_handling` | Exakte Live-Kennzahlen (`2.670` Schritte, `11` CFF-Iters, `8` JT-Dispatches, Tree `221/442/3499 → 5`, DAG `53/66/145 → 5`), zurückgewonnene Guards (`0x200001b84`, `0x200001c09`) und `ValueError` bei untrennbaren Pfaden | `ok` |
| `test_04_cli_emit_c_and_json_modes` | CLI `--emit-c` sowie `--json --out <tmp> --out-c <tmp>`, SSA-Validierung der temporären `.ll` und Gleichheit der `.c`-Ausgabe | `ok` |

Gesamtergebnis: **`Ran 4 tests in 1.211s — OK`**.

---

## 8. Grenzen und Ausblick

- **Nicht beobachtete Pfade:** Ein Multi-Trace-Merge kann prinzipiell nur Zweige modellieren, die durch die bereitgestellten Traces tatsächlich ausgeführt wurden. Für `cff_bitwise` decken `flag ∈ {0, 1, 2}` alle erreichbaren Nutzpfade ab (`flag >= 2` landet im selben `else`-Zweig), die negierten Köderblöcke `ST_BOGUS_A`/`ST_BOGUS_B` sind durch opake Prädikate statisch unerreichbar.
- **Keine automatische Pfad-Exploration:** Die Eingabe-`flags` (`0,1,2`) werden manuell über `--flags` vorgegeben. Ein automatischer SMT-gestützter Pfad-Flipper (z. B. Negation von `trunc32(arg2) == 0` → `flag=1`, danach `!= 1` → `flag=2`) wäre der nächste logische Schritt bei unbekannten Funktionen.
- **Baum statt allgemeinem Schleifen-CFG:** Der aktuelle Entscheidungsbaum ist auf azyklische Verzweigungen ausgelegt. Bei echten Rücksprungkanten/Schleifen müsste stattdessen ein Graph-Merge mit Backedge-Header-`phi`-Knoten (wie in [`x64_ir_lifter.py`](x64_ir_lifter.py)) eingesetzt werden.
- **Unbekannte/dynamische Prädikate und Heap-Alias:** Speicherzugriffe sind aktuell auf konkrete `[rsp]`-Stack-Slots und `.rdata`-Konstanten beschränkt; komplexe Heap-Strukturen oder indizierte Lookup-Tables erfordern eine erweiterte Memory-SSA-Abstraktion.
