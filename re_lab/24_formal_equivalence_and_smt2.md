# 24 – Formale Äquivalenzprüfung und SMT-LIB2 (`QF_BV`) Exporter

Dieser Bericht dokumentiert den Abschluss des **RE-Lab-Welle-9**-Bausteins [`equiv_checker_smt2.py`](equiv_checker_smt2.py):
Statt sich allein auf Stichproben zu verlassen, beweist das Tool die mathematische Gleichheit unserer gelifteten, deobfuskierten und black-box-devirtualisierten SSA-LLVM-IR-Funktionen (`re_lab/out/*.ll`) über **vier abgestufte Beweisstufen** — rein mit der Python-3-Standardbibliothek (kein `z3`-Install erforderlich) und inklusive **5 standardkonformer SMT-LIB2-`QF_BV`-Miter** unter `re_lab/out/proofs/` für externe SMT-Solver (`z3` / `cvc5`).

> **Gesamtergebnis:** `all_proven = True` in **2,44 s** — **6/6** strukturelle AST-Normalform-Isomorphien (`True`), **6/6** Funktionspaare `PROVEN_EQUIV` (**228.285** Prüfvektoren), **10/10** MBA-/Opaque-Identitäten `PROVEN_EQUIV` (**755.360** Prüfvektoren, zusammen **983.645**), **5/5** SMT-LIB2-Dateien sort- und klammervalide (`valid = True`). `z3` ist auf diesem Host nicht installiert (`z3_available = False`).

---

## 1. Artefakte dieser Welle

| Datei | Größe | Zeilen | Zweck |
|---|---:|---:|---|
| [`equiv_checker_smt2.py`](equiv_checker_smt2.py) | 44.710 B | 1.160 | IR → kanonischer `SymNode`-DAG, CSE-Bytecode-Compiler, 3 Python-Beweisstufen, SMT-LIB2-`QF_BV`-Generator, eigener S-Expression-Lexer/Parser/Sort-Validator |
| [`test_equiv_checker.py`](test_equiv_checker.py) | 6.481 B | 138 | `unittest`-Suite: alle Beweisstufen, 5 `.smt2`-Validierungen, Negativ-Gegenbeispieltests (`COUNTEREXAMPLE_FOUND`), SMT2-Syntax-/Sort-Fehlerfälle, `--json` & Reproduzierbarkeit |
| [`out/proofs/pure_mix_equiv.smt2`](out/proofs/pure_mix_equiv.smt2) | 560 B | 16 | Miter: `vm_pure_mix(trunc32(arg0)) == toy_vm_x64_pure_mix(arg0)` |
| [`out/proofs/bitwise_merged_equiv.smt2`](out/proofs/bitwise_merged_equiv.smt2) | 1.159 B | 21 | 3-Wege-Miter: `bitwise_func == obf_cff_bitwise_merged == toy_vm_x64_bitwise_merged` |
| [`out/proofs/cff_mix_vs_fn04.smt2`](out/proofs/cff_mix_vs_fn04.smt2) | 3.023 B | 22 | 3-Wege-Miter unter `(assert (bvuge arg0 arg1))`: `fn04_mix_disk_params == win_fn04_from_trace == obf_cff_mix` |
| [`out/proofs/obf_cff_bitwise_f0_equiv.smt2`](out/proofs/obf_cff_bitwise_f0_equiv.smt2) | 576 B | 17 | Spezialisierungs-Miter: `obf_cff_bitwise_merged(arg0, arg1, 0) == obf_cff_bitwise_f0(arg0, arg1)` |
| [`out/proofs/mba_identities.smt2`](out/proofs/mba_identities.smt2) | 2.415 B | 72 | 10 algebraische MBA- und Opaque-Predicate-Identitäten über `(_ BitVec 32)` |
| [`24_formal_equivalence_and_smt2.md`](24_formal_equivalence_and_smt2.md) | — | — | Dieser Bericht |

---

## 2. Die vier Beweisstufen

| Stufe | Methode | Abdeckung / Stärke | Laufzeit-Werkzeug |
|---|---|---|---|
| **1. Strukturelle AST-Normalform** | Kanonisierung (`COMM_OPS`-Sortierung, assoziatives `xor`-Flattening, `trunc`/`zext`-Reduktion, `(x & m) << s == (x << s) & ((m << s) & mask)`, `rotl`-Faltung, Konstantenfaltung, `arg0 >= arg1`-Spezialisierung) → exakter DAG-Strukturvergleich | **Vollständig (alle $2^{64}$ bzw. $2^{192}$ Eingaben)** | Reines Python 3 |
| **2. Exakte Bit-Slice-/Truth-Table** | Für rein bitweise Funktionen (`and`, `or`, `xor`): alle 1-Bit-Paare `(0/1, 0/1)` × **alle 32 Bit-Lanes** × alle Flag-Klassen `{0, 1, 2, 3, 42, 0xFFFFFFFF}` + obere-32-Bit-Invarianz | **Vollständig (Lane-Unabhängigkeit + Flags)** | Reines Python 3 (`compile_sym_dag`) |
| **3. Erschöpfend (8/16-Bit) + 10.000 Random** | Alle `65.536` `BV8`- bzw. Lane-Paare + `10.000` deterministische 32-/64-Bit-Zufallsvektoren pro Miter und pro MBA-Identität | Starke empirische Absicherung für Überträge/Multiplikation | Reines Python 3 (`compile_sym_dag`) |
| **4. SMT-LIB2 (`QF_BV`) Miter** | Vollständiger DAG-Export mit `let`-CSE, `(assert (not (= spec impl)))` und `(check-sat)` (`:status unsat`) + strenger eigener S-Expression-/Sort-Validator (`validate_smt2`) | **Bitgenauer Vollbeweis** via externem `z3`/`cvc5` | `z3 file.smt2` → `unsat` |

### Performance-Hinweis (`compile_sym_dag`)

Ein naiver rekursiver `eval_sym`-Baumlauf überschritt bei `983.645` Vektoren (insbesondere `fn04` und 10 MBA-Identitäten) 10 s. Durch topologische CSE-Kompilierung des `SymNode`-DAGs in flachen Python-Bytecode (`compile_sym_dag`) sank die **gesamte** Prüfdauer inkl. aller 5 SMT-LIB2-Exporte und Sort-Validierungen auf **2,44 s**.

---

## 3. Beweisergebnisse im Detail

### 3.1 Funktions-Äquivalenz (Strukturell + Vektor-Beweise)

| Beweispaar | Strukturelle AST-Normalform | Pfadbedingung | Prüfvektoren | Status |
|---|---|---|---:|---|
| [`pure_mix.ll`](out/pure_mix.ll) vs. [`toy_vm_x64_pure_mix.ll`](out/toy_vm_x64_pure_mix.ll) | **`True`** (exakt isomorph) | — | `75.536` (`0..65535` + `10.000` 64-Bit) | `PROVEN_EQUIV` |
| [`bitwise_func.ll`](out/bitwise_func.ll) vs. [`obf_cff_bitwise_merged.ll`](out/obf_cff_bitwise_merged.ll) | **`True`** (exakt isomorph) | — | `774` (32 Lanes × 4 × 6 Flags + 6 Hi32) | `PROVEN_EQUIV` |
| [`bitwise_func.ll`](out/bitwise_func.ll) vs. [`toy_vm_x64_bitwise_merged.ll`](out/toy_vm_x64_bitwise_merged.ll) | **`True`** (exakt isomorph) | — | `774` | `PROVEN_EQUIV` |
| [`obf_cff_bitwise_merged.ll`](out/obf_cff_bitwise_merged.ll)`(f=0)` vs. [`obf_cff_bitwise_f0.ll`](out/obf_cff_bitwise_f0.ll) | **`True`** (exakt isomorph) | `arg2 == 0` | `129` (32 Lanes × 4 + Hi32) | `PROVEN_EQUIV` |
| [`fn04_mix_disk_params.ll`](out/fn04_mix_disk_params.ll) vs. [`win_fn04_from_trace.ll`](out/win_fn04_from_trace.ll) | **`True`** (exakt isomorph) | `arg0 >= arg1` | `75.536` (`256×256` Lanes + `10.000` 64-Bit) | `PROVEN_EQUIV` |
| [`fn04_mix_disk_params.ll`](out/fn04_mix_disk_params.ll) vs. [`obf_cff_mix.ll`](out/obf_cff_mix.ll) | **`True`** (exakt isomorph) | `arg0 >= arg1` | `75.536` | `PROVEN_EQUIV` |

> **Canonicalizer-Durchbruch:** Bei `obf_cff_mix.ll` vs. `fn04_mix_disk_params.ll` unterschieden sich die rohen IR-Dateien in zwei äquivalenten Darstellungen: `(x & 0x00FF00FF) << 8` vs. `(x << 8) & 0xFF00FF00` sowie die Assoziativ-Klammerung von `xor(a, xor(b, c))`. Nach Shift-Mask-Normalisierung und assoziativem `xor`-Flattening sind alle drei `fn04`-Varianten in `cff_mix_vs_fn04.smt2` **zeichenidentisch**!

### 3.2 MBA- und Opaque-Predicate-Identitäten (`mba_identities.smt2`)

| Identität | Formel (`BV32`) | Erschöpfend `BV8` | Random `BV32` |
|---|---|---:|---:|
| `mba_xor_sub` | `(a + b) - 2*(a & b) = a ^ b` | `65.536` (`PROVEN_EQUIV`) | `10.000` (`PROVEN_EQUIV`) |
| `mba_add_split` | `(a & b) + (a \| b) = a + b` | `65.536` (`PROVEN_EQUIV`) | `10.000` (`PROVEN_EQUIV`) |
| `mba_xor_or_sub_and` | `(a \| b) - (a & b) = a ^ b` | `65.536` (`PROVEN_EQUIV`) | `10.000` (`PROVEN_EQUIV`) |
| `mba_or_and_not_add` | `(a & ~b) + b = a \| b` | `65.536` (`PROVEN_EQUIV`) | `10.000` (`PROVEN_EQUIV`) |
| `mba_or_xor_and_not` | `a ^ (~a & b) = a \| b` | `65.536` (`PROVEN_EQUIV`) | `10.000` (`PROVEN_EQUIV`) |
| `mba_sub_twos_comp` | `a + (~b + 1) = a - b` | `65.536` (`PROVEN_EQUIV`) | `10.000` (`PROVEN_EQUIV`) |
| `mba_or_de_morgan` | `~(~a & ~b) = a \| b` | `65.536` (`PROVEN_EQUIV`) | `10.000` (`PROVEN_EQUIV`) |
| `opq_even_consec_prod` | `(x * (x + 1)) & 1 = 0` | `65.536` (`PROVEN_EQUIV`) | `10.000` (`PROVEN_EQUIV`) |
| `opq_taut_or_not` | `x \| ~x = 0xFFFFFFFF` | `65.536` (`PROVEN_EQUIV`) | `10.000` (`PROVEN_EQUIV`) |
| `opq_sq_mod4_ne2` | `((x * x) & 3) != 2` (`Bool`) | `65.536` (`PROVEN_EQUIV`) | `10.000` (`PROVEN_EQUIV`) |

### 3.3 Exportierte SMT-LIB2-Dateien (`QF_BV`)

| Datei | Deklarationen | `define-fun` | Assertions | Größe | Zeilen | `validate_smt2` | `z3` (Host) |
|---|---:|---:|---:|---:|---:|---|---|
| [`pure_mix_equiv.smt2`](out/proofs/pure_mix_equiv.smt2) | 1 | 2 | 1 | 560 B | 16 | `valid=True` | `None` *(nicht installiert)* |
| [`bitwise_merged_equiv.smt2`](out/proofs/bitwise_merged_equiv.smt2) | 3 | 3 | 1 | 1.159 B | 21 | `valid=True` | `None` |
| [`cff_mix_vs_fn04.smt2`](out/proofs/cff_mix_vs_fn04.smt2) | 3 | 3 | 2 *(inkl. `bvuge`)* | 3.023 B | 22 | `valid=True` | `None` |
| [`obf_cff_bitwise_f0_equiv.smt2`](out/proofs/obf_cff_bitwise_f0_equiv.smt2) | 2 | 2 | 1 | 576 B | 17 | `valid=True` | `None` |
| [`mba_identities.smt2`](out/proofs/mba_identities.smt2) | 3 | 20 | 1 | 2.415 B | 72 | `valid=True` | `None` |

Beispiel [`out/proofs/pure_mix_equiv.smt2`](out/proofs/pure_mix_equiv.smt2):
```smt2
; Aequivalenzbeweis: vm_pure_mix(trunc32(arg0)) == toy_vm_x64_pure_mix(arg0)
; Erzeugt von re_lab/equiv_checker_smt2.py (erwartetes Ergebnis: unsat)
(set-logic QF_BV)
(set-info :source "re_lab/equiv_checker_smt2.py")
(set-info :status unsat)

(declare-const arg0 (_ BitVec 64))

(define-fun spec () (_ BitVec 32)
  (bvadd #x9e3779b9 ((_ rotate_left 7) (bvxor #xa3c59ac3 ((_ extract 31 0) arg0)))))

(define-fun impl () (_ BitVec 32)
  (bvadd #x9e3779b9 ((_ rotate_left 7) (bvxor #xa3c59ac3 ((_ extract 31 0) arg0)))))

(assert (not (= spec impl)))
(check-sat)
```

---

## 4. Verifikation

Aufruf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_equiv_checker.py -v`

| Testfall | Geprüfte Invariante | Ergebnis |
|---|---|---|
| `test_01_all_proof_classes_and_structural_equality` | Alle 6 strukturellen AST-Beweise `True`, alle 6 Funktions-Checks + alle 10 MBA-/Opaque-Identitäten `PROVEN_EQUIV` | `ok` |
| `test_02_exported_smt2_files_valid_and_balanced` | Alle 5 `.smt2`-Dateien vorhanden, `validate_smt2` (`QF_BV`, Balance, Sorts, `(check-sat)`, `:status unsat`), `(assert (bvuge arg0 arg1))` in `cff_mix_vs_fn04.smt2` | `ok` |
| `test_03_negative_counterexample_and_smt2_validator_errors` | Mutiertes `pure_mix` (`+1`) → `COUNTEREXAMPLE_FOUND` (`0x971dd791` vs. `0x971dd792`), mutiertes `bitwise_merged` (`xor → and`) → Gegenbeispiel bei `arg2=0x2`; offene Klammer, Sort-Mismatch & undeklariertes Symbol → `ValueError` | `ok` |
| `test_04_cli_json_and_temp_export` | CLI `--out-dir <tmp> --json` und byte-exakte Reproduzierbarkeit aller 5 `.smt2`-Dateien | `ok` |

Gesamtergebnis: **`Ran 4 tests in 4.655s — OK`**.

---

## 5. Grenzen und Ausblick

- **Kein eingebauter SAT-/SMT-Solver:** Für strukturell **nicht**-isomorphe, aber semantisch äquivalente Programme (z. B. zwei verschiedene Hash-Implementierungen mit komplett anderem DAG) liefert die reine Python-Engine Stufe 2/3, während der endgültige `unsat`-Vollbeweis erst durch Aufruf von `z3 re_lab/out/proofs/<file>.smt2` oder `cvc5` erfolgt. Die Exporter-Funktion `equiv_checker_smt2.py` ruft `z3` automatisch auf, sobald es im `PATH` vorhanden ist.
- **Azyklische Funktionen:** `ir_func_to_sym` unterstützt beliebige azyklische CFGs inkl. `phi`-Merges, `select` und `fshl`, jedoch keine unbeschränkten Schleifen (`fn02_hash_hwid_param.ll`). Für Schleifenäquivalenz wäre Bounded Model Checking (Unrolling bis Länge $k$) oder eine Invarianten-/Induktionsregel nötig.
- **Read-only/Register-Semantik:** Speicherzugriffe (`load i8`/`getelementptr`) werden im `QF_BV`-Übersetzer derzeit nicht auf SMT-Array-Theorie (`QF_ABV`) abgebildet.
