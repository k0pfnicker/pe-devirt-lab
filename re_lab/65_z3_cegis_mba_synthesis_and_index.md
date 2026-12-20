# 65 – Z3-getriebene CEGIS-MBA-Synthese & Welle-21/22-Index

Dieses Dokument beschreibt **RE-Lab Welle 22 (`re-z3-cegis-synthesizer-and-docs`)**: [`z3_cegis_deobf.py`](z3_cegis_deobf.py) implementiert eine echte **Counterexample-Guided-Inductive-Synthesis-(CEGIS-)Schleife** über `BV32` (`.venv/` mit `z3-solver==5.5.0.0`, **read-only**, kein `pip install`) — ganz **ohne** Lookup-Tabelle oder fest kodierte MBA-Rewrite-Regeln.

- **Learner (Synthesizer):** Bottom-up-AST-Enumeration mit *Observational Equivalence* auf dem aktuellen Gegenbeispiel-Set `E` über `{x, y, 0, 1, ~, -, +, -, &, |, ^}`, streng nach aufsteigender AST-Knotenzahl (`max_size=5`).
- **Oracle (Verifier):** Prüft `target(x, y) != cand(x, y)` in einem frischen `z3.Context()` (`QF_BV`) über alle $2^{64}$ `(x, y)`-Paare:
  - **`sat`** → liefert ein neues Gegenbeispiel `(cx, cy)` für `E`, Schleife iteriert;
  - **`unsat`** → beweist formal die Äquivalenz **und** die Minimalität (kein kleinerer AST in der Grammatik stimmt auf `E` — geschweige denn auf ganz $2^{64}$ — überein).

```mermaid
flowchart LR
    T["Ziel-MBA (z. B. 233 Knoten)"] --> L["Learner: AST-Enum auf E"]
    L -->|"kleinster Kandidat c"| O["Z3-Oracle: target != c (QF_BV)"]
    O -->|"sat + (cx, cy)"| E["Gegenbeispiel-Set E"]
    E --> L
    O -->|"unsat"| OK["Minimal & formal bewiesen"]
    L -->|"kein Treffer <= max_size"| OOG["out_of_grammar / budget_exhausted"]
```

## 1. CLI-Verwendung

Unter System-`python3` delegiert das Skript automatisch an `.venv/bin/python -B` (abschaltbar über `--no-venv`):

```bash
# Kompletter 14-Ziel-Benchmark (12 positiv + 2 Grammatik-Negativtests)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_cegis_deobf.py --bench

# Einzelnes Ziel als Text oder vollständiges JSON inkl. CEGIS-Trace
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_cegis_deobf.py --expr obf_mba_xor32_f2
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_cegis_deobf.py --bench --json

# Fallback-Prüfung ohne .venv & Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_cegis_deobf.py --no-venv --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_z3_cegis.py -v
```

## 2. Benchmark-Ergebnisse (`12/12 proven_unsat`, `2/2 out_of_grammar`)

Alle Messwerte stammen direkt aus `re_lab/z3_cegis_deobf.py --bench` (`Z3 5.5.0`, Python `3.14.10`):

| Name | Gruppe | Status | It. | CE | AST-Knoten | Reduktion | Z3 (ms) | Gesamt (ms) | Synthetisiert |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `mba_add_xor_and` | classic | `proven_unsat` | `3` | `2` | `9 → 3` | `66.7%` | `34.67` | `53.06` | `(x + y)` |
| `mba_add_or_xor` | classic | `proven_unsat` | `2` | `1` | `9 → 3` | `66.7%` | `19.16` | `25.50` | `(x + y)` |
| `mba_add_or_and` | classic | `proven_unsat` | `3` | `2` | `7 → 3` | `57.1%` | `18.34` | `29.60` | `(x + y)` |
| `mba_xor_or_minus_and` | classic | `proven_unsat` | `3` | `2` | `7 → 3` | `57.1%` | `19.92` | `30.00` | `(x ^ y)` |
| `mba_demorgan_or` | classic | `proven_unsat` | `4` | `3` | `6 → 3` | `50.0%` | `7.68` | `21.32` | `(x \| y)` |
| `mba_sub_add_not` | classic | `proven_unsat` | `4` | `3` | `6 → 3` | `50.0%` | `3.72` | `10.86` | `(x - y)` |
| `mba_neg_xor` | classic | `proven_unsat` | `4` | `3` | `6 → 4` | `33.3%` | `16.89` | `29.39` | `-((x ^ y))` |
| `mba_absorb_y` | classic | `proven_unsat` | `2` | `1` | `8 → 1` | `87.5%` | `6.17` | `12.68` | `y` |
| `mba_and_sub_diff` | classic | `proven_unsat` | `3` | `2` | `7 → 3` | `57.1%` | `16.37` | `25.95` | `(x & y)` |
| `obf_mba_and32_f0` | [`obf_bench.c`](obf_bench.c) | `proven_unsat` | `4` | `3` | `31 → 3` | `90.3%` | `19.30` | `32.81` | `(x & y)` |
| `obf_mba_or32_f1` | [`obf_bench.c`](obf_bench.c) | `proven_unsat` | `3` | `2` | `43 → 3` | `93.0%` | `13.51` | `23.54` | `(x \| y)` |
| `obf_mba_xor32_f2` | [`obf_bench.c`](obf_bench.c) | `proven_unsat` | `2` | `1` | **`233 → 3`** | **`98.7%`** | `202.63` | `209.75` | `(x ^ y)` |
| `neg_nonlinear_mul` | out_of_grammar | `out_of_grammar` | `2` | `1` | `3 → -` | `-` | `9.49` | `13.73` | *(nicht in Grammatik)* |
| `neg_shift_plus_7` | out_of_grammar | `out_of_grammar` | `4` | `3` | `7 → -` | `-` | `4.97` | `15.06` | *(nicht in Grammatik)* |

## 3. Beispiel-Gegenbeispiel-Ketten (echte Z3-Traces)

- **`obf_mba_xor32_f2` (`233 → 3` Knoten, `98.7%`):**
  1. Learner schlägt `x` vor → Z3 liefert `sat` mit `(0x887bfde0, 0xd783d524)`.
  2. Auf genau diesem einen Paar genügt `(x ^ y)` als kleinster übereinstimmender AST → Z3 beweist **`unsat`** in `197.93 ms`.
- **`obf_mba_or32_f1` (`43 → 3` Knoten, `93.0%`):**
  1. `x` → `sat` `(0x4, 0x3ffb)`.
  2. `(x + y)` → `sat` `(0x9fffe3ff, 0xe0002402)` (Z3 findet selbstständig einen Carry-Überlapp!).
  3. `(x | y)` → **`unsat`**.
- **`mba_neg_xor` (`(x ^ ~y) + 1` → `-((x ^ y))`):**
  1. `x` → `sat` `(0x1, 0xffffffff)`
  2. `-(~x)` → `sat` `(0x7fffffff, 0x7fffffff)`
  3. `(x - y)` → `sat` `(0xfffffffe, 0x80000010)`
  4. `-((x ^ y))` → **`unsat`**.

## 4. Einordnung & Welle-21-Querverweise

- Komplementär zu den algebraischen/linearen Solvern ([`mba_linear_solver.py`](mba_linear_solver.py), [`poly_mba_and_affine_solver.py`](poly_mba_and_affine_solver.py)) und den reinen Verifikationsskripten ([`z3_formal_verifier.py`](z3_formal_verifier.py) in [57_z3_formal_equivalence_and_mba_synth.md](57_z3_formal_equivalence_and_mba_synth.md), [`z3_opaque_and_symexec.py`](z3_opaque_and_symexec.py) in [62_z3_symexec_and_opaque_proofs.md](62_z3_symexec_and_opaque_proofs.md)) erfordert CEGIS **keinerlei Vorwissen über MBA-Identitäten**.
- **Grenze:** Ausdrücke außerhalb der Zielgrammatik (`x * y`, `((x ^ y) << 3) + 7`) oder oberhalb `max_size=5` werden ehrlich als `out_of_grammar` bzw. `budget_exhausted` beendet — niemals mit einem falschen `unsat`.
- Welle-21-Berichte jetzt im Index ([`re_lab/README.md`](README.md)): [60_unicorn_capstone_vs_stdlib_bench.md](60_unicorn_capstone_vs_stdlib_bench.md) (Unicorn-2/Capstone-5 vs. Pure-Python) und [61_pefile_lief_vs_stdlib_crosscheck.md](61_pefile_lief_vs_stdlib_crosscheck.md) (`pefile`/`LIEF` vs. Stdlib-PE64-Parser über 15 DLLs).
