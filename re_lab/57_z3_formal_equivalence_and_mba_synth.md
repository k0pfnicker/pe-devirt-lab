# 57 – Echte formale Z3-Äquivalenzbeweise (`QF_BV` & `QF_LIA`) & `.venv`-Einrichtung

Dieses Dokument beschreibt **RE-Lab Welle 20 (`re-venv-z3-proofs`)**: Die Einrichtung einer isolierten Projekt-venv (`.venv/`, **kein** `sudo`, **keine** systemweite Installation) mit `z3-solver` sowie den formalen Beweiser [`z3_formal_verifier.py`](z3_formal_verifier.py) samt Testsuite [`test_z3_formal.py`](test_z3_formal.py). Alle bisherigen Bitvektor-Miter in `re_lab/out/proofs/*.smt2`, die SiMBA- und `obf_bench.c`-MBAs sowie die Granlund–Montgomery-Magic-Multiplier werden nun **formal über den gesamten $2^{32}$- bzw. $2^{64}$-Eingaberaum** (`unsat`) bewiesen — und Mutationen liefern echte Gegenbeispiele (`sat`).

---

## 1. Isolierte `.venv`-Einrichtung & Wheel-Status (Python `3.14.10`)

Exakt gepinnte Versionen in [`requirements-re.txt`](requirements-re.txt) (`pip check`: *No broken requirements found.*):

| Paket (`requirements-re.txt`) | Import-Name | Laufzeit-Version | Python-3.14-Wheel | Zweck ab Welle 20/21 |
|---|---|---:|---|---|
| `z3-solver==5.5.0.0` | `z3` | `5.5.0` | `py3-none-manylinux_2_27_x86_64` | Formale `QF_BV`- / `QF_LIA`-Beweise (`unsat`/`sat`) |
| `capstone==5.0.9` | `capstone` | `5.0.7` *(intern)* | `py3-none-manylinux_2_17_x86_64` | x86-64-Disassembly-Abgleich |
| `unicorn==2.1.4` | `unicorn` | `2.1.4` | `cp37-abi3-manylinux_2_17_x86_64` | CPU-Emulations-Cross-Check |
| `pefile==2024.8.26` | `pefile` | `2024.8.26` | `py3-none-any` | PE32+-Parser-Cross-Check |
| `lief==1.0.0` | `lief` | `1.0.0-d05b3499b` | `cp312-abi3-manylinux_2_28_x86_64` | PE-/ELF-Rebuilding & Struktur-Cross-Check |

*(Hinweis: Das PyPI-Wheel `capstone==5.0.9` meldet intern `capstone.__version__ == "5.0.7"`; alle 5 Pakete installieren rein binär über `--only-binary=:all:` ohne Compiler-Build und importieren fehlerfrei.)*

### Quickstart (`.venv` reproduzieren & ausführen)

```bash
# Isolierte venv im Projekt-Root anlegen
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/pip install --only-binary=:all: -r re_lab/requirements-re.txt
.venv/bin/pip check

# Beweiser aufrufen (delegiert auch unter System-python3 automatisch an .venv/bin/python -B)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_formal_verifier.py --proofs --mba --magic-div

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_z3_formal.py -v
```

*(Ohne `.venv` liefert `--no-venv --json` sauber `{"z3_available": false}`.)*

---

## 2. Formale Beweisergebnisse (`Z3 5.5.0`, gesamt `9,75 s`, `re_lab/out/` unverändert)

### 2.1 Alle 7 exportierten `QF_BV`-Miter (`re_lab/out/proofs/*.smt2`)

Jede Datei wird in einem **frischen `z3.Context()`** mit `SolverFor("QF_BV")` geladen:

| Datei | Z3-Ergebnis | Zeit (`ms`) |
|---|---|---:|
| [`out/proofs/bitwise_merged_equiv.smt2`](out/proofs/bitwise_merged_equiv.smt2) | **`unsat`** | `0,33` |
| [`out/proofs/cff_mix_vs_fn04.smt2`](out/proofs/cff_mix_vs_fn04.smt2) | **`unsat`** | `0,41` |
| [`out/proofs/mba_identities.smt2`](out/proofs/mba_identities.smt2) | **`unsat`** | `125,91` |
| [`out/proofs/nested_vm_bitwise_merged_equiv.smt2`](out/proofs/nested_vm_bitwise_merged_equiv.smt2) | **`unsat`** | `0,13` |
| [`out/proofs/nested_vm_pure_mix_equiv.smt2`](out/proofs/nested_vm_pure_mix_equiv.smt2) | **`unsat`** | `0,20` |
| [`out/proofs/obf_cff_bitwise_f0_equiv.smt2`](out/proofs/obf_cff_bitwise_f0_equiv.smt2) | **`unsat`** | `0,10` |
| [`out/proofs/pure_mix_equiv.smt2`](out/proofs/pure_mix_equiv.smt2) | **`unsat`** | `0,17` |

### 2.2 MBAs: **`42/42 unsat`** (`1.130,64 ms` gesamt)

- **`14` klassische SiMBA-MBAs** (`QF_BV`, `BV32`): **`14/14 unsat`** (u. a. `hackyboiz`, De Morgan, 3-Var-Volladdierer `xor_3var_full_adder`, `mixed_3var_add_xor`).
- **`8` reale `obf_bench.c`-MBAs** (`QF_BV`, `BV32`/`BV64`): **`8/8 unsat`** — inkl. der **233-Knoten-`mba_xor32`** (`109,89 ms`) sowie `mba_add64`/`mba_sub64`!
- **`20` zufällige 6–12-Term-Nullraum-MBAs** (`BV32`): **`20/20 unsat`** über exakte **disjunkte Minterm-Kodierung in `QF_LIA`** ($m_0,\dots,m_{2^n-1} \ge 0$, $\sum m_s = 2^{32}-1$, $(L - R) \bmod 2^{32} = 0$).

> **Empirische Bit-Blasting-Grenze (`rand_01_2v_11t`):** Direktes `QF_BV`-Bit-Blasting auf parallelen 11-Term-Carry-Ketten wächst stark mit der Bitbreite (`BV8: 316,22 ms`, `BV16: 584,22 ms`, **`BV32: unknown > 3.000 ms`** unter `default`, `bv` und `qfbv`). Die äquivalente `QF_LIA`-Minterm-Formulierung beweist alle $2^{32n}$ Eingaben dagegen in `< 2 ms`.

### 2.3 Magic-Multiplier: **`QF_BV` vs. `QF_LIA`** (`12/13 unsat`, `1` ehrlicher `QF_BV`-Timeout)

| Beweis | Logik | Ergebnis | Zeit (`ms`) | Anmerkung |
|---|---|---|---:|---|
| `fn04_bv64_qfbv_urem_0xfffffffb` | `QF_BV` | **`unknown`** | `5.002,87` | SAT-Bit-Blasting-Barriere (`128`-Bit-Mul + `BV64 URem`) |
| **`fn04_bv64_qflia_0xfffffffb`** | **`QF_LIA`** | **`unsat`** | **`0,75`** | **`6.670×` schneller — formal über alle $2^{64}$ Eingaben!** |
| `classic_bv32_d3..d4294967291` (`10×`, inkl. `d=7` Add-Shift) | `QF_LIA` | **`10/10 unsat`** | `0,57–0,67` | Exakte lineare Schranken $2^L q \le M n < 2^L(q+1)$ |
| `classic_bv32_qfbv_sparse_0xfffffffb` | `QF_BV` | **`unsat`** | `6,44` | Spärlicher Multiplikator `0x80000003` kollabiert schnell |

### 2.4 Negativtests: **`4/4 sat`** mit minimalem Gegenbeispiel

| Test | Vergleich | Status | Z3-Gegenbeispiel (live verifiziert) |
|---|---|---|---|
| `mutated_const_add` | `(x ^ y) + 2*(x & y)` vs. `x + y + 1` | **`sat`** | `x=0, y=0` |
| `mutated_op_xor_vs_or` | `(x \| y) - (x & y)` vs. `x \| y` | **`sat`** | `x=1, y=4294967295` |
| `nonlinear_corner_trap` | `x * y` vs. `-(x & y)` *(identisch auf `{0,-1}^2`!)* | **`sat`** | `x=3244732488, y=3380080641` |
| `mutated_magic_divisor` | `0x800000028000000d >> 95` vs. `u // 0xFFFFFFFA` | **`sat`** | `u=18446744052771586064` |

*(Sauberkeitshinweis: Ein frischer `z3.Context()` pro `.smt2`-Datei verhindert, dass `define-fun`-Symbole aus früheren Beweisen in spätere Gegenbeispiel-Modelle lecken.)*

---

## 3. Verknüpfte Module

- Eingesetzte Read-Only-Module: [`mba_linear_solver.py`](mba_linear_solver.py), [`poly_mba_and_affine_solver.py`](poly_mba_and_affine_solver.py), [`magic_div_and_const_pass.py`](magic_div_and_const_pass.py), [`equiv_checker_smt2.py`](equiv_checker_smt2.py).
- Ab Welle 20 bleibt die gesamte Kern-Toolchain weiterhin rein Python-3-Stdlib; `.venv/` ist eine **optionale**, klar isolierte Erweiterung für echte SMT-Beweise und künftige Cross-Checks (`capstone`, `unicorn`, `pefile`, `lief`).
