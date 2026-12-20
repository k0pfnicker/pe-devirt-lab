# 62 – Formale Z3-Opaque-Predicate-Beweise, SymExec & Live-Witness-Verifikation

Dieses Dokument beschreibt **RE-Lab Welle 21 (`re-z3-symexec-and-docs`)**: [`z3_opaque_and_symexec.py`](z3_opaque_and_symexec.py) verbindet die in Welle 20 eingerichtete isolierte Projekt-`.venv` (`z3-solver==5.5.0.0`, vgl. [57_z3_formal_equivalence_and_mba_synth.md](57_z3_formal_equivalence_and_mba_synth.md), **read-only**, kein `pip install`) mit:

1. den **Opaque-Predicate-Klassen** aus [`mini_symexec.py`](mini_symexec.py), [`obf_bench.c`](obf_bench.c) und [`deobf_cfg_analyzer.py`](deobf_cfg_analyzer.py) (`BV32` und `BV64`),
2. einer **Z3-backed symbolischen Worklist-Exploration** auf `toy_stack_vm`-Bytecode sowie **diskriminierender Branch-Witness-Synthese** für `cff_bitwise` und `cff_mix`,
3. der **Live-Emulation** sämtlicher Z3-Witnesses gegen [`obf_bench.dll`](obf_bench.dll) (via [`emu_obf_trace.py`](emu_obf_trace.py) / [`win_pe_emu_harness.py`](win_pe_emu_harness.py), read-only).

> [!NOTE]
> Alle Altmodule, Traces und DLLs bleiben bit-identisch unverändert. Es findet kein VMProtect-Disassembly statt; sämtliche Ergebnisse betreffen ausschließlich eigene Artefakte.

## 1. CLI-Verwendung

Unter System-`python3` delegiert das Skript automatisch an `.venv/bin/python -B` (abschaltbar über `--no-venv`):

```bash
# Vollständiger Lauf (Textbericht)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_opaque_and_symexec.py --opaque --witnesses --verify-live

# Maschinenlesbares JSON (z. B. für CI/Audits)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_opaque_and_symexec.py --opaque --witnesses --verify-live --json

# Fallback-Prüfung ohne .venv
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_opaque_and_symexec.py --no-venv --json

# Unit-Tests (läuft auch unter System-python3)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_z3_symexec.py -v
```

## 2. Formale Opaque-Predicate-Beweise (`QF_BV`, `BV32` & `BV64`)

Für jede Klasse werden sowohl der **tote Zweig** als auch die **Negation `¬P`** in einem frischen `z3.Context()` über den gesamten $2^{32}$- bzw. $2^{64}$-Eingaberaum als **`unsat`** bewiesen (**12/12 `unsat`**):

| Klasse | Ausdruck `P` | Tote Bedingung | `BV32` (`dead` / `¬P`) | `BV64` (`dead` / `¬P`) | Z3-Zeit (`BV32`/`BV64`) |
|---|---|---|---|---|---|
| `OPQ_EVEN_PROD` | `((x * (x + 1)) & 1) == 0` | `== 1` | `unsat` / `unsat` | `unsat` / `unsat` | `0.56 ms` / `0.38 ms` |
| `OPQ_TAUT_OR_NOT` | `(y \| ~y) == ~0` | `== 0` | `unsat` / `unsat` | `unsat` / `unsat` | `0.15 ms` / `0.13 ms` |
| `OPQ_SQ_MOD4_NE2` | `((x * x) & 3) != 2` | `== 2` | `unsat` / `unsat` | `unsat` / `unsat` | `0.44 ms` / `0.31 ms` |
| `OPQ_ZERO_ADD_NOT` | `(x + ~x) + 1 == 0` | `!= 0` | `unsat` / `unsat` | `unsat` / `unsat` | `1.51 ms` / `1.68 ms` |
| `OPQ_ZERO_AND_NOT` | `(x & ~x) == 0` | `!= 0` | `unsat` / `unsat` | `unsat` / `unsat` | `0.15 ms` / `0.14 ms` |
| `PATH_CONTRA_EQ_EQ` | `(arg2 == 0) ∧ (arg2 == 1)` | Pfadkonjunktion | `unsat` / `unsat` | `unsat` / `unsat` | `0.15 ms` / `0.15 ms` |

### Negativsonden (nicht-opake Prädikate → `sat` + Gegenbeispiel)

Um auszuschließen, dass der Beweiser pauschal `unsat` meldet, prüft er 3 gezielt *nicht*-opake Varianten (**3/3 `sat`**, in Python unabhängig nachgerechnet):

| Sonde | Ausdruck `P` | Status `¬P` | Gegenbeispiel `x` | Verifiziert |
|---|---|---|---|---|
| `NON_OPQ_SQ_MOD4_NE1` | `((x * x) & 3) != 1` | `sat` | `0x1` (`1*1 & 3 = 1`) | `True` |
| `NON_OPQ_EVEN_BIT` | `(x & 1) == 0` | `sat` | `0x1` (`1 & 1 = 1`) | `True` |
| `NON_OPQ_CONSEC_MOD4` | `((x * (x + 1)) & 3) == 0` | `sat` | `0x1` (`1*2 & 3 = 2`) | `True` |

### Zuordnung zu realen Stellen in `obf_bench.dll` (`19 / 19 unsat`)

Über `deobf_cfg_analyzer.analyze_deobf(...)` (read-only) werden sämtliche **14 opaken Verzweigungen** und **5 opaken Null-Identitäten** aus [`obf_bench.dll`](obf_bench.dll) zugeordnet und ihre toten Zweige formal belegt:

- **`cff_bitwise` (7 Verzweigungen + 2 Null-Identitäten, verworfene Köder-States `S5`, `S6`):**
  - `OPQ_EVEN_PROD`: `B4 @ 0x180001b91`, `B9 @ 0x180001c16`, `B19 @ 0x180001e61`
  - `OPQ_TAUT_OR_NOT`: `B6 @ 0x180001bd4`, `B13 @ 0x180001d12`
  - `OPQ_SQ_MOD4_NE2`: `B11 @ 0x180001c58`, `B22 @ 0x180001eb7`
  - `OPQ_ZERO_ADD_NOT`: `B13 @ 0x180001cd1`; `OPQ_ZERO_AND_NOT`: `B19 @ 0x180001de8`
- **`cff_mix` (7 Verzweigungen + 3 Null-Identitäten, verworfene Köder-States `S7`, `S8`):**
  - `OPQ_EVEN_PROD`: `B4 @ 0x18000208a`, `B17 @ 0x180002353`, `B26 @ 0x180002674`
  - `OPQ_TAUT_OR_NOT`: `B13 @ 0x180002228`, `B21 @ 0x1800023c6`
  - `OPQ_SQ_MOD4_NE2`: `B15 @ 0x1800022df`, `B23 @ 0x180002611`
  - `OPQ_ZERO_ADD_NOT`: `B23 @ 0x180002456`, `B23 @ 0x1800024e8`; `OPQ_ZERO_AND_NOT`: `B23 @ 0x1800025a1`
- Zusätzlich sind die CFF-Köderzustände in `cff_bitwise` über alle $2^{96}$ `(a, b, flag)`-Tripel formal unerreichbar: **`ST_BOGUS_A = unsat` (`0.56 ms`)**, **`ST_BOGUS_B = unsat` (`0.34 ms`)**.

## 3. Z3-Symbolische Exploration (`toy_stack_vm`-Bytecode)

`z3_explore_stack_vm(...)` ersetzt den algebraischen Solver aus [`mini_symexec.py`](mini_symexec.py) durch echte `QF_BV`-Solver-Aufrufe pro `OP_JZ` und diskriminierende Witness-Synthese an `OP_RET` (`(a&b) != (a|b) != (a^b)`):

| Ziel (`toy_stack_vm`) | Erreichbar | Geprunt (`unsat`) | Konkretes VM-Resultat (`exec_concrete_vm`) |
|---|---|---|---|
| `vm_pure_mix` (`pure_mix.trace`) | `1` | `0` | `arg0=0xffffffff` → `0xbb6a17e7` (`0.52 ms`, Parität OK) |
| `vm_bitwise_func` (`bitwise_f0.trace`) | `3` | `0` | `f0: 0x80000000`, `f1: 0x80020000`, `f2: 0x40000000` (Parität OK) |
| `opaque_dead_branch_fixture` | `2` | **`3`** | `0x0017` (`0.21 ms`), `0x0028` (`0.11 ms`), `0x0048` (`0.12 ms`) alle `unsat`; 2 lebende Pfade (`0x80020000`, `0x80000000`) OK |

## 4. Branch-Witness-Synthese & Live-Emulation (`obf_bench.dll @ 0x200000000`, `24 DIR64`)

Jeder von Z3 erzeugte Witness wird live gegen `clean_*`, `mba_*` und `cff_*` emuliert — alle **6/6 Läufe** erreichen 100 % Rückgabewert-, CFF-Zustands- und `callee_saved_ok`-Parität, ohne jemals einen Köderzustand zu betreten:

| Funktion / Zweig | Z3-Witness `(arg0, arg1, arg2)` | Rückgabe (`clean == mba == cff`) | Schritte (`clean → cff`) | Z3-Zeit | CFF-Zustandsfolge |
|---|---|---|---|---|---|
| `cff_bitwise.f0_and` | `('0x1', '0xffffffff', '0x0')` | `0x1` | `5 → 713` | `3.68 ms` | `ST_ENTRY → ST_AND → ST_EXIT` |
| `cff_bitwise.f1_or` | `('0x1', '0xffffffff', '0x1')` | `0xffffffff` | `10 → 948` | `2.46 ms` | `ST_ENTRY → ST_CHK_F1 → ST_OR → ST_EXIT` |
| `cff_bitwise.f2_xor` | `('0x1', '0xffffffff', '0x2')` | `0xfffffffe` | `10 → 1009` | `3.43 ms` | `ST_ENTRY → ST_CHK_F1 → ST_XOR → ST_EXIT` |
| `cff_bitwise.f_default_xor` | `('0x100003', '0xffeffffd', '0x3')` | `0xfffffffe` | `10 → 1009` | `2.50 ms` | `ST_ENTRY → ST_CHK_F1 → ST_XOR → ST_EXIT` |
| `cff_mix.used_positive` | `('0xfff8000001', '0x77fffff', '0xffffffffffffffff')` | `0xae61b526` | `42 → 2486` | `9.93 ms` | `ST_USED → … → ST_DONE` (8 States) |
| `cff_mix.used_clamped_zero` | `('0x100003e', '0x1000040', '0xffffffffffffffff')` | `0x7125273d` | `42 → 2456` | `2.46 ms` | `ST_USED → … → ST_DONE` (8 States) |

## 5. Grenzen & Zusammenspiel

- `z3_opaque_and_symexec.py` beweist die aus [`deobf_cfg_analyzer.py`](deobf_cfg_analyzer.py) und [`mini_symexec.py`](mini_symexec.py) extrahierten Prädikat- und Branch-Modelle sowie den `toy_stack_vm`-Bytecode direkt in `QF_BV`; für die **End-to-End-Äquivalenz** von `.smt2`-Exporten, 42 MBAs und Magic-Multipliers siehe [`z3_formal_verifier.py`](z3_formal_verifier.py) ([57_z3_formal_equivalence_and_mba_synth.md](57_z3_formal_equivalence_and_mba_synth.md)).
- Die Live-Verifikation nutzt bewusst die bestehenden Stdlib-Emulatoren ([`emu_obf_trace.py`](emu_obf_trace.py), [`win_pe_emu_harness.py`](win_pe_emu_harness.py)) und läuft unverändert ohne fremde Schreibzugriffe.
