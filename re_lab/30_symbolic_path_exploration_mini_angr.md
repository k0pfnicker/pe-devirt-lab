# 30 – Mini-`angr`: Worklist-basierte symbolische Pfadexploration (`re_lab/mini_symexec.py`)

Dieser Bericht dokumentiert den Abschluss des **RE-Lab-Welle-11**-Bausteins [`mini_symexec.py`](mini_symexec.py):
Statt Ausführungspfade manuell über vorgegebene `flag`-Werte (`0, 1, 2`) abzufahren, erkundet diese rein auf der Python-3-Standardbibliothek basierende Worklist-Engine **alle erreichbaren Pfade automatisch**, forkt an jedem `OP_CMP`/`OP_JZ`-Zweig beide Nachfolger, prunt unerfüllbare/opake tote Zweige (`UNSAT`) algebraisch, **synthetisiert konkrete Input-Zeugen (Witnesses)** und verifiziert jeden Zeugen direkt gegen einen konkreten Referenz-VM-Ausführer.

---

## 1. Artefakte dieser Welle

| Datei | Größe | Zeilen | Zweck |
|---|---:|---:|---|
| [`mini_symexec.py`](mini_symexec.py) | 26.614 B | 716 | Worklist-Explorer (`SymState`, `PathConstraint`), algebraischer UNSAT-Solver & Witness-Synthese, konkreter Referenz-VM-Runner, synthetisches Opaque-Fixture, Mermaid- & JSON-Export |
| [`test_mini_symexec.py`](test_mini_symexec.py) | 5.493 B | 127 | `unittest`-Suite: `vm_pure_mix` (1 Pfad), `vm_bitwise_func` (3 Pfade + Witness-Verifikation), Opaque-Fixture (3× `UNSAT`), `sq_mod4`, Fehlerfälle & CLI `--json` |
| [`30_symbolic_path_exploration_mini_angr.md`](30_symbolic_path_exploration_mini_angr.md) | — | — | Dieser Bericht |

---

## 2. Architektur

1. **Bytecode-Quelle:** Liest `bytecode_hex` aus unseren eigenen Trace-Metadaten ([`traces/pure_mix.trace`](traces/pure_mix.trace), [`traces/bitwise_f0.trace`](traces/bitwise_f0.trace)) sowie ein kompaktes synthetisches Opaque-Fixture (`build_opaque_fixture_bytecode`, 101 B im identischen `toy_stack_vm.h`-Format).
2. **`SymState` & FIFO-Worklist (`collections.deque`):** Jeder Zustand trägt `(vip, stack, regs[0..7], zf_cond, constraints, steps, graph_node)`. Wiederverwendung von AST & MBA-Fixpunkt aus [`mini_lifter.py`](mini_lifter.py) (Read-only-Import).
3. **Branch-Forking an `OP_JZ`:** Aus dem letzten `OP_CMP(lhs, rhs)` entstehen `taken` (`eq(lhs, rhs)`) und `fallthrough` (`ne(lhs, rhs)`). Nur erfüllbare (`SAT`) Nachfolger gelangen zurück in die Worklist.
4. **Algebraisches UNSAT-Pruning (`check_sat_and_witness`):**
   - Konstantenwidersprüche (`const_false`) & Selbstwidersprüche (`e != e`)
   - Opake Parität `((x * (x + 1)) & 1) == 1` (`opaque_even_consec_prod`)
   - Opake Tautologie `(y | ~y) == 0` (`opaque_taut_or_not`)
   - Quadratischer Rest `((x * x) & 3) == 2` (`opaque_sq_mod4_ne2`)
   - Widersprüchliche Variablenbindungen (`arg_i == c1 && arg_i == c2` mit `c1 != c2`, bzw. `arg_i == c && arg_i != c`)
5. **Witness-Synthese & Gegenprobe:** Wählt pro `arg_i` entweder den erzwungenen Wert `eq_vals[i]` oder die kleinste nicht ausgeschlossene Konstante `∉ ne_vals[i]` (z. B. `0 → 1 → 2` für `flag`) und prüft `exec_concrete_vm(code, witness) == eval_expr(simp_ret, witness)`.

---

## 3. Ergebnisse

| Programm | Bytecode | `states` | `forks` | Erreichbar | Geprunt (`UNSAT`) | Witnesses (automatisch) | Rückgabewerte | Verified |
|---|---:|---:|---:|---:|---:|---|---|---|
| `vm_pure_mix` | 126 B | 1 | 0 | **1** | 0 | `['0x12345678']` | `0x971dd791` (`(rotl32((arg0 ^ 0xa3c59ac3), 0x00000007) + 0x9e3779b9)`) | `True` |
| `vm_bitwise_func` | 175 B | 5 | 2 | **3** | 0 | `flag=0`, `flag=1`, `flag=2` | `0xf00000` (`&`), `0xfff0ffff` (`\|`), `0xff00ffff` (`^`) | `True` |
| `opaque_dead_branch_fixture` | 101 B | 6 | 4 | **2** | **3** | `flag=0`, `flag=1` | `0xf00000` (`&`), `0xfff0ffff` (`\|`) | `True` |

### Geprunte `UNSAT`-Zweige im Opaque-Fixture

| Branch-VIP | Ziel-VIP | Richtung | Normalisierte Bedingung | Pruning-Ursache |
|---|---|---|---|---|
| `0x0017` | `0x0053` | `taken` | `0x00000000 == 0x1` | `opaque_even_consec_prod` |
| `0x0028` | `0x0059` | `taken` | `0xffffffff == 0x0` | `opaque_taut_or_not` |
| `0x0048` | `0x005f` | `taken` | `arg2 == 0x1` | `contradiction_eq_eq` *(unter `arg2 == 0`)* |

---

## 4. Pfadbäume (Mermaid)

### 4.1 `vm_bitwise_func` (alle 3 Pfade automatisch entdeckt)

```mermaid
flowchart TD
    N0["Entry vip=0x0000 (vm_bitwise_func)"]
    F1{"OP_JZ @ 0x0021: arg2 == 0x0"}
    R1["RET: (arg0 & arg1) | arg0=0xf0f0aa55, arg1=0xff055aa, arg2=0x0 | val=0xf00000"]:::ret
    F2{"OP_JZ @ 0x002e: arg2 == 0x1"}
    R2["RET: (arg0 | arg1) | arg0=0xf0f0aa55, arg1=0xff055aa, arg2=0x1 | val=0xfff0ffff"]:::ret
    R3["RET: (arg0 ^ arg1) | arg0=0xf0f0aa55, arg1=0xff055aa, arg2=0x2 | val=0xff00ffff"]:::ret
    N0 --> F1
    F1 -->|"T: arg2 == 0x0"| R1
    F1 -->|"F: arg2 != 0x0"| F2
    F2 -->|"T: arg2 == 0x1"| R2
    F2 -->|"F: arg2 != 0x1"| R3
    classDef unsat fill:#fee2e2,stroke:#b91c1c,stroke-dasharray: 4 3
    classDef ret fill:#dcfce7,stroke:#15803d
```

### 4.2 `opaque_dead_branch_fixture` (3× `UNSAT`-Pruning)

```mermaid
flowchart TD
    N0["Entry vip=0x0000 (opaque_dead_branch_fixture)"]
    F1{"OP_JZ @ 0x0017: 0x00000000 == 0x1"}
    U1["UNSAT (opaque_even_consec_prod) vip=0x0053"]:::unsat
    F2{"OP_JZ @ 0x0028: 0xffffffff == 0x0"}
    U2["UNSAT (opaque_taut_or_not) vip=0x0059"]:::unsat
    F3{"OP_JZ @ 0x0035: arg2 == 0x0"}
    F4{"OP_JZ @ 0x0048: arg2 == 0x1"}
    U3["UNSAT (contradiction_eq_eq) vip=0x005f"]:::unsat
    R1["RET: (arg0 | arg1) | arg0=0xf0f0aa55, arg1=0xff055aa, arg2=0x1 | val=0xfff0ffff"]:::ret
    R2["RET: (arg0 & arg1) | arg0=0xf0f0aa55, arg1=0xff055aa, arg2=0x0 | val=0xf00000"]:::ret
    N0 --> F1
    F1 -.->|"T: 0x00000000 == 0x1"| U1
    F1 -->|"F: 0x00000000 != 0x1"| F2
    F2 -.->|"T: 0xffffffff == 0x0"| U2
    F2 -->|"F: 0xffffffff != 0x0"| F3
    F3 -->|"T: arg2 == 0x0"| F4
    F3 -->|"F: arg2 != 0x0"| R1
    F4 -.->|"T: arg2 == 0x1"| U3
    F4 -->|"F: arg2 != 0x1"| R2
    classDef unsat fill:#fee2e2,stroke:#b91c1c,stroke-dasharray: 4 3
    classDef ret fill:#dcfce7,stroke:#15803d
```

---

## 5. Vergleich zu `angr`, `Triton` und `KLEE`

| Eigenschaft | `mini_symexec.py` (Python 3) | `angr` | `Triton` | `KLEE` |
|---|---|---|---|---|
| Ziel-IR / Ebene | `toy_stack_vm`-Bytecode (direkt) | VEX / AIL (x86/x64/ARM…) | x86/x64/ARM (DSE / Trace) | LLVM IR Bitcode |
| Constraint-Solver | Eingebauter algebraischer Resolver (MBA/Opaque + `eq`/`ne`) | `claripy` (Z3) | Z3 / Bitwuzla | STP / Z3 |
| Path-Explosion-Schutz | `max_states` / `max_steps_per_path` + `UNSAT`-Pruning | State-Merging / Exploration Techniques | Ein-Pfad-Concolic (externer Loop) | Heuristische Searcher + Caching |
| Abhängigkeiten | **0** (nur Python-3-Stdlib) | Umfangreicher Python-/Rust-Stack | C++-Bibliothek + Bindings | LLVM + Solver |

---

## 6. Verifikation

Aufruf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_mini_symexec.py -v`

| Testfall | Geprüfte Invariante | Ergebnis |
|---|---|---|
| `test_01_vm_pure_mix_single_path_and_witness` | 1 Pfad, 0 Forks, Witness `0x12345678 -> 0x971dd791` verifiziert | `ok` |
| `test_02_vm_bitwise_func_discovers_all_3_paths_and_witnesses` | 3 Pfade (`&`, `\|`, `^`) mit Witnesses `flag=0, 1, 2`, direkt gegen `exec_concrete_vm` gegengeprüft | `ok` |
| `test_03_opaque_fixture_prunes_3_unsat_branches` | Exakt 2 erreichbare Pfade, 3× `UNSAT` (`opaque_even_consec_prod`, `opaque_taut_or_not`, `contradiction_eq_eq`), valides Mermaid ohne HTML-Tags | `ok` |
| `test_04_sq_mod4_solver_errors_and_cli_json` | `opaque_sq_mod4_ne2` → `UNSAT`, `UnknownOpcodeError`, `StepLimitError`, CLI `--json` | `ok` |

Gesamtergebnis: **`Ran 4 tests in 0.168s — OK`**.
