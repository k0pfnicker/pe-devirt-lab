# 51 – Einheitliche End-to-End Devirtualisierungs- & Deobfuskations-Pipeline (`devirt_pipeline.py`)

Dieses Dokument beschreibt **RE-Lab Welle 18 (`re-devirt-pipeline`)**: Die einheitliche CLI-Pipeline [`devirt_pipeline.py`](devirt_pipeline.py), die sämtliche in den Wellen 6–17 entwickelten Black-Box-Lifter, Optimizer, Magic-Div-Recovery-Passes, `QF_BV`-SMT-LIB2-Validatoren, C11-Dekompiler und `gcc -Wpedantic`-Paritätstests unter **einem einzigen Kommando** zusammenführt — ohne bestehende Module zu verändern und standardmäßig **ohne** Schreibzugriffe auf `re_lab/out/` (`TemporaryDirectory` oder explizites `--out-dir`).

---

## 1. Architektur der 7-stufigen Kette

```mermaid
flowchart LR
    T["Target: stack-vm | reg-vm | nested-vm | obf-cff | all"] --> DEV["Black-Box-Devirt / Deobf (In-Memory)"]
    DEV --> OPT["ssa_mba_optimizer (SSA-Fixpunkt)"]
    OPT --> MAG["magic_div_and_const_pass (Granlund-Montgomery)"]
    MAG --> EQ["equiv_checker_smt2 (AST-Normalform + QF_BV)"]
    EQ --> DEC["ir_to_c_decompiler (inline C11)"]
    DEC --> GCC["gcc -std=c11 -Wall -Wextra -Werror -Wpedantic"]
    GCC --> PAR["Laufzeit-Paritaet vs. Python-Orakel (500+ Vektoren)"]
```

### Wiederverwendete Module (100 % rein lesend importiert)

| Stufe | Modul | Rolle |
|---|---|---|
| Stack-VM (1L) | [`toy_vm_x64_devirt.py`](toy_vm_x64_devirt.py) | `run_devirt_suite(write_outputs=False)` (`toy_stack_vm.dll`) |
| Register-VM (1L) | [`reg_vm_x64_devirt.py`](reg_vm_x64_devirt.py) | `run_reg_devirt_suite(write_outputs=False)` (`toy_reg_vm.dll`) |
| Nested-VM (2L) | [`nested_vm_x64_devirt.py`](nested_vm_x64_devirt.py) | `capture_live_trace` + `detect_vm_layers_blackbox` + `symbolic_exec_nested_vm_trace` (`toy_nested_vm_demo.dll`) |
| CFF + MBA | [`cff_multi_trace_merge.py`](cff_multi_trace_merge.py) / [`mba_trace_deobf.py`](mba_trace_deobf.py) | `merge_live_function()` (`obf_cff_bitwise_merged`) & `load_live_cff_mix()` (`obf_cff_mix`) |
| SSA-Optimierung | [`ssa_mba_optimizer.py`](ssa_mba_optimizer.py) | `run_pipeline(..., validate_each=True)` |
| Magic-Div-Recovery | [`magic_div_and_const_pass.py`](magic_div_and_const_pass.py) | `recover_magic_in_ll_file()` (`0xFFFFFFFB` in `obf_cff_mix`) |
| Äquivalenz & SMT-LIB2 | [`equiv_checker_smt2.py`](equiv_checker_smt2.py) | Kanonischer AST (`stack == reg == nested`) + `validate_smt2()` |
| C11-Dekompilation | [`ir_to_c_decompiler.py`](ir_to_c_decompiler.py) | `IrToCDecompiler(inline=True)` |

---

## 2. Einheitliche Benchmark-Matrix (`--target all`)

Ergebnis eines vollständigen Laufs (`5.513,1 ms` Gesamtzeit inklusive Live-Emulation, `QF_BV`-Validation, `gcc -Wpedantic`-Kompilierung und `4.034` Laufzeit-Paritätschecks: `3×505` `pure_mix` + `4×504` `bitwise` + `503` `obf_cff_mix`):

| Target / Funktion | `x64` | `T'/T` | IR `vor -> nach` | Magic-Div | C11-Zeilen | Red. `x64 -> IR` | `ms` | Checks (`ast`/`smt`/`gcc`/`par`) |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `stack-vm/toy_vm_x64_pure_mix` | `3.436` | `1.145,3×` | `5 -> 5` | `0` | `2` | `99,85 %` | `275,1` | `1 / 1 / 1 / 1` |
| `stack-vm/toy_vm_x64_bitwise_merged` | `8.344` | `4.172,0×` | `15 -> 15` | `0` | `7` | `99,82 %` | `666,8` | `1 / 1 / 1 / 1` |
| `reg-vm/toy_reg_vm_x64_pure_mix` | `758` | `252,7×` | `5 -> 5` | `0` | `2` | `99,34 %` | `29,0` | `1 / 1 / 1 / 1` |
| `reg-vm/toy_reg_vm_x64_bitwise_merged` | `1.194` | `597,0×` | `15 -> 15` | `0` | `7` | `98,74 %` | `46,4` | `1 / 1 / 1 / 1` |
| `nested-vm/toy_nested_vm_x64_pure_mix` | `610` | `203,3×` | `5 -> 5` | `0` | `2` | `99,18 %` | `2.020,5` | `1 / 1 / 1 / 1` |
| `nested-vm/toy_nested_vm_x64_bitwise_merged` | `2.052` | `1.026,0×` | `15 -> 15` | `0` | `7` | `99,27 %` | `996,5` | `1 / 1 / 1 / 1` |
| `obf-cff/obf_cff_bitwise_merged` | `2.670` | `1.335,0×` | `15 -> 15` | `0` | `7` | `99,44 %` | `263,5` | `1 / 1 / 1 / 1` |
| **`obf-cff/obf_cff_mix`** | `2.486` | `—` | **`37 -> 36`** | **`1 (0xfffffffb)`** | `6` | `98,55 %` | `240,9` | `1 / 1 / 1 / 1` |
| **Gesamt (8 Funktionen)** | **`21.550`** | — | **`112 -> 111`** | **`1`** | **`40`** | **`99,48 %`** | **`5.513,1`** | **8/8 komplett OK** |

*(Hinweis: Bei `nested-vm/toy_nested_vm_x64_pure_mix` dominiert die SiMBA-Prüfung mit komplementären Masken über `2.020 ms`, während `reg-vm` über gespeicherte Traces in `29–46 ms` durchläuft. Die `37 -> 36`-Reduktion bei `obf_cff_mix` entsteht real durch `ssa_mba_optimizer`.)*

---

## 3. Cross-VM kanonische AST-Äquivalenz (`equiv_checker_smt2.py`)

Alle 7 cross-architektonischen Normalform-Vergleiche sind **`True`**:

- `pure_mix_stack_eq_reg = True`
- `pure_mix_stack_eq_nested = True`
- `pure_mix_reg_eq_nested = True`
- `bitwise_stack_eq_reg = True`
- `bitwise_stack_eq_nested = True`
- `bitwise_reg_eq_nested = True`
- `obf_cff_bw_eq_stack_bw = True`

Zusätzlich gilt für alle `8/8` Funktionen `ast_eq_spec = True` (bei `obf_cff_mix` unter der Trace-Pfadbedingung `(assert (bvuge arg0 arg1))` gegen [`out/fn04_mix_disk_params.ll`](out/fn04_mix_disk_params.ll)).

---

## 4. Verifikation & CLI-Nutzung

Die Testsuite [`test_devirt_pipeline.py`](test_devirt_pipeline.py) prüft:
1. `test_01_all_targets_and_no_writes_to_re_lab_out`: Snapshot-Vergleich beweist **0** Änderungen in `re_lab/out/`; alle `8/8` Zeilen, `21.550` x64-Schritte, `112 -> 111` IR, `40` C11-Zeilen, `0xfffffffb` in `obf_cff_mix` und alle Cross-VM-Flags `True`.
2. `test_02_out_dir_persistence_and_smt2_validation`: Persistenz nach `--out-dir <TempDir>` inkl. Klammerbalance und `validate_smt2()` für alle exportierten `.smt2`-Miter.
3. `test_03_single_target_reg_vm_and_table_mode`: Einzel-Target-CLI und Tabellenausgabe.

```bash
# Gesamte Pipeline (schreibt nichts nach re_lab/out/)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_pipeline.py --target all

# JSON-Ausgabe (z. B. fuer CI / Vergleichslaeufe)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_pipeline.py --target all --json

# Einzeltarget mit persistenter Ausgabe
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_pipeline.py \
  --target obf-cff --out-dir /tmp/re_lab_out --json

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_devirt_pipeline.py -v
```
