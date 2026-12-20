# 63 – Unicorn-2 Differential-Fuzzing, `UC_HOOK_BLOCK`-Coverage & Mutations-Orakel (`unicorn_diff_fuzzer.py`)

Dieses Dokument beschreibt **RE-Lab Welle 22 (`re-unicorn-fuzzer-diff`)**: Den Hochgeschwindigkeits-Differential-Fuzzer [`unicorn_diff_fuzzer.py`](unicorn_diff_fuzzer.py) samt Testsuite [`test_unicorn_diff_fuzzer.py`](test_unicorn_diff_fuzzer.py). Auf Basis von `unicorn==2.1.4` (aus `.venv/`, rein lesend) werden **65.000 live x86-64-Aufrufe** über `5` eigene Windows-PE64-DLLs ausgeführt, tote Köder-Blöcke per `UC_HOOK_BLOCK` empirisch bestätigt und ein In-Memory-1-Byte-Mutations-Negativtest gefahren — **alle Quelldateien auf Platte bleiben unverändert**.

---

## 1. Differential-Fuzzing-Ergebnisse (`--target all --runs 5000 --seed 20261222`)

| Suite | Verglichene Exporte (DLLs) | Tupel | Live-Execs | Laufzeit (`ms`) | Throughput (`execs/s`) | Mismatches |
|---|---|---:|---:|---:|---:|---:|
| **`obf`** (`bitwise`) | `obf_bench.dll`: `clean_bitwise == mba_bitwise == cff_bitwise` | `5.000` | `15.000` | *(in `obf`)* | *(in `obf`)* | **`0`** |
| **`obf`** (`mix` + `fn04`) | `obf_bench.dll`: `clean_mix == mba_mix == cff_mix` `==` `vmp_c_demo_sdk.dll:fn04_mix_disk_params` | `5.000` | `20.000` | `2.797,9` *(gesamt)* | **`12.509`** | **`0`** |
| **`vms`** (`pure_mix`) | `toy_stack_vm.dll == toy_reg_vm.dll == toy_nested_vm_demo.dll` | `5.000` | `15.000` | *(in `vms`)* | *(in `vms`)* | **`0`** |
| **`vms`** (`bitwise`) | `toy_stack_vm.dll == toy_reg_vm.dll == toy_nested_vm_demo.dll` | `5.000` | `15.000` | `2.518,1` *(gesamt)* | **`11.914`** | **`0`** |
| **Gesamt** | **`5` PE64-DLLs @ `0x200000000` (`DIR64`, Null-Page unmapped)** | **`20.000`** | **`65.000`** | **`5.316,0`** | **`12.227`** | **`0`** |

*(Alle Suiten mischen systematische Corner-Cases — `0`, `1`, `0xFFFFFFFF`, `0x80000000`, `0x7FFFFFFF`, `0x55555555`, `0xAAAAAAAA`, `total < free_b`, `total >= free_b`, `flag` in `{0, 1, 2, 3, 7, 0xFFFFFFFF}` — mit deterministischen Zufallswerten.)*

---

## 2. Empirische `UC_HOOK_BLOCK`-Coverage (Bestätigung der Z3-Beweise aus [`62_`](62_z3_symexec_and_opaque_proofs.md))

Im Gegensatz zu `UC_HOOK_CODE` feuert `UC_HOOK_BLOCK` nur einmal pro Basic-Block-Eintritt und erlaubt schnelle Coverage-Läufe über je `1.000` Eingaben:

| Funktion (`obf_bench.dll`) | CFG-Blöcke gesamt | Produktive Blöcke getroffen | Dispatcher-Blöcke getroffen | Tote Köder-Blöcke (`0` Treffer!) | Pruned States ([`deobf_cfg_analyzer.py`](deobf_cfg_analyzer.py)) |
|---|---:|---:|---|---|---|
| **`cff_bitwise`** | `31` | **`22/22` (`100,0 %`)** | `B15, B16, B17, B18` | **`B24, B25, B26, B27, B28` (`0` Hits)** | `S5`, `S6` |
| **`cff_mix`** | `35` | **`26/26` (`100,0 %`)** | `B6, B7, B8, B9` | **`B28, B29, B30, B31, B32` (`0` Hits)** | `S7`, `S8` |

*Zusammenspiel mit Welle 21:* Die formalen Z3-`unsat`-Beweise aus [`62_z3_symexec_and_opaque_proofs.md`](62_z3_symexec_and_opaque_proofs.md) und die empirische `UC_HOOK_BLOCK`-Messung stimmen zu `100 %` überein: kein einziger Fuzz-Lauf erreicht je einen Köder-Block.

---

## 3. In-Memory-1-Byte-Mutations-Negativtest (Orakel-Schärfe)

Im RAM-Abbild von `vmp_c_demo_sdk.dll` wird das unterste Byte der Konstante `0x045D9F3B` innerhalb von `fn04_mix_disk_params` (`VA 0x200001bd9`) gekippt (`0x3b -> 0x3a`). Die Datei auf Platte bleibt SHA-256-identisch (`source_dll_unchanged = True`):

- **Erkannte Abweichungen:** **`48/50`** Zufallseingaben (`caught = True`).
- **Erstes Gegenbeispiel:** `inputs = ['0x1', '0x0', '0x1']` → `clean_mix = 0x330e111d` vs. `mutated_fn04 = 0xfb6f42b4`.

*(Die `2/50` unveränderten Fälle treten bei Eingaben auf, bei denen das gekippte Bit `0` nach der Multiplikation/XOR-Mischung zufällig nicht verändert wird — die Mutation wird dennoch beim allerersten nicht-trivialen Eingabetupel sofort erkannt.)*

---

## 4. CLI & Tests

```bash
# Vollstaendiger Fuzz-Lauf (65.000 Execs + Coverage + Mutationstest)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_diff_fuzzer.py --target all

# JSON-Ausgabe mit benutzerdefiniertem Seed/Umfang
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_diff_fuzzer.py --runs 5000 --seed 20261222 --json

# Einzel-Suite (z. B. nur Mutationstest oder Fallback ohne .venv)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_diff_fuzzer.py --target mutation --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_diff_fuzzer.py --no-venv --json

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_diff_fuzzer.py -v
```
