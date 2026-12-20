# 60 – Unicorn-2-JIT & Capstone-5 vs. Pure-Python-Stdlib-Emulator (`unicorn_capstone_backend.py`)

Dieses Dokument beschreibt **RE-Lab Welle 21 (`re-unicorn-capstone-emu`)**: Das auf der isolierten Projekt-venv (`.venv/`, `unicorn==2.1.4`, `capstone==5.0.9` — intern `5.0.7`) basierende JIT-Emulations- und Disassembly-Backend [`unicorn_capstone_backend.py`](unicorn_capstone_backend.py) samt Testsuite [`test_unicorn_capstone.py`](test_unicorn_capstone.py). Alle bestehenden Emulatoren (`mini_x64_emu.py`, `emu_obf_trace.py`, `emu_toy_vm_x64.py`, `emu_toy_reg_vm_x64.py`, `emu_nested_vm.py`), `win_pe_emu_harness.py`, `pe_disasm_cfg.py` und sämtliche DLLs werden **rein lesend** genutzt.

---

## 1. Paritäts- & Speedup-Matrix (`18/18` Fälle, `5` PE64-DLLs, `21.821` Schritte)

Jeder Export wird unter identischen relozierten Bedingungen (`0x200000000`, `DIR64`-Relocations angewandt, Null-Page unmapped) dreifach gemessen:
1. **Pure-Python-Stdlib** (`mini_x64_emu.py` / Spezial-Emulatoren, ohne Trace-Schreiben).
2. **Unicorn 2 JIT (ohne `UC_HOOK_CODE`)**: Mittelwert über `100` Batch-Aufrufe (`UC JIT ms`).
3. **Unicorn 2 + `UC_HOOK_CODE` + Capstone 5 (`UC Tr ms`)**: live `r:`/`i:`-Tracing im `hackyboiz`-Format.

| Fall (`DLL`) | Schritte | Stdlib (`ms`) | UC JIT (`ms`) | UC Traced (`ms`) | Speedup JIT / Stdlib | Parität (`rax`/`steps`/`abi`) |
|---|---:|---:|---:|---:|---:|---|
| `fn04_mix_disk_params` (`vmp_c_demo_sdk.dll`) | `42` | `0,539` | `0,0924` | `1,365` | `5,8×` | `1 / 1 / 1` |
| `fn02_hash_hwid_param` (`vmp_c_demo_sdk.dll`) | `229` | `1,956` | `0,0941` | `3,429` | `20,8×` | `1 / 1 / 1` |
| `cff_bitwise:f0` (`obf_bench.dll`) | `713` | `9,035` | `0,1112` | `9,886` | `81,3×` | `1 / 1 / 1` |
| `cff_bitwise:f1` (`obf_bench.dll`) | `948` | `11,680` | `0,1167` | `12,360` | `100,1×` | `1 / 1 / 1` |
| `cff_bitwise:f2` (`obf_bench.dll`) | `1.009` | `11,821` | `0,1186` | `12,515` | `99,7×` | `1 / 1 / 1` |
| `cff_mix` (`obf_bench.dll`) | `2.486` | `26,379` | `0,1502` | `28,065` | `175,6×` | `1 / 1 / 1` |
| **`vm_pure_mix` (`toy_stack_vm.dll`)** | **`3.436`** | **`39,096`** | **`0,1211`** | `34,094` | **`322,8×`** | `1 / 1 / 1` |
| `vm_bitwise:f0` (`toy_stack_vm.dll`) | `2.551` | `27,531` | `0,1045` | `28,058` | `263,5×` | `1 / 1 / 1` |
| `vm_bitwise:f1` (`toy_stack_vm.dll`) | `2.856` | `28,085` | `0,1020` | `26,289` | `275,3×` | `1 / 1 / 1` |
| `vm_bitwise:f2` (`toy_stack_vm.dll`) | `2.937` | `28,373` | `0,0982` | `25,069` | `288,9×` | `1 / 1 / 1` |
| `reg_vm_pure_mix` (`toy_reg_vm.dll`) | `758` | `8,761` | `0,0664` | `7,295` | `131,9×` | `1 / 1 / 1` |
| `reg_vm_bitwise:f0` (`toy_reg_vm.dll`) | `326` | `4,281` | `0,0666` | `3,435` | `64,3×` | `1 / 1 / 1` |
| `reg_vm_bitwise:f1` (`toy_reg_vm.dll`) | `431` | `4,903` | `0,0677` | `4,550` | `72,4×` | `1 / 1 / 1` |
| `reg_vm_bitwise:f2` (`toy_reg_vm.dll`) | `437` | `4,964` | `0,0680` | `4,341` | `73,0×` | `1 / 1 / 1` |
| `nested_vm_mix` (`toy_nested_vm_demo.dll`) | `610` | `7,582` | `0,0691` | `5,857` | `109,7×` | `1 / 1 / 1` |
| `nested_vm_bitwise:f0` (`toy_nested_vm_demo.dll`) | `641` | `7,646` | `0,0754` | `6,116` | `101,4×` | `1 / 1 / 1` |
| `nested_vm_bitwise:f1` (`toy_nested_vm_demo.dll`) | `731` | `8,441` | `0,0810` | `6,934` | `104,2×` | `1 / 1 / 1` |
| `nested_vm_bitwise:f2` (`toy_nested_vm_demo.dll`) | `680` | `7,800` | `0,0709` | `6,459` | `110,0×` | `1 / 1 / 1` |
| **Gesamt (`18` Fälle)** | **`21.821`** | — | — | — | **`142,7×`** | **`18/18` exakt (`0` Divergenz)** |

### Zentrale Beobachtung: JIT vs. Python-Trace-Hook

- **Ohne Hook (Fuzzing, Batch-Orakel, Witness-Prüfung):** Unicorn 2 schlägt Pure-Python im Mittel um **`142,7×`** (Spitze **`322,8×`** bei `vm_pure_mix`). Bei sehr kurzen Funktionen (`fn04`, `42` Schritte) dominiert der `emu_start`/`reg_write`-Overhead (`5,8×`).
- **Mit `UC_HOOK_CODE` + Capstone-5 pro Instruktion:** Der pro-Schritt-Python-Callback plus Disassembly bremst Unicorn praktisch auf das Tempo unseres kompakten Pure-Python-Emulators ab (`~0,8×–1,2×`). Für volle `r:`/`i:`-Traces bleibt der reine Stdlib-Emulator also ebenso schnell und ohne jede externe Abhängigkeit; Unicorn glänzt primär bei unhooked/selektiven Runs (z. B. tausende Eingabetupel oder lange VM-Loops).

---

## 2. Capstone 5 vs. [`pe_disasm_cfg.py`](pe_disasm_cfg.py) (`objdump`) auf `obf_bench.dll`

| Funktion | Instruktionen | Exakte Mnemonic-Treffer | Differenzen | Trefferquote |
|---|---:|---:|---:|---:|
| `clean_bitwise` | `10` | `10` | `0` | `100,00 %` |
| `clean_mix` | `42` | `42` | `0` | `100,00 %` |
| `cff_bitwise` | `245` | `232` | `13` | `94,69 %` |
| `cff_mix` | `361` | `343` | `18` | `95,01 %` |
| **Gesamt** | **`658`** | **`627`** | **`31`** | **`95,29 %`** |

**Ehrliche Ursache aller `31` Differenzen (`0` Decode-Fehler!):** Sämtliche Abweichungen stammen ausschließlich von **AT&T-Größensuffixen in `objdump`** gegenüber der **Intel-Notation in Capstone 5** — konkret `movl`/`movq` vs. `mov`, `cmpl` vs. `cmp` und `movzbl` vs. `movzx` (z. B. `0x200001b32`, `0x200001b5d`, `0x200001be4`).

---

## 3. CLI & Tests

```bash
# Vollstaendiger Benchmark + Stdlib-Paritaet (delegiert automatisch an .venv/bin/python -B)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_capstone_backend.py --target all --compare-stdlib

# JSON-Export fuer einzelnes Target
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_capstone_backend.py --target nested-vm --compare-stdlib --json

# Fallback-Verhalten ohne .venv pruefen
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_capstone_backend.py --no-venv --json

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_capstone.py -v
```
