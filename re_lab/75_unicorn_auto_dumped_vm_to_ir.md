# 75 – End-to-End Unicorn-2 VM-Devirtualisierungs- & Z3-Verifikations-Bridge (`unicorn_vm_devirt_bridge.py`)

Dieses Dokument beschreibt **RE-Lab Welle 26 (`re-unicorn-vm-trace-to-ir`)**: Die geschlossene Black-Box-Pipeline [`unicorn_vm_devirt_bridge.py`](unicorn_vm_devirt_bridge.py) samt Testsuite [`test_unicorn_vm_devirt_bridge.py`](test_unicorn_vm_devirt_bridge.py). Sie verbindet alle bisherigen Bausteine — automatische VM-Erkennung ([`auto_vm_dumper_and_disasm.py`](auto_vm_dumper_and_disasm.py)), **Unicorn 2.1.4** + **Capstone 5.0.9** `r:/i:`-Tracing, unsere drei Black-Box-Devirtualizer, [`ssa_mba_optimizer.py`](ssa_mba_optimizer.py), [`ir_to_c_decompiler.py`](ir_to_c_decompiler.py) + `gcc -std=c11 -Wall -Wextra -Werror -Wpedantic`, **echtes Z3 `5.5.0` `QF_BV` `unsat`** und **3-Wege-kanonische AST-Äquivalenz** — komplett im `TemporaryDirectory` (kein Schreibzugriff auf `re_lab/out/` oder `.venv/`).

---

## 1. Pipeline-Architektur

```mermaid
flowchart LR
    A["3 eigene VM-DLLs (read-only)"] --> B["Auto-VM-Detektor (69_)"]
    B --> C["Unicorn-2 + Capstone-5 r:/i:-Trace (+ ; taken=0/1)"]
    C --> D["Black-Box Devirt (Stack / Reg / Nested)"]
    D --> E["SSA-Opt -> LLVM IR -> C11 (GCC -Wpedantic)"]
    E --> F["Z3 5.5.0 QF_BV unsat + 3-Wege-AST + Live-DLL-Paritaet"]
```

---

## 2. Auto-Erkennung & End-to-End-Ergebnisse (`--target all`)

### Architektur-Bestätigung (Stufe 1, rein black-box)

| Ziel | DLL | Erkanntes Label | `depths` | `.rdata`-Bytecode-Spans | `arch_match` |
|---|---|---|---|---:|---|
| **`stack-vm`** | [`toy_stack_vm.dll`](toy_stack_vm.dll) | **`STACK_VM_1B`** | `[1]` | `1` | `True` |
| **`reg-vm`** | [`toy_reg_vm.dll`](toy_reg_vm.dll) | **`REG_VM_4B`** | `[1]` | `1` | `True` |
| **`nested-vm`** | [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) | **`NESTED_2L_REG_STACK`** | `[1, 2]` | `2` | `True` |

### Devirtualisierung, Z3-Beweise & Parität (Stufen 2–5)

| Funktion | Schritte (`Δ` vs. Py) | `UC`-Trace (`ms`) | `Py`-Trace (`ms`) | `IR` (`vor -> nach`) | `C11`-Zeilen | **Z3 `QF_BV`** (`ms`) | GCC `-Wpedantic` | Orakel / Live-DLL |
|---|---:|---:|---:|---|---:|---|---|---|
| `uc_stack_vm_pure_mix` | `3.436` (`0`) | `168,26` | `40,98` | `5 -> 5` | `2` | **`unsat` (`0,24`)** | `True` | `505` / `24` (`True`) |
| `uc_stack_vm_bitwise_merged` | `8.344` (`0`) | `404,70` | `95,01` | `15 -> 15` | `7` | **`unsat` (`0,18`)** | `True` | `504` / `24` (`True`) |
| `uc_reg_vm_pure_mix` | `758` (`0`) | `37,12` | `10,01` | `5 -> 5` | `2` | **`unsat` (`0,18`)** | `True` | `505` / `24` (`True`) |
| `uc_reg_vm_bitwise_merged` | `1.194` (`0`) | `59,86` | `15,57` | `15 -> 15` | `7` | **`unsat` (`0,20`)** | `True` | `504` / `24` (`True`) |
| `uc_nested_vm_pure_mix` | `610` (`0`) | `29,88` | `14,22` | `5 -> 5` | `2` | **`unsat` (`0,16`)** | `True` | `505` / `24` (`True`) |
| `uc_nested_vm_bitwise_merged` | `2.052` (`0`) | `100,94` | `46,59` | `15 -> 15` | `7` | **`unsat` (`0,10`)** | `True` | `504` / `24` (`True`) |
| **Gesamt (`6/6`)** | **`16.394` (`0`)** | **`800,76`** | **`222,38`** | **`60 -> 60`** | **`27`** | **`6/6 unsat`** | **`6/6 True`** | **`3.027` / `144` (`True`)** |

**3-Wege-kanonische AST-Äquivalenz (`stack == reg == nested`):**
- `pure_mix_3way_ok = True`
- `bitwise_3way_ok = True`

---

## 3. Wichtige technische Erkenntnisse (ehrlich dokumentiert)

1. **Unicorn-Trace-Annotation (`; taken=0/1`):** Für `reg_vm_x64_devirt.py` wird an jedem bedingten Sprung (`j* != jmp`) die reale Sprungentscheidung (`next_va != addr + ins_len`) als `; taken=1` bzw. `; taken=0` an die `i:`-Zeile angehängt — danach liefen alle **`6/6`** VM-Funktionen auf Anhieb mit **`Δ = 0`** Trace-Divergenz.
2. **Unhooked JIT vs. Per-Instruction FFI-Tracing:** Bei der vollen `r:/i:`-Textaufzeichnung über `UC_HOOK_CODE` ist Unicorn 2 (`800,76 ms`) durch Python-Callbacks, Capstone-Disassembly und je `16× reg_read()` **`3,60×` langsamer** als der kompakte Pure-Python-Emulator (`222,38 ms`). **Unhooked** (wie in unseren Live-DLL-Paritätstests, [`60_`](60_unicorn_capstone_vs_stdlib_bench.md) und [`72_`](72_unicorn_oep_unpack_and_rebuild_pipeline.md)) ist Unicorn 2 hingegen um Größenordnungen schneller (`144×–586×`). Optimale Arbeitsteilung: **Unicorn JIT für Fuzzing, Unpacking & Orakel — Trace-Hook nur für gezielte Lifting-Läufe.**
3. **Fixpunkt-IR (`5 -> 5`, `15 -> 15`):** Die bestehenden Devirtualizer vereinfachen bereits auf AST-Ebene vollständig (`mba_xor`/Komplementärmasken); [`ssa_mba_optimizer.py`](ssa_mba_optimizer.py) bestätigt anschließend den SSA-Fixpunkt ohne offene Reduktionen.

---

## 4. CLI & Tests

```bash
# Vollstaendige End-to-End-Bridge (alle 3 VM-DLLs, 6 Funktionen, Z3 unsat)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_vm_devirt_bridge.py --target all

# JSON-Export oder Einzel-VM mit Ablage im Temp-Verzeichnis
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_vm_devirt_bridge.py --target nested-vm --out-dir /tmp/uc_vm_out --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_vm_devirt_bridge.py --no-venv --json

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_vm_devirt_bridge.py -v
```
