# 87 – Meilenstein-Benchmark: 3 unabhängige VM-Devirtualisierungs-Paradigmen (`devirt_paradigm_bench.py`)

Dieses Dokument beschreibt **RE-Lab Welle 30 (`re-3way-devirt-capstone-bench`)**: Den Gesamtvergleich [`devirt_paradigm_bench.py`](devirt_paradigm_bench.py) samt Testsuite [`test_devirt_paradigm_bench.py`](test_devirt_paradigm_bench.py) über **alle `3` im Projekt entwickelten Devirtualisierungs-Paradigmen** und **alle `6` VM-Funktionen** (`toy_stack_vm.dll`, `toy_reg_vm.dll`, `toy_nested_vm_demo.dll` × `pure_mix` / `bitwise`) — inklusive **`18/18` formaler Z3-`QF_BV`-`unsat`-Paarbeweise** (`A == B`, `B == C`, `A == C`) und **`144/144` Live-Unicorn-2-DLL-Checks**, komplett im `TemporaryDirectory` (`re_lab/out/` bleibt unverändert).

---

## 1. Die drei unabhängigen Paradigmen

```mermaid
flowchart LR
    DLL["3 eigene VM-DLLs (read-only)"] --> A["Paradigma A: Pure-Python Trace (devirt_pipeline.py)"]
    DLL --> B["Paradigma B: Unicorn-2 Trace-Bridge (75_)"]
    DLL --> C["Paradigma C: Zero-Source Semantics (81_ / 84_)"]
    A --> Z["18/18 Z3 5.5.0 QF_BV unsat (A==B, B==C, A==C)"]
    B --> Z
    C --> Z
```

---

## 2. Vollständige 3×6-Vergleichstabelle (`--target all`, `Z3 5.5.0`, `all_ok = True`)

| VM | Funktion | Paradigma A (`IR` / `C11`) | Paradigma B (`IR` / `C11`) | Paradigma C (`IR` / `C11`) | **Z3 `A==B`** (`ms`) | **Z3 `B==C`** (`ms`) | **Z3 `A==C`** (`ms`) | Live-DLL |
|---|---|---|---|---|---|---|---|---:|
| **`stack-vm`** | `pure_mix` | `5` / `2 L` | `5` / `2 L` | `7` / `2 L` | **`unsat`** (`0,117`) | **`unsat`** (`0,114`) | **`unsat`** (`0,132`) | `24/24` |
| **`stack-vm`** | `bitwise` | `15` / `7 L` | `15` / `7 L` | `17` / `7 L` | **`unsat`** (`0,109`) | **`unsat`** (`0,098`) | **`unsat`** (`0,102`) | `24/24` |
| **`reg-vm`** | `pure_mix` | `5` / `2 L` | `5` / `2 L` | `7` / `2 L` | **`unsat`** (`0,136`) | **`unsat`** (`0,120`) | **`unsat`** (`0,116`) | `24/24` |
| **`reg-vm`** | `bitwise` | `15` / `7 L` | `15` / `7 L` | `17` / `7 L` | **`unsat`** (`0,131`) | **`unsat`** (`0,120`) | **`unsat`** (`0,093`) | `24/24` |
| **`nested-vm`** | `pure_mix` | `5` / `2 L` | `5` / `2 L` | `7` / `2 L` | **`unsat`** (`0,175`) | **`unsat`** (`0,122`) | **`unsat`** (`0,108`) | `24/24` |
| **`nested-vm`** | `bitwise` | `15` / `7 L` | `15` / `7 L` | `17` / `7 L` | **`unsat`** (`0,102`) | **`unsat`** (`0,091`) | **`unsat`** (`0,090`) | `24/24` |
| **Gesamt (`6/6`)** | **Alle `3` VMs** | `60` / `27 L` | `60` / `27 L` | `72` / `27 L` | **`6/6 unsat`** | **`6/6 unsat`** | **`6/6 unsat`** | **`144/144`** |

*(Die `+2` IR-Instruktionen in Paradigma C — `7` statt `5` bzw. `17` statt `15` — sind rein harmlose, nicht gehoistete `trunc i64 %argN to i32`-Instruktionen; die generierten **C11-Bodies sind mit `2 L` bzw. `7 L` exakt gleich groß**, und alle **`18/18` Z3-Beweise** fallen in **`0,090–0,175 ms`**.)*

---

## 3. Wall-Time- & Eigenschafts-Vergleich (ehrlich gemessen)

| Dimension | **A: Pure-Python Trace** ([`devirt_pipeline.py`](devirt_pipeline.py)) | **B: Unicorn-2 Trace-Bridge** ([`unicorn_vm_devirt_bridge.py`](unicorn_vm_devirt_bridge.py)) | **C: Zero-Source Semantics** ([`learned_vm_ir_lifter.py`](learned_vm_ir_lifter.py) / [`nested_vm_sem_lifter.py`](nested_vm_sem_lifter.py)) |
|---|---|---|---|
| **Wall-Time (alle `6` Fns)** | **`1.949,4 ms`** | `2.921,4 ms` | `13.910,2 ms` |
| **Abhängigkeiten** | **Reine Python-3-Stdlib** | `.venv` (`unicorn`, `capstone`, `z3`) | `.venv` (`unicorn`, `capstone`, `z3`) |
| **Eingangsbasis** | Eigener x64-Emulator-Trace | Auto-Detection (`69_`) + Unicorn-Trace | **Nur gelernte Handler-Semantik + Disassembly** |
| **MBA-Elimination** | AST-/Peephole-Folding | AST-/Peephole-Folding | Allgemeine **SiMBA-Synthese** (ohne Formeltabelle) |
| **Z3-Handler-Beweise** | nein (nur End-to-End-Miter) | nein (End-to-End-Miter `6/6 unsat`) | **ja (`32` Single-Layer + `27` Nested `unsat`)** |
| **Generalisierung** | Pro Trace neu ausführen | Pro Trace neu ausführen | **Einmal gelernte Handler → beliebige Programme** |
| **Stärke / Grenze** | Schnellster Gesamtlauf, 0 Deps | Echte CPU-Semantik (QEMU/TCG), FFI-Overhead beim Voll-Tracing | Höchste Abstraktion & Wiederverwendbarkeit, höherer Einmal-Syntheseaufwand |

---

## 4. CLI & Tests

```bash
# Vollstaendiger 3-Paradigmen-Benchmark (18/18 Z3 unsat + 144 Live-DLL-Checks)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_paradigm_bench.py --target all

# JSON-Export oder gezielte VM (stack-vm|reg-vm|nested-vm)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_paradigm_bench.py --target nested-vm --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_paradigm_bench.py --no-venv --json

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_devirt_paradigm_bench.py -v
```
