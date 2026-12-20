# 84 – 2-Layer Nested-VM Handler-Semantik → SSA-LLVM-IR → C11 → Z3 (`nested_vm_sem_lifter.py`)

Dieses Dokument beschreibt **RE-Lab Welle 29 (`re-nested-blackbox-sem-lift`)**: Die Ausdehnung der strikten Black-Box-Semantik-Pipeline (**`69_ → 78_ → 81_ → 84_`**) auf unsere verschachtelte 2-Ebenen-VM [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) (`Outer Register-VM @ Depth 1` → `Inner Stack-VM @ Depth 2`). Das Werkzeug [`nested_vm_sem_lifter.py`](nested_vm_sem_lifter.py) samt Testsuite [`test_nested_vm_sem_lifter.py`](test_nested_vm_sem_lifter.py) arbeitet ohne `toy_nested_vm_demo.{c,h}` und ohne `nested_vm_x64_devirt.py`, lernt Outer-, Bridge- (`CALL_INNER`) und Inner-Handler mit **Z3 5.5.0 `QF_BV`**, fusioniert beide Schichten in **eine** SSA-LLVM-IR-Funktion und beweist Gleichheit zu [`48_`](48_nested_two_layer_vm_devirtualization.md) per **Z3 `unsat`**.

---

## 1. 2-Layer Black-Box-Pipeline

```mermaid
flowchart LR
    A["toy_nested_vm_demo.dll (read-only)"] --> B["69_: Auto-Detection depths=[1,2]"]
    B --> C["Unicorn-2 + Capstone-5 Dual-Layer Slices"]
    C --> D["Z3 Handler-Semantik (Outer Reg + CALL_INNER + Inner Stack)"]
    D --> E["Fusioniertes Lifting + SiMBA-MBA-Synthese"]
    E --> F["SSA-LLVM-IR -> C11 (-Wpedantic) -> Z3 unsat vs. 48_"]
```

---

## 2. Ergebnisse (`--target all`, `3,18 s`, `TemporaryDirectory`, `re_lab/out/` unverändert)

| Funktion | Outer (`z3/unk`) | Inner (`z3/unk`) | AST (`roh → SiMBA`) | `IR` | `C11` | **Z3 `QF_BV` vs. `48_`** (`ms`) | GCC `-Wpedantic` | Live-Unicorn-DLL |
|---|---|---|---|---:|---:|---|---|---|
| **`learned_nested_pure_mix`** | `8` (`2 / 0`) | `12` (`5 / 0`) | **`11 → 7`** | `7` | **`2 L`** | **`unsat` (`0,16`)** vs. [`toy_nested_vm_x64_pure_mix.ll`](out/toy_nested_vm_x64_pure_mix.ll) | `True` | `24/24` (`True`) |
| **`learned_nested_bitwise_merged`** | `30` (`0 / 0`) | `40` (`20 / 0`) | **`37 → 9`** | `17` | **`7 L`** | **`unsat` (`0,14`)** vs. [`toy_nested_vm_x64_bitwise_merged.ll`](out/toy_nested_vm_x64_bitwise_merged.ll) | `True` | `24/24` (`True`) |

**Fusionierte Ausdrücke (rein aus den gelernten Outer- & Inner-Handlern):**
- `pure_mix`: **`(0x9e3779b9 add ((arg0 xor 0xa3c59ac3) rol 0x7))`** *(Inner-Stack-VM liefert `a ^ b`, Outer-Register-VM fusioniert `ROL` + `ADD`!)*
- `bitwise_merged`: **`(arg0 and arg1) | (arg0 or arg1) | (arg0 xor arg1)`** *(alle `3` inneren MBA-Zweige `(~a|b)-~a`, `(a&~b)+b`, `(a|b)-(a&b)` per SiMBA kollabiert!)*

---

## 3. Vergleich: 2-Layer-Trace-Devirt ([`48_`](48_nested_two_layer_vm_devirtualization.md)) vs. 2-Layer-Semantics-Devirt (`84_`)

| Kriterium | 2-Layer-Trace-Devirt (`48_`) | 2-Layer-Semantics-Devirt (`84_`) |
|---|---|---|
| **Eingangsbasis** | Roher nativer x86-64-Trace (`610` / `2.052` Schritte) | **Nur gelernte 2-Layer-Ops** (`8 O + 12 I` / `30 O + 40 I`) |
| **Bridge-Mechanismus** | Native `call`/`ret`-Symbolik durch `nested_vm_x64_devirt.py` | Explizit gelerntes **`CALL_INNER`**-Op + Inner-Program-Fusion |
| **Handler-Beweise** | Implizit über Trace-Ausführung | Explizit **`27× Z3 QF_BV unsat`** (`2` Outer + `25` Inner), **`0` `UNKNOWN_COMPLEX`** |
| **MBA-Elimination** | Spezielle Komplementärmasken-Abstraktion | Wiederverwendete **SiMBA**-Synthese ([`learned_vm_ir_lifter.py`](learned_vm_ir_lifter.py)) |
| **C11-Ergebnis** | `2` / `7` Codezeilen | **`2` / `7` Codezeilen (`Z3 QF_BV unsat`, `0,14–0,16 ms`!)** |
| **Fehlerverhalten** | Wirft bei unbekanntem x64-Befehl | **`ValueError`** bei `UNKNOWN_COMPLEX` auf **Outer- UND Inner-Ebene** |

---

## 4. Negativtests & CLI

- **Outer `UNKNOWN_COMPLEX`:** `outer_unknown_raises_value_error = True`
- **Inner `UNKNOWN_COMPLEX`:** `inner_unknown_raises_value_error = True` → **`passed = True`**

```bash
# Vollstaendiger 2-Layer-Semantik-Lift (pure_mix & bitwise + Z3 + Live-DLL)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/nested_vm_sem_lifter.py --target all

# JSON-Export oder einzelnes Ziel mit Ablage im Temp-Verzeichnis
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/nested_vm_sem_lifter.py --target pure_mix --out-dir /tmp/nested_sem --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/nested_vm_sem_lifter.py --no-venv --json

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_nested_vm_sem_lifter.py -v
```
