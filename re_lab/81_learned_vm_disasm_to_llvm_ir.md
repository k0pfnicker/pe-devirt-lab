# 81 – Vollständige Black-Box-Kette: Gelerntes VM-Disassembly → SiMBA → SSA-LLVM-IR → C11 → Z3 (`learned_vm_ir_lifter.py`)

Dieses Dokument beschreibt **RE-Lab Welle 28 (`re-blackbox-disasm-to-llvm-ir`)**: Den krönenden Abschluss der Black-Box-Devirtualisierungskette **`69_ → 78_ → 81_`**. Das Werkzeug [`learned_vm_ir_lifter.py`](learned_vm_ir_lifter.py) samt Testsuite [`test_learned_vm_ir_lifter.py`](test_learned_vm_ir_lifter.py) liftet ausschließlich das aus [`auto_vm_handler_semantics.py`](auto_vm_handler_semantics.py) gelernte VM-Disassembly — **ohne** `toy_*.{c,h}` und **ohne** die bisherigen Trace-Devirtualizer (`toy_vm_x64_devirt.py`, `reg_vm_x64_devirt.py`) — über **SiMBA** ([`mba_linear_solver.py`](mba_linear_solver.py)) direkt in optimiertes **SSA-LLVM-IR**, kompiliert nach **C11 (`-Wpedantic`)** und beweist Äquivalenz zu unseren Trace-Referenzen per **Z3 5.5.0 `QF_BV` `unsat`**.

---

## 1. End-to-End-Pipeline (`69_ → 78_ → 81_`)

```mermaid
flowchart LR
    A["toy_stack_vm.dll / toy_reg_vm.dll (read-only)"] --> B["69_: Auto-VM-Detektor"]
    B --> C["78_: Z3-Handler-Semantik & Disassembly"]
    C --> D["81_: Symbolische VM + SiMBA-MBA-Synthese"]
    D --> E["SSA-LLVM-IR -> ssa_mba_optimizer -> C11"]
    E --> F["Z3 QF_BV unsat vs. 21_/36_ + Live-Unicorn-DLL"]
```

---

## 2. Ergebnisse (`--target all`, `10,96 s`, `TemporaryDirectory`, `re_lab/out/` unverändert)

| VM | Funktion | Disasm-Insns | AST (`roh → SiMBA`) | Reduktion | `IR`-Insts | `C11`-Zeilen | **Z3 `QF_BV` vs. Referenz** (`ms`) | GCC `-Wpedantic` | Live-Unicorn-DLL |
|---|---|---:|---|---:|---:|---:|---|---|---|
| **`stack-vm`** | `learned_stack_vm_pure_mix` | `53` | **`75 → 7`** | **`−90,67 %`** | `7` | **`2`** | **`unsat` (`0,19`)** vs. [`toy_vm_x64_pure_mix.ll`](out/toy_vm_x64_pure_mix.ll) | `True` | `24/24` (`True`) |
| **`stack-vm`** | `learned_stack_vm_bitwise_merged` | `131` | **`28 → 9`** | **`−67,86 %`** | `17` | **`7`** | **`unsat` (`0,10`)** vs. [`toy_vm_x64_bitwise_merged.ll`](out/toy_vm_x64_bitwise_merged.ll) | `True` | `24/24` (`True`) |
| **`reg-vm`** | `learned_reg_vm_pure_mix` | `19` | **`75 → 7`** | **`−90,67 %`** | `7` | **`2`** | **`unsat` (`0,16`)** vs. [`toy_reg_vm_x64_pure_mix.ll`](out/toy_reg_vm_x64_pure_mix.ll) | `True` | `24/24` (`True`) |
| **`reg-vm`** | `learned_reg_vm_bitwise_merged` | `27` | **`20 → 9`** | **`−55,00 %`** | `17` | **`7`** | **`unsat` (`0,10`)** vs. [`toy_reg_vm_x64_bitwise_merged.ll`](out/toy_reg_vm_x64_bitwise_merged.ll) | `True` | `24/24` (`True`) |

**Synthetisierte Ausdrücke (rein durch SiMBA aus dem gelernten Bytecode-Strom):**
- `pure_mix` (beide VMs): **`(0x9e3779b9 add ((arg0 xor 0xa3c59ac3) rol 0x7))`**
- `bitwise_merged` (beide VMs): **`(arg0 and arg1) | (arg0 or arg1) | (arg0 xor arg1)`**

*(Entscheidender SiMBA-Trick: kleine Skalarfaktoren `2 * (a & b)` links anordnen und große 32-Bit-Konstanten wie `0xa3c59ac3` / `0x9e3779b9` sowie `rol` als symbolische Platzhaltervariablen abstrahieren — dadurch kollabierten alle MBAs von `75 → 7` bzw. `28/20 → 9` Knoten, und die Z3-Beweiszeit fiel von `44 ms` auf **`0,10–0,19 ms`**!)*

---

## 3. Vergleich: Trace-Lifting ([`21_`](21_blackbox_x64_vm_devirtualization.md) / [`36_`](36_blackbox_reg_vm_devirtualization.md)) vs. Semantics-Lifting (`81_`)

| Kriterium | Trace-Lifting (`21_` / `36_`) | Gelerntes Semantics-Lifting (`81_`) |
|---|---|---|
| **Eingangsbasis** | Roher nativer x86-64-Register-/Instruktions-Trace (`3.436` / `758` Schritte) | **Nur gelerntes VM-Disassembly** (`53` / `19` virtuelle Instruktionen!) |
| **Wiederverwendbarkeit** | Pro Pfad erneute x86-64-Symbolausführung | Einmal gelernte Handler gelten für **beliebige Bytecode-Programme derselben VM** |
| **MBA-Elimination** | Spezielles Peephole- & AST-Folding im Devirtualizer | Allgemeine **SiMBA-Synthese** ([`mba_linear_solver.py`](mba_linear_solver.py)) ohne Formeltabelle |
| **Ergebnis-C11** | `2` / `7` Codezeilen | **`2` / `7` Codezeilen (Z3 `QF_BV` `unsat` äquivalent!)** |
| **Fehlerverhalten** | Wirft bei unbekanntem x64-Opcode | Wirft **`ValueError`** bei `UNKNOWN_COMPLEX` statt falsches IR zu emittieren |

---

## 4. Negativtest & CLI

- **`reject_unknown_complex_mnemonic`:** Ein synthetisches Disassembly mit `UNKNOWN_COMPLEX` bricht sofort sauber mit `ValueError` ab (`raised_value_error = True`, `passed = True`).

```bash
# Vollstaendige Black-Box-Kette (Stack-VM & Reg-VM + Z3 + Live-Unicorn-DLL)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/learned_vm_ir_lifter.py --target all

# JSON-Ausgabe oder Einzel-VM mit Ablage im Temp-Verzeichnis
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/learned_vm_ir_lifter.py --target reg-vm --out-dir /tmp/learned_lift --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/learned_vm_ir_lifter.py --no-venv --json

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_learned_vm_ir_lifter.py -v
```
