# 48 – Strikt Black-Box 2-Layer-Nested-VM-Devirtualisierung (`nested_vm_x64_devirt.py`)

Dieses Dokument beschreibt **RE-Lab Welle 17 (`re-nested-devirt`)**: Die **strikt black-box** ausgeführte End-to-End-Devirtualisierung der zweischichtigen Custom-VM [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) (`Outer 4-Reg-VM → Inner MBA-Stack-VM`, dokumentiert in [`40_nested_two_layer_vm_emulation.md`](40_nested_two_layer_vm_emulation.md)) — von den rohen nativen x86-64-`r:`/`i:`-Traces über automatische Ebenentrennung, symbolische Ausführung, SiMBA-Auflösung der inneren MBA-Identitäten, SSA-Optimierung und C11-Rekompilierung bis hin zum formalen **`QF_BV`-SMT-LIB2-Äquivalenzbeweis** gegen beide Single-Layer-Devirtualizer ([`21_blackbox_x64_vm_devirtualization.md`](21_blackbox_x64_vm_devirtualization.md), [`36_blackbox_reg_vm_devirtualization.md`](36_blackbox_reg_vm_devirtualization.md)).

> **Black-Box-Garantie:** [`nested_vm_x64_devirt.py`](nested_vm_x64_devirt.py) liest weder `toy_nested_vm_demo.c`, noch `OUTER_*_RVA`/`INNER_*_RVA`, noch `ref_nested_*` oder Bytecode-Strukturen (abgesichert per `ast`-Unit-Test in [`test_nested_vm_devirt.py`](test_nested_vm_devirt.py)).

---

## 1. Erzeugte Artefakte

| Datei | Rolle |
|---|---|
| [`nested_vm_x64_devirt.py`](nested_vm_x64_devirt.py) | Black-Box-Lifter (`--emit-ir`, `--emit-c`, `--emit-smt2`, `--json`; nur Python-3-Stdlib + read-only Imports) |
| [`test_nested_vm_devirt.py`](test_nested_vm_devirt.py) | `unittest`-Suite (AST-Black-Box-Check, Ebenenerkennung, Cross-VM-AST, `-Wpedantic`-C11-Parität vs. echte DLL) |
| [`out/toy_nested_vm_x64_pure_mix.ll`](out/toy_nested_vm_x64_pure_mix.ll) | Devirtualisiertes SSA-LLVM-IR (`610 → 5` IR-Insts, `@llvm.fshl.i32`) |
| [`out/toy_nested_vm_x64_pure_mix.c`](out/toy_nested_vm_x64_pure_mix.c) | Dekompiliertes C11 (`2` Body-Zeilen) |
| [`out/toy_nested_vm_x64_bitwise_merged.ll`](out/toy_nested_vm_x64_bitwise_merged.ll) | Verschmolzenes Multi-Branch-SSA-LLVM-IR (`2.052 → 15` IR-Insts, `6` Blöcke, `1` `phi i32`) |
| [`out/toy_nested_vm_x64_bitwise_merged.c`](out/toy_nested_vm_x64_bitwise_merged.c) | Dekompiliertes C11 (`7` Body-Zeilen, `if / else if / else`) |
| [`out/proofs/nested_vm_pure_mix_equiv.smt2`](out/proofs/nested_vm_pure_mix_equiv.smt2) | Valider `QF_BV`-Miter (`nested_2l == stack_1l == reg_1l`, `BV64`-Eingaben, `:status unsat`) |
| [`out/proofs/nested_vm_bitwise_merged_equiv.smt2`](out/proofs/nested_vm_bitwise_merged_equiv.smt2) | Valider `QF_BV`-Miter (`nested_2l == stack_1l == reg_1l`, `BV64`-Eingaben, `:status unsat`) |

---

## 2. Automatische Black-Box-Ebenentrennung & Pipeline

```mermaid
flowchart LR
    DLL["toy_nested_vm_demo.dll @ 0x200000000"] --> TR["Live r:/i:-Traces (capture_live_trace)"]
    TR --> LD["Black-Box Layer-Discovery (call-Tiefe + jmp reg)"]
    TR --> SYM["Symbolische x64-Ausfuehrung (cdqe + cmovne-Guards)"]
    SYM --> SIMBA["SiMBA / Nested-MBA + komplementaere Masken (~c)"]
    SIMBA --> MRG["CFG-Merge (build_decision_tree) + ssa_mba_optimizer"]
    MRG --> IR["SSA LLVM IR (5 + 15 Insts)"]
    IR --> C11["ir_to_c_decompiler (2 + 7 C-Zeilen)"]
    IR --> SMT["equiv_checker_smt2 (QF_BV vs. 1L Stack & Reg)"]
```

### 2.1 Dynamisch entdeckte Dispatch-Ebenen (ohne RVA-Peeking)

`detect_vm_layers_blackbox()` verfolgt allein die Laufzeit-`call`/`ret`-Verschachtelungstiefe und heiße indirekte `jmp <reg>`-Sprünge:

| Trace | `depth=0` (`wrapper_export`) | `depth=1` (`outer_vm_loop`) | `depth=2` (`inner_vm_loop`) | Outer-Dispatch-PC | Inner-Dispatch-PC |
|---|---:|---:|---:|---|---|
| `nested_vm_mix` (`610`) | `18` | `275` (`8` Dispatches) | `317` (`12` Dispatches) | `0x2000017eb` | `0x20000159b` |
| `nested_vm_bitwise:0` (`641`) | `19` | `268` (`8` Dispatches) | `354` (`14` Dispatches) | `0x2000017eb` | `0x20000159b` |
| `nested_vm_bitwise:1` (`731`) | `19` | `348` (`11` Dispatches) | `364` (`14` Dispatches) | `0x2000017eb` | `0x20000159b` |
| `nested_vm_bitwise:2` (`680`) | `19` | `348` (`11` Dispatches) | `313` (`12` Dispatches) | `0x2000017eb` | `0x20000159b` |

*(Alle vier Schrittzahlen und Dispatch-Zählungen decken sich exakt mit den Referenzwerten aus [`traces/nested_vm_summary.json`](traces/nested_vm_summary.json), wurden aber vollständig ohne feste Adressen allein aus den Traces wiedergefunden.)*

### 2.2 Drei technische Schlüssellösungen

1. **Branchless-Guards via `cmovne`:** Die Outer-Reg-VM kodiert `O_OP_JNZ` nicht als `je`/`jne`, sondern branchless über `cmp -> sete al -> test r15d, r15d -> cmovne rax, r13 @ 0x20000184e` (`cmp @ 0x20000182e`). Durch Erweiterung des symbolischen Executors auf `cmove`/`cmovne`-`BranchDecision`-Protokollierung wurden beide Pfade (`arg2 == 0`, `arg2 == 1`, `else`) sauber extrahiert.
2. **SiMBA-Kollaps der inneren Stack-VM-MBAs (Welle 14/15 wiederverwendet):**
   - `bitwise:1`: `(a ^ b) - (0 - (a & b))` → **`arg0 | arg1`**.
   - `bitwise:2`: `(a & ~b) - (0 - (b & ~a))` → **`arg0 ^ arg1`**.
   - `pure_mix`: Nach automatischer Normalisierung komplementärer Maskenpaare (`0x5c3a653c == ~0xa3c59ac3 mod 2^32`) zu temporären Variablen löst [`mba_linear_solver.py`](mba_linear_solver.py) `(x & ~m) - ((x & m) - m)` rein algebraisch zu **`arg0 ^ 0xa3c59ac3`** auf!
3. **SSA-Fixpunkt & Magic-Check:** [`ssa_mba_optimizer.py`](ssa_mba_optimizer.py) (`run_pipeline`, `validate_each=True`) bestätigt SSA-Minimalität und Idempotenz; [`magic_div_and_const_pass.py`](magic_div_and_const_pass.py) prüft auf versteckte Magic-Multiplier (`0` Funde).

---

## 3. Reduktionsquoten & Vergleich über alle 3 VM-Architekturen (`21_`, `36_`, `48_`)

| Funktion / Architektur | x86-64-Schritte | LLVM-IR-Insts | C11-Body-Zeilen | Reduktion `x64 -> IR` | Reduktion `x64 -> C11` | Cross-VM-AST-Gleichheit |
|---|---:|---:|---:|---:|---:|---|
| **`pure_mix` — 1L Stack-VM** ([`21_`](21_blackbox_x64_vm_devirtualization.md)) | `3.436` | **`5`** | **`2`** | `-99,85 %` (`687,2×`) | `-99,94 %` | *(Referenz)* |
| **`pure_mix` — 1L Register-VM** ([`36_`](36_blackbox_reg_vm_devirtualization.md)) | `758` | **`5`** | **`2`** | `-99,34 %` (`151,6×`) | `-99,74 %` | `True` (vs. 1L Stack) |
| **`pure_mix` — 2L Nested VM** *(Welle 17)* | **`610`** | **`5`** | **`2`** | **`-99,18 %` (`122,0×`)** | **`-99,67 %`** | **`True` (vs. 1L Stack & 1L Reg)** |
| **`bitwise` Merge — 1L Stack-VM** ([`21_`](21_blackbox_x64_vm_devirtualization.md)) | `8.344` | **`15`** | **`7`** | `-99,82 %` (`556,3×`) | `-99,92 %` | *(Referenz)* |
| **`bitwise` Merge — 1L Register-VM** ([`36_`](36_blackbox_reg_vm_devirtualization.md)) | `1.194` | **`15`** | **`7`** | `-98,74 %` (`79,6×`) | `-99,41 %` | `True` (vs. 1L Stack) |
| **`bitwise` Merge — 2L Nested VM** *(Welle 17)* | **`2.052`** | **`15`** | **`7`** | **`-99,27 %` (`136,8×`)** | **`-99,66 %`** | **`True` (vs. 1L Stack & 1L Reg)** |
| **Gesamt — 1L Stack-VM** | `11.780` | **`20`** | **`9`** | `-99,83 %` (`589,0×`) | `-99,92 %` | *(Referenz)* |
| **Gesamt — 1L Register-VM** | `1.952` | **`20`** | **`9`** | `-98,98 %` (`97,6×`) | `-99,54 %` | `True` |
| **Gesamt — 2L Nested VM** *(Welle 17)* | **`2.662`** | **`20`** | **`9`** | **`-99,25 %` (`133,1×`)** | **`-99,66 %`** | **`True` (`QF_BV`-valid)** |

---

## 4. Dekompiliertes C11-Ergebnis

```c
// out/toy_nested_vm_x64_pure_mix.c (610 x64 -> 5 IR -> 2 C-Zeilen)
uint32_t toy_nested_vm_x64_pure_mix(uint64_t arg0) {
    uint32_t v1 = (uint32_t)arg0 ^ 0xa3c59ac3u;
    return rotl32(v1, 7u) + 0x9e3779b9u;
}

// out/toy_nested_vm_x64_bitwise_merged.c (2.052 x64 -> 15 IR -> 7 C-Zeilen)
uint32_t toy_nested_vm_x64_bitwise_merged(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    if ((uint32_t)arg2 == 0u) {
        return (uint32_t)arg0 & (uint32_t)arg1;
    } else if ((uint32_t)arg2 == 1u) {
        return (uint32_t)arg0 | (uint32_t)arg1;
    } else {
        return (uint32_t)arg0 ^ (uint32_t)arg1;
    }
}
```

---

## 5. Verifikation & CLI

```bash
# Vollstaendige Black-Box-Devirtualisierung + Export aller Artefakte
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/nested_vm_x64_devirt.py \
  --emit-ir --emit-c --emit-smt2 --json

# Unit-Tests (inkl. AST-Black-Box-Check, GCC -Wpedantic, 3.011 Oracle- + 60 Live-DLL-Checks)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_nested_vm_devirt.py -v
```
