# 34 – Vollautomatische Brücke: `mini_symexec` → UNSAT-Pruning → SSA LLVM IR → C11

Dieser Bericht dokumentiert den Abschluss von **RE-Lab Welle 12** (`re-sym2ir`):
[`symexec_to_llvm_ir.py`](symexec_to_llvm_ir.py) schließt die komplette `angr` + `hackyboiz`-Automatisierungskette **ohne manuelle Traces und ohne manuelle `vbraddr`-Angaben**. Die erreichbaren Pfade und ihre symbolischen `PathConstraint`s stammen direkt aus der Worklist-Exploration von [`mini_symexec.py`](mini_symexec.py), werden nach Entfernung tautologischer/redundanter Guards über [`cff_multi_trace_merge.py`](cff_multi_trace_merge.py) zu einem Entscheidungs-CFG verschmolzen, als streng typisiertes SSA-LLVM-IR emittiert und über [`ir_to_c_decompiler.py`](ir_to_c_decompiler.py) (`--emit-c`) zu warnungsfreiem C11 rückübersetzt.

---

## 1. Artefakte dieser Welle

| Datei | Größe | Zeilen | Zweck |
|---|---:|---:|---|
| [`symexec_to_llvm_ir.py`](symexec_to_llvm_ir.py) | 18.050 B | 457 | Brücke `mini_symexec` → Ausdrucks-Parser → Guard-Filter → `build_decision_tree` → SSA-LLVM-IR (`@llvm.fshl.i32` / `phi i32`) → `--emit-c` / `--json` |
| [`test_symexec_to_ir.py`](test_symexec_to_ir.py) | 8.667 B | 207 | `unittest`-Suite: SSA-/Dominator-/Phi-Checks, Negativtest gegen tote `UNSAT`-Köder, `-Wpedantic`-C11-Compile, **1.500 Zufallstupel** (IR **und** `.c`), CLI `--json` / `--target pure_mix` |
| [`out/symexec_bitwise_merged.ll`](out/symexec_bitwise_merged.ll) | 1.264 B | 30 | Vollautomatisch erzeugtes 3-Pfad-SSA-IR für `vm_bitwise_func` (6 Blöcke, 1 `phi i32`, 15 IR-Insts) |
| [`out/symexec_opaque_pruned.ll`](out/symexec_opaque_pruned.ll) | 1.124 B | 24 | Vollautomatisch erzeugtes 2-Pfad-SSA-IR für `opaque_dead_branch_fixture` (4 Blöcke, 1 `phi i32`, 11 IR-Insts; **3× `UNSAT` eliminiert**) |
| [`34_symexec_auto_cfg_to_llvm_ir.md`](34_symexec_auto_cfg_to_llvm_ir.md) | — | — | Dieser Bericht |

---

## 2. End-to-End-Pipeline

```mermaid
flowchart LR
    BC["VM-Bytecode<br/>(175 B / 101 B / 126 B)"] --> SX["mini_symexec.py<br/>(FIFO-Worklist + Forking)"]
    SX --> PR["UNSAT-Pruning<br/>(opake & widerspruechliche Zweige weg)"]
    PR --> GF["Guard-Filter<br/>(Tautologien & implizite ne weg)"]
    GF --> DT["cff_multi_trace_merge.py<br/>(build_decision_tree)"]
    DT --> IR["SSA LLVM IR (.ll)<br/>(i64->trunc->i32, phi i32)"]
    IR --> C11["ir_to_c_decompiler.py<br/>(--emit-c, -Wpedantic OK)"]
```

### Guard-Bereinigung am Beispiel `opaque_dead_branch_fixture`

| Pfad | Rohe `mini_symexec`-Constraints | Gefilterte (tautologisch / redundant) | Effektiver CFG-Guard |
|---|---|---|---|
| `P0` (`arg0 \| arg1`) | `0x0 != 0x1`, `0xffffffff != 0x0`, `arg2 != 0x0` | `0x00000000 != 0x1`, `0xffffffff != 0x0` | `trunc32(arg2) != 0x0` |
| `P1` (`arg0 & arg1`) | `0x0 != 0x1`, `0xffffffff != 0x0`, `arg2 == 0x0`, `arg2 != 0x1` | `0x00000000 != 0x1`, `0xffffffff != 0x0`, `arg2 != 0x1` *(impliziert durch `== 0`)* | `trunc32(arg2) == 0x0` |

Alle Parameter werden einheitlich als `i64 %arg0..%arg2` typisiert und in `entry` auf `i32` trunkiert (`trunc i64 %argN to i32`), sodass obere 32 Bits garantiert keinen Einfluss auf Branch-Entscheidung oder Rückgabewert haben — konsistent mit [`out/obf_cff_bitwise_merged.ll`](out/obf_cff_bitwise_merged.ll) und [`out/toy_vm_x64_bitwise_merged.ll`](out/toy_vm_x64_bitwise_merged.ll).

---

## 3. Kennzahlen

| Zielprogramm | `states` | `forks` | Erreichbar | Geprunt (`UNSAT`) | Erzeugtes `.ll` | Blöcke | IR-Insts | C11-Body-Z. | Witnesses verifiziert |
|---|---:|---:|---:|---:|---|---:|---:|---:|---|
| `vm_bitwise_func` | 5 | 2 | **3** | 0 | [`out/symexec_bitwise_merged.ll`](out/symexec_bitwise_merged.ll) | 6 | **15** | **7** | `True` |
| `opaque_dead_branch_fixture` | 6 | 4 | **2** | **3** | [`out/symexec_opaque_pruned.ll`](out/symexec_opaque_pruned.ll) | 4 | **11** | **5** | `True` |
| `vm_pure_mix` *(optional `--target pure_mix`)* | 1 | 0 | **1** | 0 | *(nur `--emit-c` / stdout)* | 1 | **5** | **2** | `True` |

Eliminierte Köderzweige in `symexec_opaque_pruned.ll`:
- `0x00000000 == 0x1` (`opaque_even_consec_prod` → Köder `0xDEADBEEF` entfernt)
- `0xffffffff == 0x0` (`opaque_taut_or_not` → Köder `0xCAFEBABE` entfernt)
- `arg2 == 0x1` (`contradiction_eq_eq` unter `arg2 == 0` → Köder `0xBAD00001` entfernt)

---

## 4. Vollständige Ausgaben

### 4.1 [`out/symexec_bitwise_merged.ll`](out/symexec_bitwise_merged.ll)

```llvm
; Vollautomatisch via re_lab/symexec_to_llvm_ir.py (mini_symexec -> UNSAT-Pruning -> CFG-Merge -> SSA LLVM IR)
; SymExec: states=5, forks=2, reachable=3, pruned_UNSAT=0
; Geprunte UNSAT-Zweige: keine
; Pfadbedingungen:
;  if_eq0: trunc32(arg2) == 0x0 -> (and32 trunc32(arg0) trunc32(arg1)) [P0]
;  if_eq1: trunc32(arg2) != 0x0 && trunc32(arg2) == 0x1 -> (or32 trunc32(arg0) trunc32(arg1)) [P1]
;  else: trunc32(arg2) != 0x0 && trunc32(arg2) != 0x1 -> (xor32 trunc32(arg0) trunc32(arg1)) [P2]
define i32 @symexec_bitwise_merged(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; Guard @ 0x0 (cmp @ 0x0): trunc32(arg2) == 0x0
  %t0 = trunc i64 %arg0 to i32
  %t1 = trunc i64 %arg1 to i32
  %t2 = trunc i64 %arg2 to i32
  %c0 = icmp eq i32 %t2, 0
  br i1 %c0, label %if_eq0, label %chk_eq1
if_eq0: ; flag=0 (40 Schritte) | P0
  %v0 = and i32 %t0, %t1
  br label %merge
chk_eq1: ; Guard @ 0x1 (cmp @ 0x1): trunc32(arg2) == 0x1
  %c1 = icmp eq i32 %t2, 1
  br i1 %c1, label %if_eq1, label %else
if_eq1: ; flag=1 (45 Schritte) | P1
  %v1 = or i32 %t0, %t1
  br label %merge
else: ; flag=2 (46 Schritte) | P2
  %v2 = xor i32 %t0, %t1
  br label %merge
merge: ; gemeinsamer Exit-Join (3 Pfade)
  %ret = phi i32 [ %v0, %if_eq0 ], [ %v1, %if_eq1 ], [ %v2, %else ]
  ret i32 %ret
}
```

### 4.2 [`out/symexec_opaque_pruned.ll`](out/symexec_opaque_pruned.ll)

```llvm
; Vollautomatisch via re_lab/symexec_to_llvm_ir.py (mini_symexec -> UNSAT-Pruning -> CFG-Merge -> SSA LLVM IR)
; SymExec: states=6, forks=4, reachable=2, pruned_UNSAT=3
; Geprunte UNSAT-Zweige: 0x00000000 == 0x1 [opaque_even_consec_prod]; 0xffffffff == 0x0 [opaque_taut_or_not]; arg2 == 0x1 [contradiction_eq_eq]
; Gefilterte tautologische/redundante Guards: 0x00000000 != 0x1, 0xffffffff != 0x0, arg2 != 0x1
; Pfadbedingungen:
;  if_eq0: trunc32(arg2) == 0x0 -> (and32 trunc32(arg0) trunc32(arg1)) [P1]
;  else: trunc32(arg2) != 0x0 -> (or32 trunc32(arg0) trunc32(arg1)) [P0]
define i32 @symexec_opaque_pruned(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; Guard @ 0x0 (cmp @ 0x0): trunc32(arg2) == 0x0
  %t0 = trunc i64 %arg0 to i32
  %t1 = trunc i64 %arg1 to i32
  %t2 = trunc i64 %arg2 to i32
  %c0 = icmp eq i32 %t2, 0
  br i1 %c0, label %if_eq0, label %else
if_eq0: ; flag=0 (29 Schritte) | P1
  %v0 = and i32 %t0, %t1
  br label %merge
else: ; flag=1 (25 Schritte) | P0
  %v1 = or i32 %t0, %t1
  br label %merge
merge: ; gemeinsamer Exit-Join (2 Pfade)
  %ret = phi i32 [ %v0, %if_eq0 ], [ %v1, %else ]
  ret i32 %ret
}
```

### 4.3 Dekompiliertes C11 (`symexec_to_llvm_ir.py --emit-c`)

```c
uint32_t symexec_bitwise_merged(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    if ((uint32_t)arg2 == 0u) {
        return (uint32_t)arg0 & (uint32_t)arg1;
    } else if ((uint32_t)arg2 == 1u) {
        return (uint32_t)arg0 | (uint32_t)arg1;
    } else {
        return (uint32_t)arg0 ^ (uint32_t)arg1;
    }
}

uint32_t symexec_opaque_pruned(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    if ((uint32_t)arg2 == 0u) {
        return (uint32_t)arg0 & (uint32_t)arg1;
    } else {
        return (uint32_t)arg0 | (uint32_t)arg1;
    }
}
```

---

## 5. Verifikation

Aufruf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_symexec_to_ir.py -v`

| Testfall | Geprüfte Invariante | Ergebnis |
|---|---|---|
| `test_01_ssa_validation_reproducibility_and_negative_pruning` | `validate_typed_ssa`, byte-exakte Reproduzierbarkeit, Blockstruktur, `15`/`11` IR-Insts, **0** Treffer für `0xdeadbeef`/`0xcafebabe`/`0xbad00001`/`mul`/`xor` in `symexec_opaque_pruned` | `ok` |
| `test_02_parity_1500_random_ll_and_compiled_c11` | `gcc -std=c11 -Wall -Wextra -Werror -Wpedantic -c` auf beiden `--emit-c`-Ausgaben + bit-exakte Laufzeitparität von **`.ll` UND `.c`** auf **1.500 deterministischen 64-Bit-Zufallstupeln** + Randwerten (`flag ∈ {0, 1, 2, 3, 42, 0xFFFFFFFF}`, obere 32 Bits) | `ok` |
| `test_03_cli_json_and_pure_mix_emit_c` | CLI `--json --no-write` und `--target pure_mix --emit-c --no-write` (`rotl32`, `0xa3c59ac3u`) | `ok` |

Gesamtergebnis: **`Ran 3 tests in 1.486s — OK`**.
