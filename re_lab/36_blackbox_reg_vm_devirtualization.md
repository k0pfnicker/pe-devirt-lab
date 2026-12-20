# 36 – Black-Box-Devirtualisierung der Register-VM (`toy_reg_vm_x64_*.trace` → kanonisches SSA LLVM IR)

Dieser Bericht dokumentiert den Abschluss von **RE-Lab Welle 13** (`re-regvm-devirt`):
Die **völlig unterschiedliche** 8-Register-3-Operanden-VM (`re_lab/toy_reg_vm.dll`) wird **rein black-box** anhand der vier gespeicherten, vollständigen nativen x86-64-`r:`/`i:`-Traces (`758`/`326`/`431`/`437` Schritte) devirtualisiert und anschließend über [`equiv_checker_smt2.py`](equiv_checker_smt2.py) formal gegen die devirtualisierten Stack-VM-Artefakte aus Welle 8 geprüft.

> **Architektur-übergreifendes Ergebnis:** Sowohl die Stack-VM (`11.780` x64-Schritte) als auch die Register-VM (`1.952` x64-Schritte) kollabieren **vollständig black-box auf exakt dieselbe kanonische SSA-LLVM-IR-Normalform** (`pure_mix_reg_eq_stack_ast = True`, `bitwise_merged_reg_eq_stack_ast = True`).

> **Strikte Black-Box-Regel:** [`reg_vm_x64_devirt.py`](reg_vm_x64_devirt.py) liest weder `toy_reg_vm.c`, noch `toy_reg_vm.h`, noch `reg_vm_get_*_bytecode` (per AST-Prüfung in [`test_reg_vm_x64_devirt.py`](test_reg_vm_x64_devirt.py) verifiziert). Konkrete `.rdata`-Bytes werden — wie bei einem realen Ziel — ausschließlich über den Speicher des Interpreters geladen.

---

## 1. Artefakte dieser Welle

| Datei | Größe | Zeilen | Zweck |
|---|---:|---:|---|
| [`reg_vm_x64_devirt.py`](reg_vm_x64_devirt.py) | 27.649 B | 599 | Black-Box-Lifter für `toy_reg_vm_x64_*.trace` (`cmova`, direkte `cmp`/`je`/`jne`-Guards, `ByteSymMem`, `equiv_checker_smt2`-Beweis, `--emit-c`, `--json`) |
| [`test_reg_vm_x64_devirt.py`](test_reg_vm_x64_devirt.py) | 9.356 B | 207 | `unittest`-Suite: AST-Black-Box-Hygiene, keine `.c`-Reste in `out/`, SSA-Check, Cross-VM-Strukturbeweis, `-Wpedantic`-C11-Compile (TempDir), **1.500 Zufallstupel** (IR **und** `.c`) |
| [`out/toy_reg_vm_x64_pure_mix.ll`](out/toy_reg_vm_x64_pure_mix.ll) | 592 B | 12 | Devirtualisiertes SSA-IR (`758 → 5` Insts, `@llvm.fshl.i32`) |
| [`out/toy_reg_vm_x64_bitwise_merged.ll`](out/toy_reg_vm_x64_bitwise_merged.ll) | 1.415 B | 30 | Verschmolzenes Multi-Branch-SSA-IR (`1.194 → 15` Insts, 6 Blöcke, 1 `phi i32`) |
| [`36_blackbox_reg_vm_devirtualization.md`](36_blackbox_reg_vm_devirtualization.md) | — | — | Dieser Bericht |

*(Keine neuen `.c`-Dateien unter `re_lab/out/`; `--emit-c` wird rein in stdout bzw. im `TemporaryDirectory` kompiliert und ausgeführt.)*

---

## 2. Wiederverwendung & genau zwei notwendige Erweiterungen

Durch Wiederverwendung von [`toy_vm_x64_devirt.py`](toy_vm_x64_devirt.py) (`ByteSymMem`, `SymCond`, `simplify_vm_expr`, IR-Emitter) wurden aus den 31 ausgeführten x86-64-Mnemonics von `reg_vm_exec` **30 auf Anhieb** abgedeckt. Nur zwei generische Ergänzungen waren nötig:

1. **`cmova` (`0x2000014c1`):** Standard-Bedingungsmove `¬CF ∧ ¬ZF` (wird hier für das konkrete Clamping von `argc` genutzt).
2. **Direkte symbolische `cmp`/`je`/`jne`-Guards (`0x2000017be` / `0x2000017c3`):** Während die Stack-VM ihren virtuellen Vergleich über `sete` → Stack → `test` → `cmovne @ 0x200001ca3` (`SymCond`) transportierte, führt `reg_vm_exec` den nicht-konstanten Vergleich direkt an `cmp dword ptr [rsp+rcx*4+0x40], r14d; je 0x20000189d` aus:
   - `flag=0`: `step 132` (`je taken=1`) → `trunc32(arg2) == 0x0` (`True`)
   - `flag=1`: `step 132` (`je taken=0`) → `False`, zweiter Hit (`je taken=1`) → `trunc32(arg2) == 0x1` (`True`)
   - `flag=2`: `step 132` (`je taken=0`) → `False`, zweiter Hit (`je taken=0`) → `False`

---

## 3. Vollständige Kollaps-Kette: Stack-VM vs. Register-VM

| Ziel / Architektur | Sem. `T` | `T'_vm` | **`T'_x64`** | AST Tree (roh → simp) | AST DAG (roh → simp) | Fixp.-Iters | **LLVM IR** | **C11** (Body-Z.) | Reduktion `x64 → IR` | `eq_stack` | `RAX` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| **`pure_mix` — Stack-VM** | 3 | 53 | **3.436** | 675 → 15 | 188 → 11 | 6 | **5** | **2** | `-99,85 %` (687,2×) | *(Ref.)* | `0x971dd791` |
| **`pure_mix` — Register-VM** | 3 | 19 | **758** | 205 → 15 (`-92,68 %`) | 64 → 11 (`-82,81 %`) | 2 | **5** | **2** | **`-99,34 %` (151,6×)** | **`True`** | `0x971dd791` |
| **`bitwise f0` — Stack-VM** | 2 | 40 | **2.551** | 62 → 5 | 45 → 5 | 3 | *(Merge)* | *(Merge)* | — | — | `0xf00000` |
| **`bitwise f0` — Register-VM** | 2 | 7 | **326** | 34 → 5 | 25 → 5 | 3 | *(Merge)* | *(Merge)* | — | — | `0xf00000` |
| **`bitwise f1` — Stack-VM** | 2 | 45 | **2.856** | 15 → 5 | 15 → 5 | 2 | *(Merge)* | *(Merge)* | — | — | `0xfff0ffff` |
| **`bitwise f1` — Register-VM** | 2 | 10 | **431** | 29 → 5 | 23 → 5 | 2 | *(Merge)* | *(Merge)* | — | — | `0xfff0ffff` |
| **`bitwise f2` — Stack-VM** | 2 | 46 | **2.937** | 86 → 5 | 64 → 5 | 2 | *(Merge)* | *(Merge)* | — | — | `0xff00ffff` |
| **`bitwise f2` — Register-VM** | 2 | 10 | **437** | 33 → 5 | 23 → 5 | 2 | *(Merge)* | *(Merge)* | — | — | `0xff00ffff` |
| **`bitwise` Merge — Stack-VM** | 2 | 131 | **8.344** | 163 → 15 | 124 → 15 | — | **15** | **7** | `-99,82 %` (556,3×) | *(Ref.)* | 3/3 `match` |
| **`bitwise` Merge — Register-VM** | 2 | 27 | **1.194** | 96 → 15 (`-84,38 %`) | 71 → 15 (`-78,87 %`) | — | **15** | **7** | **`-98,74 %` (79,6×)** | **`True`** | 3/3 `match` |
| **Gesamt — Stack-VM** | — | 184 | **11.780** | 838 → 30 | 312 → 26 | — | **20** | **9** | `-99,83 %` (589,0×) | *(Ref.)* | 4/4 `match` |
| **Gesamt — Register-VM** | — | 46 | **1.952** | 301 → 30 | 135 → 26 | — | **20** | **9** | **`-98,98 %` (97,6×)** | **`True`** | 4/4 `match` |

**Beobachtung:** Obwohl die Register-VM **6,03× weniger native x86-64-Instruktionen** ausführt (`1.952` statt `11.780`), **2,78× kleinere Roh-AST-Bäume** produziert (`301` statt `838`) und `pure_mix` in **2 statt 6 Fixpunkt-Iterationen** vereinfacht, erzeugt die Devirtualisierungs-Pipeline für beide VM-Architekturen exakt dieselben minimalen LLVM-IR- und C11-Funktionen.

---

## 4. Erzeugte SSA-LLVM-IR-Artefakte

### 4.1 [`out/toy_reg_vm_x64_pure_mix.ll`](out/toy_reg_vm_x64_pure_mix.ll)

```llvm
; Black-Box-Devirtualisierung von re_lab/reg_vm_x64_devirt.py aus re_lab/toy_reg_vm.dll (reg_vm_pure_mix)
; Kollabiert von T'_x64=758 nativen x86-64-Interpreter-Instruktionen -> 5 LLVM-IR-Insts
; Pipeline: Live-x64-Trace -> ByteSymMem + SymCond -> MBA-Fixpunkt -> @llvm.fshl -> SSA LLVM IR
declare i32 @llvm.fshl.i32(i32, i32, i32)
define i32 @toy_reg_vm_x64_pure_mix(i64 %arg0) {
entry: ; 19 Reg-VM-Opcodes, 19 Reg-JT-Hits
  %v0 = trunc i64 %arg0 to i32
  %v1 = xor i32 %v0, 2747636419
  %v2 = call i32 @llvm.fshl.i32(i32 %v1, i32 %v1, i32 7)
  %v3 = add i32 %v2, 2654435769
  ret i32 %v3
}
```

### 4.2 [`out/toy_reg_vm_x64_bitwise_merged.ll`](out/toy_reg_vm_x64_bitwise_merged.ll)

```llvm
; Black-Box-Multi-Trace-Devirtualisierung von re_lab/reg_vm_x64_devirt.py aus re_lab/toy_reg_vm.dll (reg_vm_bitwise_func)
; Pfade: flag=0 (326), flag=1 (431), flag=2 (437) -> gesamt T'_x64=1194 -> 15 LLVM-IR-Instruktionen
; Pipeline: 3x Live-x64-Trace -> ByteSymMem + SymCond(vbraddr) -> CFG-Merge -> SSA LLVM IR
; Pfadbedingungen:
;  if_eq0: trunc32(arg2) == 0x0 -> (and32 trunc32(arg0) trunc32(arg1))
;  if_eq1: trunc32(arg2) != 0x0 && trunc32(arg2) == 0x1 -> (or32 trunc32(arg0) trunc32(arg1))
;  else: trunc32(arg2) != 0x0 && trunc32(arg2) != 0x1 -> (xor32 trunc32(arg0) trunc32(arg1))
define i32 @toy_reg_vm_x64_bitwise_merged(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; Reg-VM Guard @ 0x2000017c3 (cmp @ 0x2000017be): trunc32(arg2) == 0x0
  %t0 = trunc i64 %arg0 to i32
  %t1 = trunc i64 %arg1 to i32
  %t2 = trunc i64 %arg2 to i32
  %c0 = icmp eq i32 %t2, 0
  br i1 %c0, label %if_eq0, label %chk_eq1
if_eq0: ; flag=0 (326 x64-Schritte)
  %v0 = and i32 %t0, %t1
  br label %merge
chk_eq1: ; Reg-VM Guard @ 0x2000017c3 (cmp @ 0x2000017be): trunc32(arg2) == 0x1
  %c1 = icmp eq i32 %t2, 1
  br i1 %c1, label %if_eq1, label %else
if_eq1: ; flag=1 (431 x64-Schritte)
  %v1 = or i32 %t0, %t1
  br label %merge
else: ; flag=2 (437 x64-Schritte)
  %v2 = xor i32 %t0, %t1
  br label %merge
merge: ; gemeinsamer Exit-Join (3 Pfade)
  %ret = phi i32 [ %v0, %if_eq0 ], [ %v1, %if_eq1 ], [ %v2, %else ]
  ret i32 %ret
}
```

---

## 5. Verifikation

Aufruf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_reg_vm_x64_devirt.py -v`

| Testfall | Geprüfte Invariante | Ergebnis |
|---|---|---|
| `test_01_blackbox_hygiene_and_no_extra_c_in_out` | AST-Prüfung ohne `toy_reg_vm.c`, `toy_reg_vm.h`, `reg_vm_get_*`; keine `.c`-Dateien für `toy_reg_vm_x64_*` in `out/`; exakte Schritte (`758`, `1.194`), Guards (`0x2000017c3` / `0x2000017be`), byte-exakte Reproduzierbarkeit | `ok` |
| `test_02_ssa_and_cross_vm_structural_equivalence` | `validate_typed_ssa` + formaler `equiv_checker_smt2.ir_func_to_sym`-Gleichheitsbeweis gegen `toy_vm_x64_pure_mix.ll` und `toy_vm_x64_bitwise_merged.ll` | `ok` |
| `test_03_parity_1500_random_ll_and_compiled_c11` | `-Wpedantic`-C11-Compile des `--emit-c`-Outputs im `TemporaryDirectory` + bit-exakte Parität (`.ll` **und** `.c`) auf **1.500 Zufallstupeln** + Randwerten (`flag ∈ {0, 1, 2, 3, 42, 0xFFFFFFFF}`, obere 32 Bits) | `ok` |
| `test_04_cli_json` | CLI `--json --no-write` inkl. `cross_vm_equiv` (`True`/`True`) | `ok` |

Gesamtergebnis: **`Ran 4 tests in 1.639s — OK`**.
