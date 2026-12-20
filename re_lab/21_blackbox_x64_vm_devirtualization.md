# 21 – Black-Box-Devirtualisierung eines nativen x86-64-VM-Interpreters (`toy_stack_vm.dll` → LLVM IR → C11)

Dieser Bericht dokumentiert den Abschluss von **RE-Lab Welle 8** (`re-bb-devirt`): den vollständigen End-to-End-Durchbruch über die gesamte `hackyboiz`-Pipeline — **ohne Lesen von Bytecode-Exports, C-Quellarrays oder virtuellen Opcode-Traces**.

[`toy_vm_x64_devirt.py`](toy_vm_x64_devirt.py) konsumiert **ausschließlich** die nativen, kompilierten x86-64-Instruktionen (`i:`/`r:`-Live-Traces aus [`emu_toy_vm_x64.py`](emu_toy_vm_x64.py) auf `re_lab/toy_stack_vm.dll` @ `0x200000000`), führt sie mit symbolischen Argumenten `arg0`/`arg1`/`arg2` durch einen byte-genauen symbolischen Speicher (`ByteSymMem`), rekonstruiert virtuelle Branches über `SymCond` (`sete` → Stack → `test` → `cmovne @ 0x200001ca3`), vereinfacht die Ausdrücke per MBA-/Modulo-$2^w$-Fixpunkt, faltet `(x << k) | (x >> (w - k))` zu `@llvm.fshl.i32`, verschmilzt alle drei Zweige via [`cff_multi_trace_merge.py`](cff_multi_trace_merge.py) und dekompiliert die erzeugten `.ll`-Dateien direkt mit [`ir_to_c_decompiler.py`](ir_to_c_decompiler.py) zu warnungsfreiem C11.

> **Strikte Black-Box-Regel:** Weder `vm_get_*_bytecode`, noch `toy_stack_vm.c`-Arrays, noch `traces/pure_mix.trace` oder `bitwise_f*.trace` werden gelesen (automatisch per AST-Prüfung in [`test_toy_vm_x64_devirt.py`](test_toy_vm_x64_devirt.py) abgesichert). Konkrete Bytecode-Bytes aus `.rdata` werden — genau wie bei einem realen Ziel — ausschließlich über den Speicher des nativen x86-64-Interpreters geladen.

---

## 1. Artefakte dieser Welle

| Datei | Größe | Zeilen | Zweck |
|---|---:|---:|---|
| [`toy_vm_x64_devirt.py`](toy_vm_x64_devirt.py) | 49.751 B | 1.137 | Black-Box-Devirtualisierer: `ByteSymMem`, `SymCond`, erweiterter MBA-/Modulo-$2^w$-Simplifier, `@llvm.fshl.i32/i64`-Emitter, Merge & C11-Aufruf |
| [`test_toy_vm_x64_devirt.py`](test_toy_vm_x64_devirt.py) | 12.913 B | 295 | `unittest`-Suite: AST-Black-Box-Hygiene, SSA-/Dominator-/Phi-Checks, `-Wpedantic`-C11-Compile, 1.500 Zufallstupel + Randwerte (IR **und** kompiliertes C11), `--json` |
| [`out/toy_vm_x64_pure_mix.ll`](out/toy_vm_x64_pure_mix.ll) | 583 B | 12 | Devirtualisiertes SSA-LLVM-IR für `vm_pure_mix` (5 IR-Insts, `@llvm.fshl.i32`) |
| [`out/toy_vm_x64_pure_mix.c`](out/toy_vm_x64_pure_mix.c) | 439 B | 13 | Dekompiliertes C11 (2 Body-Zeilen, `rotl32`) |
| [`out/toy_vm_x64_bitwise_merged.ll`](out/toy_vm_x64_bitwise_merged.ll) | 1.417 B | 30 | Verschmolzenes Multi-Branch-SSA-LLVM-IR für `vm_bitwise_func` (6 Blöcke, 1 `phi i32`, 15 IR-Insts) |
| [`out/toy_vm_x64_bitwise_merged.c`](out/toy_vm_x64_bitwise_merged.c) | 489 B | 13 | Dekompiliertes C11 (7 Body-Zeilen, `if / else if / else`) |
| [`21_blackbox_x64_vm_devirtualization.md`](21_blackbox_x64_vm_devirtualization.md) | — | — | Dieser Bericht |

---

## 2. Architektur der Black-Box-Pipeline

```mermaid
flowchart LR
    DLL["toy_stack_vm.dll<br/>(reloc @ 0x200000000)"] --> EMU["ToyVmX64Emulator<br/>(live x86-64 r:/i:)"]
    EMU --> SYM["ByteSymMem + SymCond<br/>(symbolische x64-Ausfuehrung)"]
    SYM --> SIMP["MBA + De-Morgan +<br/>Modulo-2^w-Fixpunkt"]
    SIMP --> MERGE["CFG-Decision-Tree<br/>(vbraddr cmovne @ 0x200001ca3)"]
    MERGE --> IR["SSA LLVM IR (.ll)<br/>(@llvm.fshl.i32, phi i32)"]
    IR --> C11["ir_to_c_decompiler.py<br/>(C11, -Wpedantic OK)"]
```

### Drei Schlüsselmechanismen

1. **`ByteSymMem` (byte-genauer symbolischer Speicher):**
   Kombiniert einen exakten `(ea, width)`-Word-Cache (byte-genau bei jeder überlappenden Schreiboperation invalidiert) mit einer byte-adressierten `bytes_mem`-Map, 16-Byte-`movaps`-Zeroing sowie konkreten `.rdata`-Reads aus dem PE-Image für den Bytecode-Stream.
2. **`SymCond`-Propagation (generische `vbraddr`-Entdeckung):**
   Materialisiert `sete`/`setne` auf nicht-konstanten, nicht-opaken symbolischen Vergleichen (`cmp eax, edx; sete dil @ 0x200001c17..0x200001c19`) als `SymCond`-Token, reicht es unverändert durch `movzx` und den virtuellen Stack (`[rbp-0x58]`) hindurch und gewinnt beim späteren `test edi, edi; cmovne esi, eax @ 0x200001ca3` die kanonischen Branch-Guards zurück — **ohne** `OP_EQ`, `OP_JZ` oder `vip` zu kennen. Kommutative Normalisierung dreht `0x0 == trunc32(arg2)` automatisch in `trunc32(arg2) == 0x0`.
3. **Modulo-$2^w$-Trunkierungs-Homomorphismus:**
   Beim Live-Lifting von `vm_pure_mix` tauchte die Rotate-Weite `cl` an `rol eax, cl @ 0x200001bad` zunächst symbolisch als `trunc8(add64(zext64(trunc32(add64(zext64(X), zext64(~X)))), 1) + 7)` auf, weil GCC 32-Bit-Additionen auf 64-Bit-Registern ausführte. Die allgemeine Ring-Homomorphismus-Regel `trunc_w(op_W(a, b)) → op_w(trunc_w(a), trunc_w(b))` für `op ∈ {add, sub, mul, and, or, xor}` sowie `X + ~X → 0xFFFFFFFF` kollabiert diesen Ausdruck algebraisch exakt auf **`Const(8, 7)`** — woraufhin `rol eax, cl` als `(x << 7) | (x >> 25)` dargestellt und im LLVM-IR-Emitter automatisch zu **`@llvm.fshl.i32`** gefaltet wird.

---

## 3. Vollständige 3-Stufen-Kollaps-Kette (`T'_x64 → AST → Simplified → LLVM IR → C11`)

| Ziel / Pfad | `T'_vm` (Info) | `ALU-JT` | **`T'_x64`** (Eingabe) | AST Tree (roh → simp) | AST DAG (roh → simp) | Fixp.-Iters | **LLVM IR** (Insts) | **C11** (Body-Z.) | Reduktion `x64 → IR` | Reduktion `x64 → C` | `RAX` / `eval` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `vm_pure_mix` (`0x12345678`) | 53 | 16 | **3.436** | 675 → 15 (`-97,78 %`) | 188 → 11 (`-94,15 %`) | 6 | **5** | **2** | **`-99,85 %` (687,2×)** | **`-99,94 %` (1.718,0×)** | `0x971dd791` (`match`) |
| `vm_bitwise` `flag=0` | 40 | 6 | **2.551** | 62 → 5 (`-91,94 %`) | 45 → 5 (`-88,89 %`) | 3 | *(Merge)* | *(Merge)* | — | — | `0x00f00000` (`match`) |
| `vm_bitwise` `flag=1` | 45 | 7 | **2.856** | 15 → 5 (`-66,67 %`) | 15 → 5 (`-66,67 %`) | 2 | *(Merge)* | *(Merge)* | — | — | `0xfff0ffff` (`match`) |
| `vm_bitwise` `flag=2` | 46 | 7 | **2.937** | 86 → 5 (`-94,19 %`) | 64 → 5 (`-92,19 %`) | 2 | *(Merge)* | *(Merge)* | — | — | `0xff00ffff` (`match`) |
| **`vm_bitwise` gesamt (Merge)** | **131** | **20** | **8.344** | **163 → 15 (`-90,80 %`)** | **124 → 15 (`-87,90 %`)** | — | **15** | **7** | **`-99,82 %` (556,3×)** | **`-99,92 %` (1.192,0×)** | **3/3 `match`** |
| **Gesamt Welle 8** | **184** | **36** | **11.780** | **838 → 30** | **312 → 26** | — | **20** | **9** | **`-99,83 %` (589,0×)** | **`-99,92 %` (1.308,9×)** | **4/4 `match`** |

### Automatisch erkannte virtuelle Branch-Guards (`vbraddr`)

| Guard | `cmp`-VA (`sete`) | `cmovne`-VA (`vbraddr`) | Bedingung (kanonisch) | `flag=0` | `flag=1` | `flag=2` |
|---:|---|---|---|---|---|---|
| 0 | `0x200001c17` | `0x200001ca3` (`step=1109`, `vip_target=0x61`) | `trunc32(arg2) == 0x0` | `True` (`cmov_taken=True`) | `False` (`cmov_taken=False`) | `False` (`cmov_taken=False`) |
| 1 | `0x200001c17` | `0x200001ca3` (`step=1362`, `vip_target=0x88`) | `trunc32(arg2) == 0x1` | *(nicht erreicht)* | `True` (`cmov_taken=True`) | `False` (`cmov_taken=False`) |

Bemerkenswert: Beide virtuellen Verzweigungen laufen über **dieselbe** native `cmovne`-Adresse `0x200001ca3` im `vm_exec`-Interpreter; getrennt werden sie rein durch ihre symbolischen `SymCond`-Schlüssel (`trunc32(arg2) == 0x0` vs. `trunc32(arg2) == 0x1`).

---

## 4. Vollständige Black-Box-Ausgaben

### 4.1 [`out/toy_vm_x64_pure_mix.ll`](out/toy_vm_x64_pure_mix.ll) & [`out/toy_vm_x64_pure_mix.c`](out/toy_vm_x64_pure_mix.c)

```llvm
; Black-Box-Devirtualisierung von re_lab/toy_vm_x64_devirt.py aus re_lab/toy_stack_vm.dll (vm_pure_mix)
; Kollabiert von T'_x64=3436 nativen x86-64-Interpreter-Instruktionen -> 5 LLVM-IR-Insts
; Pipeline: Live-x64-Trace -> ByteSymMem + SymCond -> MBA-Fixpunkt -> @llvm.fshl -> SSA LLVM IR
declare i32 @llvm.fshl.i32(i32, i32, i32)
define i32 @toy_vm_x64_pure_mix(i64 %arg0) {
entry: ; 53 VM-Opcodes, 16 ALU-JT-Hits
  %v0 = trunc i64 %arg0 to i32
  %v1 = xor i32 %v0, 2747636419
  %v2 = call i32 @llvm.fshl.i32(i32 %v1, i32 %v1, i32 7)
  %v3 = add i32 %v2, 2654435769
  ret i32 %v3
}
```

```c
/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus re_lab/out/toy_vm_x64_pure_mix.ll */
/* Modus: inline (single-use + triviale Arg-Casts) */
#include <stdint.h>

static inline uint32_t rotl32(uint32_t x, unsigned int r) {
    r &= 31u;
    return r ? (uint32_t)((x << r) | (x >> (32u - r))) : x;
}

uint32_t toy_vm_x64_pure_mix(uint64_t arg0) {
    uint32_t v1 = (uint32_t)arg0 ^ 0xa3c59ac3u;
    return rotl32(v1, 7u) + 0x9e3779b9u;
}
```

### 4.2 [`out/toy_vm_x64_bitwise_merged.ll`](out/toy_vm_x64_bitwise_merged.ll) & [`out/toy_vm_x64_bitwise_merged.c`](out/toy_vm_x64_bitwise_merged.c)

```llvm
; Black-Box-Multi-Trace-Devirtualisierung von re_lab/toy_vm_x64_devirt.py aus re_lab/toy_stack_vm.dll (vm_bitwise_func)
; Pfade: flag=0 (2551), flag=1 (2856), flag=2 (2937) -> gesamt T'_x64=8344 -> 15 LLVM-IR-Instruktionen
; Pipeline: 3x Live-x64-Trace -> ByteSymMem + SymCond(vbraddr) -> CFG-Merge -> SSA LLVM IR
; Pfadbedingungen:
;  if_eq0: trunc32(arg2) == 0x0 -> (and32 trunc32(arg0) trunc32(arg1))
;  if_eq1: trunc32(arg2) != 0x0 && trunc32(arg2) == 0x1 -> (or32 trunc32(arg0) trunc32(arg1))
;  else: trunc32(arg2) != 0x0 && trunc32(arg2) != 0x1 -> (xor32 trunc32(arg0) trunc32(arg1))
define i32 @toy_vm_x64_bitwise_merged(i64 %arg0, i64 %arg1, i64 %arg2) {
entry: ; vbraddr Guard @ 0x200001ca3 (cmp @ 0x200001c17): trunc32(arg2) == 0x0
  %t0 = trunc i64 %arg0 to i32
  %t1 = trunc i64 %arg1 to i32
  %t2 = trunc i64 %arg2 to i32
  %c0 = icmp eq i32 %t2, 0
  br i1 %c0, label %if_eq0, label %chk_eq1
if_eq0: ; flag=0 (2551 x64-Schritte)
  %v0 = and i32 %t0, %t1
  br label %merge
chk_eq1: ; vbraddr Guard @ 0x200001ca3 (cmp @ 0x200001c17): trunc32(arg2) == 0x1
  %c1 = icmp eq i32 %t2, 1
  br i1 %c1, label %if_eq1, label %else
if_eq1: ; flag=1 (2856 x64-Schritte)
  %v1 = or i32 %t0, %t1
  br label %merge
else: ; flag=2 (2937 x64-Schritte)
  %v2 = xor i32 %t0, %t1
  br label %merge
merge: ; gemeinsamer Exit-Join (3 Pfade)
  %ret = phi i32 [ %v0, %if_eq0 ], [ %v1, %if_eq1 ], [ %v2, %else ]
  ret i32 %ret
}
```

```c
/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus re_lab/out/toy_vm_x64_bitwise_merged.ll */
/* Modus: inline (single-use + triviale Arg-Casts) */
#include <stdint.h>

uint32_t toy_vm_x64_bitwise_merged(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    if ((uint32_t)arg2 == 0u) {
        return (uint32_t)arg0 & (uint32_t)arg1;
    } else if ((uint32_t)arg2 == 1u) {
        return (uint32_t)arg0 | (uint32_t)arg1;
    } else {
        return (uint32_t)arg0 ^ (uint32_t)arg1;
    }
}
```

Damit liefert die **rein auf nativem x86-64 operierende Black-Box-Engine** exakt dieselben minimalen Funktionen wie die frühere VM-Opcode-Ebene ([`out/pure_mix.ll`](out/pure_mix.ll), [`out/bitwise_func.ll`](out/bitwise_func.ll)) — vollständig unter Eliminierung von Bytecode-Fetch, Dispatcher, Jump-Tables und virtueller Stack-Maschine.

---

## 5. Verifikation

Aufruf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_toy_vm_x64_devirt.py -v`

| Testfall | Geprüfte Invariante | Ergebnis |
|---|---|---|
| `test_01_blackbox_hygiene_and_metrics` | AST-Prüfung ohne `vm_get_*`, `toy_stack_vm.c`, `traces/pure_mix.trace`; exakte Kennzahlen (`3.436 -> 5 <= 8`, `8.344 -> 15 <= 20`), `vbraddr` @ `0x200001ca3`, byte-exakte Reproduzierbarkeit aller 4 Ausgaben | `ok` |
| `test_02_ssa_validation_and_c11_idioms` | `validate_typed_ssa` inkl. `@llvm.fshl.i32`, Blockfolge `entry → if_eq0 → chk_eq1 → if_eq1 → else → merge`, `rotl32`, `if / else if / else` | `ok` |
| `test_03_ir_and_c11_parity_1500_random_vectors` | Bit-exakte Parität von **`.ll` UND `-Wpedantic`-rekompiliertem `.c`** auf je **1.500 deterministischen 64-Bit-Zufallstupeln** + Randwerten (inkl. oberer 32 Bits und `flag ∈ {0, 1, 2, 3, 42, 0xFFFFFFFF}`) | `ok` |
| `test_04_cli_json_no_write` | CLI `--no-write --json` (`exit 0`, gültiges JSON, `ir_insts` `5` / `15`) | `ok` |

Gesamtergebnis: **`Ran 4 tests in 2.417s — OK`**.

---

## 6. Grenzen und Ausblick

- **Konkrete Rotate-Weite & Interpreter-Steuerfluss:** Der symbolische `rol`-Handler fordert eine nach Vereinfachung konstante Shift-Weite (`7`), und native Interpreter-Zweige (`ja`/`jb`/`jg`/`jle` für Bounds-Checks und Dispatch) werden konkret verfolgt. Für VMs mit symbolischen Shifts oder indirekten Bytecode-Sprüngen über berechnete Tabellen müsste `ByteSymMem` um symbolisches Array-Indexing (SMT-Array-Theorie) ergänzt werden.
- **Keine automatische Pfad-Exploration:** Wie in Welle 6 werden die drei `flag`-Pfade (`0, 1, 2`) explizit über `ToyVmX64Emulator` erzeugt; ein automatischer Path-Flipper könnte die aus `SymCond` gewonnenen Bedingungen (`trunc32(arg2) == 0`, `== 1`) negieren und unbekannte Zweige selbstständig ansteuern.
- **Reale kommerzielle Virtualisierer:** Produktions-VMs nutzen zusätzlich mutierte/mehrfach duplizierte Handler, Register-Rolling, selbstmodifizierende Stubs, Anti-Dump-Checks und teils hundertfach größere Dispatcher-Schleifen. Das hier bewiesene Prinzip (*Live-x64-Trace → Byte-SymMem + `SymCond` → MBA-Fixpunkt → Multi-Trace-Merge → SSA LLVM IR → C11*) ist jedoch exakt die konzeptuelle Grundlage moderner akademischer und industrieller Devirtualisierer (z. B. Triton/Miasm/LLVM-basierter Lifting-Pipelines).
