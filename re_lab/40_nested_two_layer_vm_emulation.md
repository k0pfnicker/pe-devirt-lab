# 40 – Zweischichtige Nested Custom-VM (`Outer RegVM → Inner StackVM`)

Dieser Bericht dokumentiert **Wave 14 (`re-nested-vm`)** des RE-Labors: eine vollständig eigene, harmlose **2-Layer Nested Custom-VM** in [`toy_nested_vm_demo.c`](toy_nested_vm_demo.c) / [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll). Eine äußere 4-Register-VM (`outer_reg_vm_exec`, `vR0..vR3`) delegiert boolesche Kernoperationen über `O_OP_CALL_INNER` an eine innere Stack-VM (`inner_stack_vm_exec`), die MBA-Identitäten für `a & b`, `a | b`, `a ^ b` und `a ^ c` ausführt. Der Emulator [`emu_nested_vm.py`](emu_nested_vm.py) führt beide x86-64-Interpreter-Schichten live bei Basis `0x200000000` aus und misst die **4-Stufen-Expansion `T → T'_outer → T'_inner → T'_x64`** ([`traces/nested_vm_summary.json`](traces/nested_vm_summary.json), `5899` Bytes).

> **Abgrenzung:** 100 % eigene harmlose Demo-DLL. Kein VMProtect-Disassembly, keine offensiven APIs, keine Anti-Debug-/Evasion-Techniken, keine Drittpakete (`pip`/`pacman`).

---

## 1. Artefakt- und PE32+-Übersicht

| Eigenschaft | Wert |
|---|---|
| Quellcode | [`toy_nested_vm_demo.c`](toy_nested_vm_demo.c) |
| Binary | [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) (`105242` Bytes) |
| Format / Architektur | `PE32+` / `x86_64` |
| `ImageBase` / `SizeOfImage` | `0x180000000` / `0x22000` |
| Emulierte Basis | `0x200000000` (`relocs_applied = 28`, `null_page_mapped = false`) |
| PE-`CheckSum` | `0x22e79` (`checksum_valid = true`) |
| `SHA-256` | `8870caf5b6c54b29fbb5c4dc7395eae8bb09cf2fce79c02e35835fc75cc97f24` |
| EntryPoint-RVA | `0x11f0` |
| Exporte (2/2 benannt) | `nested_vm_bitwise` (`0x1902`), `nested_vm_mix` (`0x18a3`) |
| Importe | 6 DLLs, 27 Funktionen |
| Outer-VM-Bereich / Dispatch | `0x1661..0x18a3` / `0x17e4` (`0x2000017e4`) |
| Inner-VM-Bereich / Dispatch | `0x1450..0x1661` / `0x1594` (`0x200001594`) |

> Die 28 `DIR64`-Relocations (4 mehr als bei der 1-Layer-`toy_reg_vm.dll` mit 24) stammen aus den vier Bytecode-Zeigern in `k_inner_progs[]`.

---

## 2. Zweischichtige Architektur (`Outer RegVM → Inner StackVM`)

```mermaid
flowchart LR
    API["Export: nested_vm_mix / nested_vm_bitwise"] --> O["Outer RegVM (vR0..vR3)<br/>outer_reg_vm_exec @ 0x200001661<br/>Dispatch @ 0x2000017e4"]
    O -->|"O_OP_CALL_INNER(id, dst, s1, s2)"| I["Inner StackVM (MBA)<br/>inner_stack_vm_exec @ 0x200001450<br/>Dispatch @ 0x200001594"]
    I -->|"uint32_t res"| O
    O -->|"O_OP_RET"| RET["Exit @ 0x7fff00010000"]
```

### Befehlssätze (100 % Abdeckung in den Testvektoren)

- **Outer RegVM (7/7 Opcodes abgedeckt, 8-Byte-`OuterInsn`-Struct, `vR0..vR3`):**
  `O_OP_LOAD_ARG (0x01)`, `O_OP_CALL_INNER (0x02)`, `O_OP_ROTL32 (0x03)`, `O_OP_ADD (0x04)`, `O_OP_CMP_EQ (0x05)`, `O_OP_JNZ (0x06)`, `O_OP_RET (0x07)`.
- **Inner StackVM (8/8 Opcodes abgedeckt, Bytecode mit `S_PUSH`/`S_LOAD`-Operanden):**
  `S_PUSH (0x01)`, `S_LOAD (0x02)`, `S_AND (0x10)`, `S_OR (0x11)`, `S_NOT (0x12)`, `S_SUB (0x13)`, `S_XOR (0x14)`, `S_RET (0x23)`.

### Innere MBA-Programme (alle exakt mod `2^32`, null Dead-Code/Junk)

| `inner_id` | Semantik | MBA-Identität | Inner-Ops |
|---:|---|---|---:|
| `0` | `a & b` | `(a \| b) - (a & ~b) - (~a & b)` | `14` |
| `1` | `a \| b` | `(a ^ b) - (0 - ((~a \| b) - (~a)))` | `14` |
| `2` | `a ^ b` | `(a & ~b) - (0 - (~a & b))` | `12` |
| `3` | `a ^ c` | `(a - (a & c)) - ((a & c) - c)` | `12` |

Alle vier Ausdrücke nutzen disjunkte Bitmasken bzw. die klassische lineare Identität `a + c - 2*(a & c)` und gelten bit-exakt für alle `uint32_t`. Der gesamte Emulationskern wird unverändert aus [`win_pe_emu_harness.py`](win_pe_emu_harness.py) und [`emu_toy_reg_vm_x64.py`](emu_toy_reg_vm_x64.py) wiederverwendet (**0 neue x86-64-Opcodes**).

---

## 3. 4-Stufen-Expansion (`T → T'_outer → T'_inner → T'_x64`)

Ergebnisse direkt aus [`emu_nested_vm.py`](emu_nested_vm.py) / [`traces/nested_vm_summary.json`](traces/nested_vm_summary.json) (alle `callee_saved_ok = true`, `exit_va = 0x7fff00010000`):

| Fall | Ergebnis | `T` (Clean) | `T'_outer` | `T'_inner` | `T'_x64` | Outer x64 (%) | Inner x64 (%) | Wrapper x64 (%) | `x64 / T` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `nested_vm_mix` (`0x12345678`) | `0x971dd791` | `3` | `8` | `12` | **`610`** | `275` (`45.08%`) | `317` (`51.97%`) | `18` (`2.95%`) | `203.33x` |
| `nested_vm_bitwise:0` | `0x00f00000` | `2` | `8` | `14` | **`641`** | `268` (`41.81%`) | `354` (`55.23%`) | `19` (`2.96%`) | `320.50x` |
| `nested_vm_bitwise:1` | `0xfff0ffff` | `2` | `11` | `14` | **`731`** | `348` (`47.61%`) | `364` (`49.79%`) | `19` (`2.60%`) | `365.50x` |
| `nested_vm_bitwise:2` | `0xff00ffff` | `2` | `11` | `12` | **`680`** | `348` (`51.18%`) | `313` (`46.03%`) | `19` (`2.79%`) | `340.00x` |
| **Summe (4 Fälle)** | 4/4 exakt | `9` | `38` | `52` | **`2662`** | `1239` (`46.54%`) | `1348` (`50.64%`) | `75` (`2.82%`) | `295.78x` |

**Kosten pro VM-Instruktion:**
- Outer RegVM (`outer_x64 / outer_steps`): **`31.64..34.38`** x86-64-Instruktionen pro Outer-Op (inkl. `O_OP_CALL_INNER`-Rahmen/Übergabe).
- Inner StackVM (`inner_x64 / inner_steps`): **`25.29..26.42`** x86-64-Instruktionen pro Inner-Op (kompakter als die 1-Layer-StackVM, da kein Dead-Store-/Junk-Rahmen vorhanden ist).
- In allen 4 Fällen gilt strikt: **`inner_steps > outer_steps > clean_ops`**, und die innere Schicht allein verschlingt **`46.03%..55.23%`** der gesamten x86-64-Laufzeit.

---

## 4. Vergleich: 2-Layer Nested VM vs. 1-Layer `toy_reg_vm` & `toy_stack_vm`

Referenzwerte aus [`18_emulating_toy_vm_x64_dll.md`](18_emulating_toy_vm_x64_dll.md) (1-Layer Stack-VM) und [`33_emulating_toy_reg_vm_x64_dll.md`](33_emulating_toy_reg_vm_x64_dll.md) (1-Layer Register-VM):

| Fall | `T` (Clean) | 1L `toy_stack_vm` (`x64`) | 1L `toy_reg_vm` (`x64`) | 2L `toy_nested_vm` (`x64`) | 2L vs. 1L RegVM | 2L vs. 1L StackVM |
|---|---:|---:|---:|---:|---:|---:|
| `pure_mix` | `3` | `3436` (53 VM-Ops) | `758` (19 VM-Ops) | **`610`** (`8+12` Ops) | `0.80x` (`-19.53%`) | `0.18x` |
| `bitwise:0` | `2` | `2551` (40 VM-Ops) | `326` (7 VM-Ops) | **`641`** (`8+14` Ops) | `1.97x` (`+96.63%`) | `0.25x` |
| `bitwise:1` | `2` | `2856` (45 VM-Ops) | `431` (10 VM-Ops) | **`731`** (`11+14` Ops) | `1.70x` (`+69.61%`) | `0.26x` |
| `bitwise:2` | `2` | `2937` (46 VM-Ops) | `437` (10 VM-Ops) | **`680`** (`11+12` Ops) | `1.56x` (`+55.61%`) | `0.23x` |
| **Summe** | `9` | **`11780`** | **`1952`** | **`2662`** | **`1.36x` (`+36.37%`)** | **`0.23x`** |

**Ehrliche Einordnung:**
- Bei `bitwise:0/1/2` vergrößert **ein einziger** `O_OP_CALL_INNER`-Aufruf den nativen x86-64-Trace gegenüber der 1-Layer-Register-VM bereits um **`+55.61%` bis `+96.63%`**.
- Bei `pure_mix` liegt die 2-Layer-VM (`610`) bewusst **unter** der 1-Layer-`reg_vm_pure_mix` (`758`), weil `toy_reg_vm.c` zusätzlich eine Opaque-Zero-Sequenz und MBA-Addition einsetzt, während `nested_vm_mix` `O_OP_ROTL32` und `O_OP_ADD` direkt auf der Outer-Schicht ausführt und nur `x ^ 0xA3C59AC3` in die innere Stack-VM auslagert.
- Gegenüber der 1-Layer-`toy_stack_vm` (`11780`, inklusive Dead-Stores, Junk-Push/Pop und Opaque-Zero) bleibt der Footprint `0.23x`, zeigt aber das **strukturelle Hauptproblem für Devirtualisierer**: Zwei unterschiedliche Dispatch-Tabellen (`0x2000017e4` und `0x200001594`) und zwei unterschiedliche VM-Zustandsmodelle (Register-Array vs. Stack) müssen gemeinsam erkannt oder über Layer-Peeling schichtweise entpackt werden.

---

## 5. Verifikation & Reproduktion

Die Unit-Test-Suite [`test_nested_vm.py`](test_nested_vm.py) verifiziert **4/4 Tests (`2.297s`)**:

- `test_pe_metadata_and_exports`: `PE32+`/`x86_64`, `ImageBase=0x180000000`, gültige `CheckSum` (`0x22e79`), 2/2 benannte Exporte (`nested_vm_bitwise`, `nested_vm_mix`).
- `test_default_vectors_expansion_and_abi`: `relocs_applied == 28`, `null_page_mapped == False`, alle 4 Referenzwerte bit-exakt, `callee_saved_ok == True`, `inner_steps > outer_steps > clean_ops`, vollständige 7/7-Outer- und 8/8-Inner-Opcode-Abdeckung sowie exakte Summenzerlegung (`outer_x64 + inner_x64 + wrapper_x64 == x64_steps`).
- `test_50_deterministic_random_tuples`: Seed `20261220`, **50 deterministische Zufallstupel** (inkl. Randwerten `0`, `0xFFFFFFFF`, `0x80000000`/`0x7FFFFFFF`, `flag` in `{0, 1, 2, 3, 0xFFFFFFFF}`) für **beide** Exporte bit-exakt gegen die Python-Referenz.
- `test_saved_json_summary_and_cli`: Gleichheit von [`traces/nested_vm_summary.json`](traces/nested_vm_summary.json) mit dem Live-Lauf sowie CLI-Test `emu_nested_vm.py --json`.

```bash
x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 -shared -static-libgcc \
  -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 \
  re_lab/toy_nested_vm_demo.c -o re_lab/toy_nested_vm_demo.dll
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_nested_vm.py \
  --write-json re_lab/traces/nested_vm_summary.json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_nested_vm.py -v
```
