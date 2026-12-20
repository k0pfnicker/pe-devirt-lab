# VM-Interpreter-Execution-Profiler & Backward-Slice (`toy_stack_vm.dll`)

Dieses Dokument beschreibt den Live-Interpreter-Profiler [vm_handler_profiler.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/vm_handler_profiler.py) und die zugehörige Testsuite [test_vm_profiler.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_vm_profiler.py). Er emuliert ausschließlich unsere eigene [toy_stack_vm.dll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/toy_stack_vm.dll) (`0x180000000 → 0x200000000`, Basis-Delta `+0x80000000`) über `emu_toy_vm_x64.py`, mappt jede ausgeführte x86-64-Instruktion auf die statischen Basic Blocks / Jump-Tables aus `pe_disasm_cfg.py` und misst `win_pe_taint_slicer.py` direkt auf den echten Interpreter-Traces.

> **Abgrenzung:** 100 % unsere eigene `re_lab/toy_stack_vm.dll`, kein VMProtect-Disassembly, keine `pip`-Installationen; `emu_toy_vm_x64.py`, `pe_disasm_cfg.py` und `win_pe_taint_slicer.py` bleiben unverändert.

## 1. Aufruf & Klassifikationsmodell

```bash
./re_lab/vm_handler_profiler.py [--json] [--no-slice]
```

**100,0 % Abdeckung:** Alle `3.436` / `2.551` / `2.856` / `2.937` ausgeführten x86-64-Instruktionen werden exakt einem `vm_exec`-Basic-Block (`B0..B122`) oder einem der vier direkten Callees/Wrapper (`vm_pure_mix`, `vm_bitwise_func`, `vm_opcode_len`, `read_le32`) zugeordnet (`0` unmapped).

- **`fetch_decode_dispatch`:** `vm_opcode_len`, `B60..B65` (Loop-Header, `vip`-Bounds, `step++`), `B76..B77` (äußere Jump-Table `0x1800041b4`), `B50..B51` (innere ALU-Jump-Table `0x180004194`) und `B107`/`B112..B121` (Handler-Tail-Trampoline zurück zu `B60`).
- **`stack_mem_plumbing`:** Wrapper (`vm_pure_mix`/`vm_bitwise_func`), `vm_exec`-Prolog/`memset`/Epilog (`B0..B10`, `B111`, `B122`), `read_le32` sowie `OP_PUSH`/`OP_LOAD_ARG`/`OP_LOAD_REG`/`OP_STORE_REG`/`OP_DUP`/`OP_POP`/`OP_NOP`/`OP_RET`.
- **`alu_payload_handler`:** Binäre ALU-Handler (`B49`, `B52..B53`, `B78..B84`), `OP_NOT` (`B85..B87`) sowie virtuelle Kontrollfluss-Handler `OP_CMP`/`OP_JZ`/`OP_JMP` (`B88..B101`).

## 2. Overhead-Verteilung über alle 4 Interpreter-Läufe

| Ziel-Aufruf | `RAX` | `T'_x64` (`in vm_exec`) | `T'_vm` = `main_jt` | `alu_jt` | Fetch / Decode / Dispatch | Stack / Mem-Plumbing | ALU / Payload (davon VM-CF) | `mapped` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `vm_pure_mix(0x12345678)` | `0x971dd791` | **3.436** (`74,4 %`) | 53 | 16 | **2.608 (`75,90 %`)** | 684 (`19,91 %`) | **144 (`4,19 %`)** *(0)* | `100,0 %` |
| `vm_bitwise_func(..., 0)` | `0x00f00000` | **2.551** (`74,9 %`) | 40 | 6 | **1.892 (`74,17 %`)** | 523 (`20,50 %`) | **136 (`5,33 %`)** *(34)* | `100,0 %` |
| `vm_bitwise_func(..., 1)` | `0xfff0ffff` | **2.856** (`75,1 %`) | 45 | 7 | **2.135 (`74,75 %`)** | 555 (`19,43 %`) | **166 (`5,81 %`)** *(59)* | `100,0 %` |
| `vm_bitwise_func(..., 2)` | `0xff00ffff` | **2.937** (`74,2 %`) | 46 | 7 | **2.182 (`74,29 %`)** | 598 (`20,36 %`) | **157 (`5,35 %`)** *(68)* | `100,0 %` |

**Kernaussage:** Selbst in einem schlanken `-O1`-C11-Stack-Interpreter ohne Trace-Hook verbraucht allein der Fetch-/Decode-/Dispatch-Rahmen **~74–76 % aller nativen x86-64-Instruktionen** und das Stack-/Register-Plumbing weitere **~19–21 %**. Auf die eigentlichen Rechen- und Sprung-Handler entfallen lediglich **4,19 % bis 5,81 %**!

## 3. Top-10 heißeste Blöcke / Callees

| Rang | `vm_pure_mix` (`3.436` Insn) | `vm_bitwise_func:0` (`2.551`) | `vm_bitwise_func:1` (`2.856`) | `vm_bitwise_func:2` (`2.937`) |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `fn:vm_opcode_len`: `705` (`20,52 %`) | `fn:vm_opcode_len`: `550` (`21,56 %`) | `fn:vm_opcode_len`: `621` (`21,74 %`) | `fn:vm_opcode_len`: `636` (`21,65 %`) |
| 2 | `B62` (Fetch+Call): `265` (`7,71 %`) | `B62` (Fetch+Call): `200` (`7,84 %`) | `B62` (Fetch+Call): `225` (`7,88 %`) | `B62` (Fetch+Call): `230` (`7,83 %`) |
| 3 | `B65` (Trace-Check): `265` (`7,71 %`) | `B65` (Trace-Check): `200` (`7,84 %`) | `B65` (Trace-Check): `225` (`7,88 %`) | `B65` (Trace-Check): `230` (`7,83 %`) |
| 4 | `B77` (`jmp *%rax` Main): `265` (`7,71 %`) | `B77` (`jmp *%rax` Main): `200` (`7,84 %`) | `B77` (`jmp *%rax` Main): `225` (`7,88 %`) | `B77` (`jmp *%rax` Main): `230` (`7,83 %`) |
| 5 | `B64` (Bounds-Check): `212` (`6,17 %`) | `B64` (Bounds-Check): `160` (`6,27 %`) | `B64` (Bounds-Check): `180` (`6,30 %`) | `B64` (Bounds-Check): `184` (`6,26 %`) |
| 6 | `B61` (Loop-Header): `159` (`4,63 %`) | `B61` (Loop-Header): `120` (`4,70 %`) | `B61` (Loop-Header): `135` (`4,73 %`) | `B61` (Loop-Header): `138` (`4,70 %`) |
| 7 | `B60` (`step++`): `156` (`4,54 %`) | `B60` (`step++`): `117` (`4,59 %`) | `B60` (`step++`): `132` (`4,62 %`) | `B60` (`step++`): `135` (`4,60 %`) |
| 8 | `fn:read_le32`: `154` (`4,48 %`) | `B63` (`len==0` Check): `80` (`3,14 %`) | `B63` (`len==0` Check): `90` (`3,15 %`) | `fn:read_le32`: `99` (`3,37 %`) |
| 9 | `B50` (ALU-Index): `144` (`4,19 %`) | `B76` (Opcode-Bound): `80` (`3,14 %`) | `B76` (Opcode-Bound): `90` (`3,15 %`) | `B63` (`len==0` Check): `92` (`3,13 %`) |
| 10 | `B63` (`len==0` Check): `106` (`3,08 %`) | `fn:read_le32`: `66` (`2,59 %`) | `B34` (`OP_LOAD_REG`): `84` (`2,94 %`) | `B76` (Opcode-Bound): `92` (`3,13 %`) |

Allein die **nicht ge-inlinete** Hilfsfunktion `vm_opcode_len` kostet **`20,52 %` – `21,74 %`** aller Instruktionen — **4× bis 5× mehr** als alle ALU-/Payload-Handler zusammen!

### 3.1 Ausgeführte Handler-Pro-Opcode-Verteilung (`main_jt_hits`)

| Case | Top-Opcodes (exakte Hit-Zahl, Summe == `T'_vm`) |
| :--- | :--- |
| `vm_pure_mix` (`53`) | `OP_PUSH:14`, `OP_LOAD_REG:10`, `OP_STORE_REG:6`, `OP_ADD:5`, `OP_MUL:4`, `OP_NOP/POP/SUB/XOR:2`, `OP_AND/LOAD_ARG/NOT/OR/RET/ROTL32:1` |
| `vm_bitwise_func:0` (`40`) | `OP_LOAD_REG:9`, `OP_STORE_REG:6`, `OP_NOT:5`, `OP_PUSH:4`, `OP_LOAD_ARG:3`, `OP_OR/POP:2`, `OP_ADD/CMP/DUP/JMP/JZ/MUL/RET/SUB/XOR:1` |
| `vm_bitwise_func:1` (`45`) | `OP_LOAD_REG:12`, `OP_STORE_REG:6`, `OP_NOT:5`, `OP_ADD/AND/LOAD_ARG/PUSH:3`, `OP_CMP/JZ:2`, `OP_DUP/JMP/NOP/POP/RET/XOR:1` |
| `vm_bitwise_func:2` (`46`) | `OP_LOAD_REG:11`, `OP_STORE_REG:6`, `OP_PUSH:5`, `OP_LOAD_ARG/NOT:3`, `OP_ADD/CMP/JMP/JZ/OR/POP:2`, `OP_DUP/MUL/NOP/RET/SUB/XOR:1` |

## 4. Backward-Slicing mit `win_pe_taint_slicer.py` auf dem echten x86-64-VM-Trace

Ehrliche Messung direkt auf dem **vollständigen** Live-Trace (ohne `win_pe_taint_slicer.py` zu ändern):

| Trace | Rohe Abdeckung (unverändert) | Fehlende Mnemonics | Mit Minimal-Adapter (`4` Mnemonics) | Soundness-Violations | Eingangs-Taint (`regs`, `mem`) |
| :--- | :---: | :--- | :---: | :---: | :--- |
| `vm_pure_mix` (`3.436` Insn) | **3.414 / 3.436 (`99,36 %`)** | `movaps:20`, `movdqa:1`, `pxor:1` *(Prolog-`memset`)* | **`3.436 → 889` (`−74,13 %`)** | **`0`** | `['rcx']`, `61 B` *(Bytecode)* |
| `vm_bitwise_func:0` (`2.551` Insn) | **2.527 / 2.551 (`99,06 %`)** | `movaps:20`, `movdqa:1`, `pxor:1`, `cdqe:2` | **`2.551 → 619` (`−75,74 %`)** | **`0`** | `['r8','rcx','rdx']`, `41 B` *(Bytecode)* |

- **Kategorie-Verteilung im Adapter-Slice:**
  - `vm_pure_mix` (`889` kept): `Stack/Mem-Move: 696`, `Arithmetic/Logic: 176`, `Control/Branch: 17`.
  - `vm_bitwise_func:0` (`619` kept): `Stack/Mem-Move: 480`, `Arithmetic/Logic: 119`, `Control/Branch: 20`.
- **Warum bleiben `889` / `619` Instruktionen statt `~36` wie bei `cff_bitwise`?** Weil im VM-Interpreter die `vip`-Fortschreibung, `read_le32`-Bytecode-Loads, Stack-Slot-Indizierung (`stack[sp]`) und Register-Indizes im echten Datenpfad der gelesenen Bytecode-Bytes (`61 B` bzw. `41 B`) liegen. Das zeigt empirisch, warum **Byte-Slicing allein** auf einer VM ~75 % Rauschen entfernt, erst **symbolische Ausführung + MBA-Simplifikation** aber die letzten 99 % kollabiert.

## 5. Verifikation

`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_vm_profiler.py -v` → **`Ran 3 tests in 3.255s — OK`** (exakte Summen `3.436`/`2.551`/`2.856`/`2.937`, `cat_sum == sub_sum == total_insns`, `main_jt == T'_vm`, `100 % >= 95 %` Mapping, Slicer-Abdeckung + Adapter-Soundness und CLI `--json`).
