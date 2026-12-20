# Register-basierte Custom-VM vs. Stack-VM (`toy_reg_vm.dll` vs. `toy_stack_vm.dll`) (`re_lab`)

> [!IMPORTANT]
> Dieser Bericht vergleicht unsere **eigene 8-Register-3-Operanden-VM** (`re_lab/toy_reg_vm.{h,c,dll}`, `105.705 B`, `CheckSum = 0x1dba1`, `6` Exports) direkt mit der bestehenden **Stack-VM** (`re_lab/toy_stack_vm.dll`, `118.502 B`, `CheckSum = 0x2a8de`, `8` Exports) bei **exakt gleicher Ziel-Semantik und identischen MBA-Identitäten**. Kein VMProtect-Code, kein `pip`-Install, keine `__pycache__`-Reste.

---

## 1. Instruktionsformat & Opcode-Satz (`toy_reg_vm.h`)

Alle Befehle nutzen ein **32-Bit-Fixformat `[opcode:8 | dst:8 | src1:8 | src2:8]`** (Little-Endian, `4 B`); lediglich `REG_OP_LOAD_IMM` hängt ein weiteres 32-Bit-Immediate-Wort an (`8 B` / 2 Wörter):

```mermaid
flowchart LR
    OP["Byte 0: opcode (0x01..0x23)"] --- DST["Byte 1: dst / branch pc"] --- S1["Byte 2: src1 (vR0..vR7)"] --- S2["Byte 3: src2 (vR0..vR7)"]
```

- **Registerdatei:** `vR0..vR7` (`uint32_t`, Argumente direkt in `vR0..vR2` — kein `OP_LOAD_ARG` nötig!).
- **Opcodes (14 Stück):** `LOAD_IMM (0x01)`, `MOV (0x02)`, `ADD (0x10)`, `SUB (0x11)`, `XOR (0x12)`, `AND (0x13)`, `OR (0x14)`, `NOT (0x15)`, `ROTL32 (0x16)`, `MUL (0x17)`, `CMP_EQ (0x20)`, `JNZ (0x21)`, `JMP (0x22)`, `RET (0x23)`.
- **Identische MBA-Codierung:**
  - `pure_mix(x)`: `x ^ c1 = (x+c1) - 2*(x&c1)`, opake Null `(t + ~t) + 1` vor Shift-Betrag `7`, `t + c2 = 2*(t|c2) - (t^c2)` → `0x971dd791` bei `0x12345678`.
  - `bitwise_func(a, b, flag)`: `(~a|b) - (~a)` (`&`), `(a&~b) + b` (`|`), `(a|b) - (a&b)` (`^`) → `0x00f00000`, `0xfff0ffff`, `0xff00ffff`.

---

## 2. Bytecode-Größe, Dichte & virtuelle Schritte (`T'_reg` vs. `T'_stack`)

| Programm / Lauf | Register-VM (Bytes / stat. Ops / B pro Op) | Stack-VM (Bytes) | Bytecode-Delta | **`T'_reg`** (Schritte) | **`T'_stack`** (Schritte) | Faktor / Reduktion |
|---|---:|---:|---:|---:|---:|---:|
| **`pure_mix(0x12345678)`** | `96 B` (`24` W.) / `19` / `5,05 B` | `126 B` | **`-23,8 %`** | **`19`** | `53` | **`-64,2 %`** (`2,79×`) |
| **`bitwise_func`** (statisch) | `80 B` (`20` W.) / `18` / `4,44 B` | `175 B` | **`-54,3 %`** | — | — | — |
| `bitwise_func(..., 0)` (`&`) | *(wie oben)* | *(wie oben)* | — | **`7`** | `40` | **`-82,5 %`** (`5,71×`) |
| `bitwise_func(..., 1)` (`\|`) | *(wie oben)* | *(wie oben)* | — | **`10`** | `45` | **`-77,8 %`** (`4,50×`) |
| `bitwise_func(..., 2)` (`^`) | *(wie oben)* | *(wie oben)* | — | **`10`** | `46` | **`-78,3 %`** (`4,60×`) |

- **Spannender Dichte-Trade-off:** Die Stack-VM kodiert die einzelnen Befehle kürzer (~`2,38 B/Op` bei `pure_mix`, da kein Operanden-Byte pro `ADD`/`MUL`/`XOR` nötig ist), verbraucht aber **massiv mehr Schritte** durch `OP_PUSH` / `OP_LOAD_REG` / `OP_STORE_REG` / `OP_POP`-Plumbing. Die Register-VM benötigt pro Befehl zwar `4–8 B`, halbiert bis sechstelt aber die dynamischen VM-Schritte (`2,8× – 5,7×`).

---

## 3. Nativer x86-64-Interpreter-CFG-Vergleich (`pe_disasm_cfg.py`)

| Metrik | `toy_reg_vm.dll:reg_vm_exec` | `toy_stack_vm.dll:vm_exec` | Differenz |
|---|---:|---:|---:|
| DLL-Größe (`CheckSum` gültig) | `105.705 B` (`0x1dba1`) | `118.502 B` (`0x2a8de`) | `-10,8 %` |
| `.text`-Spanne (Bytes) | `1.155 B` (`0x180001460..0x1800018e3`) | `2.104 B` (`0x1800015ca..0x180001e02`) | **`-45,1 %`** |
| Instruktionen (ohne NOPs) | **`289`** (`287`) | `521` (`521`) | **`-44,5 %`** |
| Basic Blocks | **`57`** | `123` | **`-53,7 %`** |
| Edges | **`83`** | `200` | **`-58,5 %`** |
| Cyclomatic Complexity (`CC`) | **`28`** | `79` | **`-64,6 %`** |
| Direkte Callee-Calls | **`0`** *(Fixed-Width-Fetch)* | `5` (`4× read_le32`, `1× vm_opcode_len`) | `-100 %` |
| Indirekte `jmp`/JT-Status | `1` indirektes `jmp` (gehoistete `.rdata`-JT @ `0x180004060`)* | `2` indirekte `jmp` (`2` inline JTs: `0x180004194`/`0x1800041b4`) | `-50 %` |
| Erkannte Loops (`pe_disasm_cfg.py`) | `1` (`init_regs`-Schleife @ `0x1800014e0`)* | `3` (inkl. Dispatcher-Loop `B61<-B60`) | — |

*\*Da GCC `-O1` die Tabellenbasis `0x180004060` vor den Dispatcher-Loop hoistet (`lea r13, [rip+0x2b50]`), zählt `pe_disasm_cfg.py` `jump_tables=0` und erfasst die Dispatcher-Back-Edge nicht — analog zu `obf_bench.dll:cff_*`.*

---

## 4. RE-Implikationen: Stack-VM vs. Register-VM

| Aspekt | Stack-VM (`toy_stack_vm`) | Register-VM (`toy_reg_vm`) |
|---|---|---|
| **Dynamische Trace-Länge (`T'`)** | Hoch (Push/Pop-Rauschen bläht `T'` stark auf) | Deutlich kompakter (`2,8×–5,7×` weniger VM-Ops) |
| **Nähe zu SSA / LLVM IR** | Indirekt (Stack-Pointer muss symbolisch eliminiert werden) | **Direkt** (`dst = op(src1, src2)` bildet 1:1 auf 3-Adress-IR ab!) |
| **Handler-Komplexität im Binary** | Größer (variable Länge, `read_le32`, Stack-Bounds-Checks, 2 JTs) | Kleiner (`CC 28 vs. 79`, 1 Fetch-Wort, 1 JT) |
| **Statische Disassembly-Lesbarkeit** | Sehr schwer ohne Stack-Tracking | Schneller erkennbare Datenflüsse über `vR0..vR7` |
| **Typischer Praxis-Einsatz** | VMProtect / Themida / JVM / CPython (historisch) | Dalvik / LuaJIT / WebAssembly-Backends / neuere Custom-Protector |

---

## 5. Verifikation (`test_reg_vm.py`)

`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_reg_vm.py -v` → **`Ran 3 tests in 0.667s — OK`**:
1. `test_pe_headers_and_exports`: `PE32+`, `ImageBase=0x180000000`, gültige `CheckSum`, `6/6` benannte Exports.
2. `test_c_parity_1000_random_and_t_reg_less_than_stack`: Kompiliert einen Host-Test in `TemporaryDirectory` (`-std=c11 -Wall -Wextra -Werror -O1`), prüft alle `4` Preset-Werte, `5` Randwerte + **`1.000`** zufällige `pure_mix`- und **`1.000`** zufällige `bitwise_func`-Läufe (`flag ∈ {0,1,2,3,42,0xFFFFFFFF}`), `4` Fehlercodes (`ERR_NULL`, `ERR_BAD_OPCODE`, `ERR_BAD_REG`, `ERR_OOB_PC`), sowie strikt `bytes_reg < bytes_stack` und `T'_reg < T'_stack`.
3. `test_cfg_comparison_reg_smaller_than_stack`: Live-Prüfung via `pe_disasm_cfg.py`, dass `reg_vm_exec` in `insns`, `blocks`, `edges` und `CC` strikt kleiner als `vm_exec` ist.

### Reproduktion
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_reg_vm.py -v
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_disasm_cfg.py --dll re_lab/toy_reg_vm.dll --func reg_vm_exec --json
```
