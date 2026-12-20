# 78 – Black-Box VM-Handler-Semantik-Klassifikation & Z3-`QF_BV`-Bytecode-Disassembler (`auto_vm_handler_semantics.py`)

Dieses Dokument beschreibt **RE-Lab Welle 27 (`re-z3-vm-handler-synth`)**: Den strikt black-box arbeitenden VM-Handler-Semantik-Klassifizierer und Bytecode-Disassembler [`auto_vm_handler_semantics.py`](auto_vm_handler_semantics.py) samt Testsuite [`test_auto_vm_handler_semantics.py`](test_auto_vm_handler_semantics.py). Ausgehend ausschließlich von den durch [`auto_vm_dumper_and_disasm.py`](auto_vm_dumper_and_disasm.py) entdeckten `handler_rva`s und `.rdata`-Bytecode-Spans werden **50 beobachtete Handler-Instanzgruppen** aus [`toy_stack_vm.dll`](toy_stack_vm.dll) und [`toy_reg_vm.dll`](toy_reg_vm.dll) dynamisch in **Unicorn 2.1.4 + Capstone 5.0.9** gesliced, symbolisch in **Z3 5.5.0 (`QF_BV`)** ausgeführt und formal gegen kanonische 32-Bit-ISA-Gleichungen bewiesen — ohne C-/Header-Quelltexte oder hartcodierte Opcodes/RVAs.

---

## 1. Gesamtergebnis (`--target all`, `2,39 s`)

| `DLL:Export` | Architektur | Handler gesamt | Z3 `unsat` bewiesen | `UNKNOWN_COMPLEX` | `RAX` |
|---|---|---:|---:|---:|---|
| [`toy_stack_vm.dll`](toy_stack_vm.dll)`:vm_pure_mix` | `STACK_VM_1B` | `16` | **`11`** | **`0`** | `0x971dd791` |
| [`toy_stack_vm.dll`](toy_stack_vm.dll)`:vm_bitwise_func` (`f0`) | `STACK_VM_1B` | `17` | **`10`** | **`0`** | `0x00f00000` |
| [`toy_reg_vm.dll`](toy_reg_vm.dll)`:reg_vm_pure_mix` | `REG_VM_4B` | `10` | **`8`** | **`0`** | `0x971dd791` |
| [`toy_reg_vm.dll`](toy_reg_vm.dll)`:reg_vm_bitwise_func` (`f0`) | `REG_VM_4B` | `7` | **`3`** | **`0`** | `0x00f00000` |
| **Gesamt (`4` Exporte)** | **`2` VM-Architekturen** | **`50`** | **`32`** | **`0`** | `100 %` korrekt |

---

## 2. Gelernte Handler-Semantik-Tabellen (Auszug `pure_mix`)

### `toy_stack_vm.dll:vm_pure_mix` (`16/16` klassifiziert, `11× Z3:unsat`)

| Hub → Handler-RVA | Hits | `Δvsp` | Ø Insns | Gelernte Semantik | Nachweis |
|---|---:|---:|---:|---|---|
| `0x1b80 -> 0x19ad` | `16` | `-2` | `16,0` | **`BINOP_DISPATCH`** | `sub_dispatch` (leitet `(a, b)` an `0x19e6` weiter) |
| `0x1b80 -> 0x17e2` | `14` | `+1` | `63,0` | **`PUSH_IMM`** | `behavioral` (`4 B` `.rdata`-Immediate-Call) |
| `0x1b80 -> 0x189e` | `10` | `+1` | `60,8` | **`LOAD_LOCAL`** | **`Z3:unsat`** (`COPY` + `locals -> vstack`) |
| `0x1b80 -> 0x18ed` | `6` | `-1` | `61,3` | **`STORE_LOCAL`** | **`Z3:unsat`** (`COPY` + `vstack -> locals`) |
| `0x1841` (`0x1b80`) | `1` | `+1` | `65,0` | **`LOAD_ARG`** | **`Z3:unsat`** (`COPY` + `ext -> vstack`) |
| `0x19e6 -> 0x19e8` | `5` | `+1` | `51,4` | **`ADD`** | **`Z3:unsat`** (`a + b`) |
| `0x19e6 -> 0x1bb4` | `4` | `+1` | `53,5` | **`MUL`** | **`Z3:unsat`** (`a * b`) |
| `0x19e6 -> 0x1b82` | `2` | `+1` | `56,0` | **`SUB`** | **`Z3:unsat`** (`a - b`) |
| `0x19e6 -> 0x1b8c` | `2` | `+1` | `51,0` | **`XOR`** | **`Z3:unsat`** (`a ^ b`) |
| `0x19e6 -> 0x1b96` | `1` | `+1` | `53,0` | **`AND`** | **`Z3:unsat`** (`a & b`) |
| `0x19e6 -> 0x1ba0` | `1` | `+1` | `53,0` | **`OR`** | **`Z3:unsat`** (`a | b`) |
| `0x19e6 -> 0x1baa` | `1` | `+1` | `56,0` | **`ROL`** | **`Z3:unsat`** (`RotateLeft(a, b & 31)`) |
| `0x1b80 -> 0x1bc9` | `1` | `0` | `51,0` | **`NOT`** | **`Z3:unsat`** (`~a`) |
| `0x1b80 -> 0x197a` / `0x1d6c` | `2` / `2` | `0` | `53,0` / `45,0` | `BRANCH_COND` / `JMP` | `behavioral` |
| `0x1b80 -> 0x1d24` | `1` | `-1` | `28,0` | **`RET_HALT`** | `control_flow` |

*(In `vm_bitwise_func` wird zusätzlich `0x1b80 -> 0x193f` sauber als **`DUP` [`Z3:unsat`]** erkannt!)*

### `toy_reg_vm.dll:reg_vm_pure_mix` (`10/10` klassifiziert, `8/8` ALU `Z3:unsat`)

| Hub → Handler-RVA | Hits | Gelernte Semantik | Nachweis |
|---|---:|---|---|
| `0x15fb -> 0x1524` | `5` | **`LOAD_IMM`** | `behavioral` (`4 B` `.rdata`-Immediate) |
| `0x15fb -> 0x15fd` | `4` | **`ADD`** | **`Z3:unsat`** |
| `0x15fb -> 0x1632` | `2` | **`SUB`** | **`Z3:unsat`** |
| `0x15fb -> 0x176d` | `2` | **`MUL`** | **`Z3:unsat`** |
| `0x15fb -> 0x1667` / `0x169c` / `0x16d1` | `1` / `1` / `1` | **`XOR` / `AND` / `OR`** | **`Z3:unsat`** |
| `0x15fb -> 0x1706` / `0x1732` | `1` / `1` | **`NOT` / `ROL`** | **`Z3:unsat`** |
| `0x15fb -> 0x1820` | `1` | **`RET_HALT`** | `control_flow` |

---

## 3. Vollständig aus dem Binary gelerntes Bytecode-Disassembly

### `toy_reg_vm.dll:reg_vm_pure_mix` (erste `10` Instruktionen — entlarvt MBA-XOR + Opaque-Zero direkt!)

```text
pc=0x2a0  raw=01040000  h=0x1524  LOAD_IMM rd=r4, imm=0xa3c59ac3
pc=0x2a8  raw=01050000  h=0x1524  LOAD_IMM rd=r5, imm=0x9e3779b9
pc=0x2b0  raw=01060000  h=0x1524  LOAD_IMM rd=r6, imm=0x00000002
pc=0x2b8  raw=01070000  h=0x1524  LOAD_IMM rd=r7, imm=0x00000007
pc=0x2c0  raw=10010004  h=0x15fd  ADD rd=r1, rs1=r0, rs2=r4
pc=0x2c4  raw=13020004  h=0x169c  AND rd=r2, rs1=r0, rs2=r4
pc=0x2c8  raw=17020206  h=0x176d  MUL rd=r2, rs1=r2, rs2=r6
pc=0x2cc  raw=11010102  h=0x1632  SUB rd=r1, rs1=r1, rs2=r2    # (r0 + r4) - 2*(r0 & r4) == r0 ^ 0xa3c59ac3
pc=0x2d0  raw=15020100  h=0x1706  NOT rd=r2, rs=r1
pc=0x2d4  raw=10020102  h=0x15fd  ADD rd=r2, rs1=r1, rs2=r2    # r1 + ~r1 (Opaque-Zero-Term)
```

### `toy_reg_vm.dll:reg_vm_bitwise_func` (`7/7` Instruktionen komplett)

```text
pc=0x240  raw=01030000  h=0x1524  LOAD_IMM rd=r3, imm=0x00000000
pc=0x248  raw=20000203  h=0x17a3  CMP_EQ rs1=r2, rs2=r3
pc=0x24c  raw=21080000  h=0x17df  BRANCH_COND target_rel=8
pc=0x250  raw=15040000  h=0x1706  NOT rd=r4, rs=r0
pc=0x254  raw=14050401  h=0x16d1  OR rd=r5, rs1=r4, rs2=r1
pc=0x258  raw=11060504  h=0x1632  SUB rd=r6, rs1=r5, rs2=r4    # (~r0 | r1) - ~r0 == r0 & r1
pc=0x25c  raw=23000600  h=0x1820  RET_HALT rs=r6
```

---

## 4. Negativtest (`UNKNOWN_COMPLEX`) & CLI

Ein synthetischer Handler (`mov eax, ecx; rol eax, 5; xor eax, edx; ret`, live in Unicorn 2 @ `0x200001000` ausgeführt) wird gegen alle kanonischen ISA-Templates mit Z3 `QF_BV` geprüft:
- Ergebnis: **`UNKNOWN_COMPLEX`**, `z3_verified = False`, `z3_status = sat_all_templates`, `passed = True` (keine Fehlklassifikation!).

```bash
# Vollstaendige Handler-Semantik-Analyse (Stack-VM & Reg-VM + Negativtest)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/auto_vm_handler_semantics.py --target all

# JSON-Ausgabe oder gezielte VM (stack-vm|reg-vm)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/auto_vm_handler_semantics.py --target reg-vm --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/auto_vm_handler_semantics.py --no-venv --json

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_auto_vm_handler_semantics.py -v
```
