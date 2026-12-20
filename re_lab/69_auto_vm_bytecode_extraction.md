# 69 – Automatische Black-Box VM-Erkennung, Bytecode-Dumping & Handler-Extraktion (`auto_vm_dumper_and_disasm.py`)

Dieses Dokument beschreibt **RE-Lab Welle 24 (`re-unicorn-vm-bytecode-dumper`)**: Den strikt black-box arbeitenden VM-Architektur-Detektor, Bytecode-Region-Dumper und Handler-Tabellen-Extraktor [`auto_vm_dumper_and_disasm.py`](auto_vm_dumper_and_disasm.py) samt Testsuite [`test_auto_vm_dumper.py`](test_auto_vm_dumper.py). Das Werkzeug kombiniert **Unicorn 2.1.4** (`UC_HOOK_CODE`, `UC_HOOK_BLOCK`, `UC_HOOK_MEM_READ`/`WRITE`) und **Capstone 5.0.9** (`detail=True`) ohne Lesen von C-/Header-Quelltexten und ohne hartcodierte Opcodes, Handler-RVAs oder Bytecode-Adressen.

---

## 1. Gesamtergebnisse (`--target all`, `8` eigene PE64-Exporte @ `0x200000000`)

| `DLL:Export` | Erkanntes Label | `is_vm` | Schritte / Blocks | `jmp reg`-Hubs (`Hits/Handler@Depth`) | `.rdata`-Bytecode-Spans | `Stack R/W` (`/Disp.`) | `RAX` |
|---|---|---|---:|---|---|---:|---|
| [`toy_stack_vm.dll`](toy_stack_vm.dll)`:vm_pure_mix` | **`STACK_VM_1B`** | `True` | `3.436 / 62` | `0x1b80` (`53x/9h@d[1]`), `0x19e6` (`16x/7h@d[1]`) | `0x320..0x39e` (`1 B`, `126` r) | **`677`** (`9,8/d`) | `0x971dd791` |
| [`toy_stack_vm.dll`](toy_stack_vm.dll)`:vm_bitwise_func` (`f0`) | **`STACK_VM_1B`** | `True` | `2.551 / 74` | `0x1b80` (`40x/12h@d[1]`), `0x19e6` (`6x/5h@d[1]`) | `0x260..0x286` (`38` r), `0x2c1..0x2e8` (`39` r), `0x30a..0x30f` (`5` r) | **`535`** (`11,6/d`) | `0x00f00000` |
| [`toy_reg_vm.dll`](toy_reg_vm.dll)`:reg_vm_pure_mix` | **`REG_VM_4B`** | `True` | `758 / 38` | `0x15fb` (`19x/10h@d[1]`) | **`0x2a0..0x300` (`4 B`, `24` r)** | `81` (`4,3/d`) | `0x971dd791` |
| [`toy_reg_vm.dll`](toy_reg_vm.dll)`:reg_vm_bitwise_func` (`f0`) | **`REG_VM_4B`** | `True` | `326 / 34` | `0x15fb` (`7x/7h@d[1]`) | **`0x240..0x260` (`4 B`, `8` r)** | `55` (`7,9/d`) | `0x00f00000` |
| [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll)`:nested_vm_mix` | **`NESTED_2L_REG_STACK`** | `True` | `610 / 47` | `0x17eb` (`8x/5h@d[1]`), `0x159b` (`12x/4h@d[2]`) | `0x1a0..0x1dd` (`1 B`, `48` r), `0x220..0x232` (`1 B`, `30` r) | `123` (`6,2/d`) | `0x971dd791` |
| `vmp_c_demo_sdk.dll:fn04_mix_disk_params` | **`NOT_A_VM`** | `False` | `42 / 1` | *(keine)* | *(keine)* | `1` (`0,0/d`) | `0x806424a2` |
| [`obf_bench.dll`](obf_bench.dll)`:clean_mix` | **`NOT_A_VM`** | `False` | `42 / 1` | *(keine)* | *(keine)* | `1` (`0,0/d`) | `0x806424a2` |
| [`obf_bench.dll`](obf_bench.dll)`:cff_bitwise` (`f0`) | **`NOT_A_VM`** | `False` | `713 / 15` | `0x1d6b` (`2x/2h@d[0]`) | *(keine)* | **`563`** (`281,5/d`) | `0x00f00000` |

### Ehrliche Diagnose zu `obf_bench.dll:cff_bitwise` (Negativtest)

`cff_bitwise` (`f0`) zeigt oberflächlich zwei VM-ähnliche Symptome: einen indirekten **`jmp reg`-Dispatcher @ `0x1d6b`** (mit `4 B`-Jump-Table `.rdata+0x50..0x5c`) sowie hohen **`STACK`-Verkehr (`563` R/W)**. Die Trennung gelingt trotzdem eindeutig, weil:
1. der Hub auf **`call_depth = 0`** nur **`2×`** ausgeführt wird (kein wiederholter Interpreter-Loop), und
2. **kein zusammenhängender `.rdata`-Bytecode-Stream (`0` Reads)** existiert.

---

## 2. Extrahierte Bytecode-Dumps (Rohvorschau, rein dynamisch lokalisiert)

| Export | Rolle | `.rdata`-Range (`Span`) | Rohbytes (Hex-Vorschau, max. `48 B`) |
|---|---|---|---|
| `vm_pure_mix` | `bytecode_stream` (`1 B`) | `0x320..0x39e` (`126 B`) | `020004000300015a5a5a5a1201030000001701010000001004060701efbeadde06030001c39ac5a310030001c39ac5a3` |
| `reg_vm_pure_mix` | `bytecode_words` (`4 B`) | `0x2a0..0x300` (`96 B`) | `01040000c39ac5a301050000b979379e0106000002000000010700000700000010010004130200041702020611010102` |
| `nested_vm_mix` (Outer) | `bytecode_stream` (`1 B`) | `0x1a0..0x1dd` (`61 B`) | `010000000000000001000101000000000203000001000000010002020000000003000000020000000100030300000000` |
| `nested_vm_mix` (Inner) | `bytecode_stream` (`1 B`) | `0x220..0x232` (`18 B`) | `020002000201101302000201100201131323` |

*(Im `vm_pure_mix`-Stream ist der sekundäre Sub-Switch @ `0x19e6` ein compilererzeugter Dispatch innerhalb eines bereits durch `0x1b80` dekodierten Opcodes auf derselben `call_depth = 1` — er wird daher korrekt nicht als Nesting-Tiefe 2 fehlklassifiziert.)*

---

## 3. Beobachtete Handler-Maps & Pseudo-Disassembly-Auszug

### `toy_reg_vm.dll:reg_vm_pure_mix` (`REG_VM_4B`, Hub `0x15fb`, dominante Fetch-RIP `0x15d0`)

| Handler-RVA | Hits | Beobachtete `4 B`-Fetch-Wörter | Ø Insns / Stack-R/W | Abstrakte Signatur |
|---|---:|---|---:|---|
| `0x1524` | `5` | `01030000`, `01040000`, `01050000`, `01060000`, `01070000` | `35,0 / 1,0` | `MEM:80+BR:70+SHIFT:15+ALU:10` |
| `0x15fd` | `4` | `10010004`, `10020102`, `10020203`, `10020207` | `37,0 / 3,0` | `MEM:68+BR:48+ALU:12+SHIFT:12` |
| `0x1632` | `2` | `11010102`, `11010203` | `37,0 / 3,0` | `MEM:34+BR:24+ALU:6+SHIFT:6` |
| `0x176d` | `2` | `17020206` | `37,0 / 3,0` | `MEM:34+BR:24+ALU:6+SHIFT:6` |
| `0x1667` | `1` | `12030105` | `37,0 / 3,0` | `MEM:17+BR:12+BIT:3+SHIFT:3` |

*(Alle `5/5` Hits auf `0x1524` beginnen mit Opcode-Byte `0x01`, alle `4/4` auf `0x15fd` mit `0x10`, alle `2/2` auf `0x1632` mit `0x11` — sauber automatisch gruppiert!)*

### Pseudo-Disassembly-Auszug (`nested_vm_mix`, Depth `1` → Depth `2`)

| `idx` | Hub-RVA | Depth | `.rdata`-PC | Opcode / Raw-Bytes | Handler-RVA |
|---:|---|---:|---|---|---|
| `0` | `0x17eb` | `1` | `0x1a0` | `01` | `0x16d4` |
| `1` | `0x17eb` | `1` | `0x1a8` | `01` | `0x16d4` |
| `2` | `0x17eb` | `1` | `0x1b0` | `02` | `0x1703` *(betritt Inner-VM)* |
| `3` | `0x159b` | `2` | `0x220` | `02` | `0x151c` |
| `4` | `0x159b` | `2` | `0x221` | `00` (`0002`) | `0x151c` |
| `5` | `0x159b` | `2` | `0x223` | `00` (`0002`) | `0x151c` |
| `6` | `0x159b` | `2` | `0x225` | `01` (`0110`) | `0x154d` |
| `7` | `0x159b` | `2` | `0x227` | `13` | `0x15d9` |

---

## 4. CLI & Tests

```bash
# Alle 8 Ziele (Stack-VM, Reg-VM, Nested-VM & Negativfaelle)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/auto_vm_dumper_and_disasm.py --target all

# JSON-Ausgabe oder gezielte Gruppe (stack-vm|reg-vm|nested-vm|negatives)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/auto_vm_dumper_and_disasm.py --target nested-vm --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/auto_vm_dumper_and_disasm.py --no-venv --json

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_auto_vm_dumper.py -v
```
