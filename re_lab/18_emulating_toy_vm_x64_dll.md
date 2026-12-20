# Emulation des kompilierten Stack-VM-Interpreters (`toy_stack_vm.dll` auf x86-64) (`re_lab`)

> [!IMPORTANT]
> Dieser Bericht dokumentiert die **reale x86-64-Maschinencode-Emulation des eigenen `vm_exec`-Interpreters** in `re_lab/toy_stack_vm.dll` (`--base 0x200000000`, `24 DIR64`-Relocations, Null-Page unmapped, **ohne** gesetzten `trace_hook`). Kein VMProtect-Code, kein VMProtect-Disassembly, keine Anti-Debug-Bypasses, kein `pip`-Install.

---

## 1. Architektur & Opcode-Erweiterungen (`emu_toy_vm_x64.py`)

`re_lab/emu_toy_vm_x64.py` erbt von `All10Win32Emulator` (`emu_all_10_win32.py`) und nutzt `CountingMemoryProxy` (`emu_obf_trace.py`) rein lesend importierend — keine einzige Altdatei wurde verändert.

### Ergänzte x86-64-Befehle gegenüber `All10Win32Emulator`
| Opcode | Mnemonic | Rolle in `toy_stack_vm.dll` |
|---|---|---|
| `0x03`, `0x3B` | `add`, `cmp reg, r/m` | Stack-/VIP-/Längenprüfungen im Interpreter-Loop |
| `0x63` | `movsxd reg64, r/m32` | Vorzeichenbehaftetes Indizieren von VM-Stack & `.rdata`-Jump-Tables |
| `0x98` | `cdqe` / `cwde` / `cbw` | Vorzeichenerweiterung für Indizes |
| `0xA8` | `test al, imm8` | Byte-Flag-Prüfungen |
| `66 0F 6F`, `F3 0F 6F` | `movdqa`, `movdqu xmm, m128` | Initialisierung / Kopieren der Bytecode- und VM-Frame-Struktur |

Über `CountingMemoryProxy` werden **beide relozierten Jump-Tables** in `.rdata` live bei jedem echten 4-Byte-Read instrumentiert:
- **Main-Dispatcher-JT (`0x2000041b4`, `36` Einträge, `jmp @ 0x200001b80`):** Ein Dispatch pro virtuellem Opcode (`0x00..0x23`).
- **ALU-Sub-JT (`0x200004194`, `8` Einträge, `jmp @ 0x2000019e6`):** Sekundärer Dispatch für `OP_ADD..OP_MUL` (`opcode - 0x10`, `0x10..0x17`).

---

## 2. Drei-Stufen-Expansion: `T → T'_vm → T'_x64`

```mermaid
flowchart LR
    T["Reine Ziel-Logik T (2-3 Ops)"] -->|"~18-23x"| VM["Virtueller Bytecode T'_vm (40-53 Opcodes)"]
    VM -->|"~63-65x"| X64["Natives x86-64 T'_x64 (2.551-3.436 Insn)"]
```

| Funktion & Eingabe | `RAX` | `T` (sem.) | `T'_vm` (Opcodes) | `T'_x64` (Insn) | **`x64 / VM-Op`** | **Gesamtfaktor `T'_x64 / T`** | Eindeutige VAs | Data R/W Ops | `main_jt` / `alu_jt` Hits | `vbraddr` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `vm_pure_mix(0x12345678)` | `0x971dd791` | `3` | `53` | **`3.436`** | **`64,83x`** | **`1.145,33x`** | `283` | `646 / 208` | `53` / `16` | `0` |
| `vm_bitwise_func(..., 0)` | `0x00f00000` | `2` | `40` | **`2.551`** | **`63,77x`** | **`1.275,50x`** | `332` | `482 / 163` | `40` / `6` | `1` |
| `vm_bitwise_func(..., 1)` | `0xfff0ffff` | `2` | `45` | **`2.856`** | **`63,47x`** | **`1.428,00x`** | `328` | `541 / 177` | `45` / `7` | `2` |
| `vm_bitwise_func(..., 2)` | `0xff00ffff` | `2` | `46` | **`2.937`** | **`63,85x`** | **`1.468,50x`** | `334` | `562 / 181` | `46` / `7` | `2` |

### Kernerkenntnisse
- **Konstanter Interpreter-Faktor:** Unabhängig von der Ziel-Logik kostet ein virtueller Opcode im ungeschützten `vm_exec` fast exakt **`63,5–64,8` native x86-64-Instruktionen** (Fetch → Bounds-Check → `vm_opcode_len` → `main_jt` → Handler → optional `alu_jt` → Loop-Counter).
- **Exakte Übereinstimmung `main_jt_total_hits == T'_vm`:** In allen 4 Läufen stimmt die dynamisch gezählte Jump-Table-Hit-Summe exakt mit den VM-Traces aus Welle 1 (`53`, `40`, `45`, `46`) überein!
- **Multiplikativer Effekt (`~1.145x – 1.469x`):** Schon unsere winzige, ungeschützte C-Stack-VM mit MBA-Bytecode hebt `2` bitweise Logik-Operationen auf fast `3.000` native x86-64-Instruktionen — ein greifbares Maß, warum Trace-basierte Devirtualisierung (`T' → T`) aggressives Taint-Slicing und MBA-Simplifikation benötigt.

---

## 3. Jump-Table-Hit-Profile & `vbraddr`-x86-64-Adresse

### Exakte `vbraddr`-Stelle in `vm_exec`
Im `OP_JZ`-Handler von `vm_exec` liegt die einzige bedingte virtuelle Verzweigungsentscheidung an relozierter Adresse **`0x200001ca3`** (`0f 45 f0` → `cmovne esi, eax`, prüft das VM-Zero-Flag aus `[rbp-0x58]`):

| Lauf | `vbraddr`-Events @ `0x200001ca3` | Deutung (VIP) |
|---|---|---|
| `vm_pure_mix` | *(keine)* | Geradeaus-Programm ohne `OP_JZ` |
| `vm_bitwise_func(..., 0)` | `step=1109: taken=True, target_vip=97` (`0x0061`) | `flag == 0` → springt in den `AND`-Zweig (`0x0061`) |
| `vm_bitwise_func(..., 1)` | `step=1109: taken=False, target_vip=97` (`0x0061`) → `step=1362: taken=True, target_vip=136` (`0x0088`) | `flag != 0`, `flag == 1` → springt in den `OR`-Zweig (`0x0088`) |
| `vm_bitwise_func(..., 2)` | `step=1109: taken=False, target_vip=97` → `step=1362: taken=False, target_vip=136` | Fallthrough in den `XOR`-Zweig (`0x0039`) |

*(Die virtuellen Ziele `0x0061` und `0x0088` sind bit-exakt identisch zu den in `03_symbolic_mba_and_llvm_lifter.md` verwendeten `vbraddr`-Werten aus `toy_vm_trace`!)*

### Hot-Spots der Jump-Tables (`main_jt @ 0x2000041b4`, `alu_jt @ 0x200004194`)
- **`vm_pure_mix` (`main_jt=53`, `alu_jt=16`):** `OP_PUSH` (`idx 1`: `14×`), `OP_LOAD_REG` (`idx 3`: `10×`), `OP_STORE_REG` (`idx 4`: `6×`), `OP_ADD` (`alu 0`: `5×`), `OP_MUL` (`alu 7`: `4×`), `OP_SUB`/`OP_XOR` (`alu 1/2`: je `2×`), `OP_AND`/`OP_OR`/`OP_ROTL32` (`alu 3/4/6`: je `1×`), `OP_HALT` (`idx 35`: `1×`).
- **`vm_bitwise_func` (`flag=0/1/2`):** `OP_LOAD_REG` (`idx 3`: `9/12/11×`), `OP_STORE_REG` (`idx 4`: `6/6/6×`), `OP_CMP` (`idx 32`: `1/2/2×`), `OP_JZ` (`idx 33`: `1/2/2×`), `OP_JMP` (`idx 34`: `1/1/2×`), `OP_HALT` (`idx 35`: `1/1/1×`).

---

## 4. Erzeugte Traces (`re_lab/traces/toy_vm_x64_*.trace`)

Alle 4 Volltraces überschreiten `500 KB` (`674 KB` bis `910 KB`) und wurden daher sauber als **kompakte `r:`/`i:`-Summaries** (`head(30)`, `tail(30)`, sämtliche `alu_jt`/`main_jt`/`vbraddr`/`call`-Ereignisse + `full_bytes` in `# META_JSON:`) abgelegt:

| Datei | Kompakte Größe | Volltrace (`full_bytes`) | `T'_x64` | `RAX` |
|---|---:|---:|---:|---|
| [toy_vm_x64_pure_mix.trace](traces/toy_vm_x64_pure_mix.trace) | `62.915 B` | `909.960 B` | `3.436` | `0x971dd791` |
| [toy_vm_x64_bitwise_f0.trace](traces/toy_vm_x64_bitwise_f0.trace) | `49.404 B` | `673.870 B` | `2.551` | `0x00f00000` |
| [toy_vm_x64_bitwise_f1.trace](traces/toy_vm_x64_bitwise_f1.trace) | `53.246 B` | `754.584 B` | `2.856` | `0xfff0ffff` |
| [toy_vm_x64_bitwise_f2.trace](traces/toy_vm_x64_bitwise_f2.trace) | `54.792 B` | `775.369 B` | `2.937` | `0xff00ffff` |

*(Für ein späteres Black-Box-Lifting der vollen `3.436`-Schritt-Sequenz lässt sich `emu_toy_vm_x64.py` direkt als Python-Modul importieren und live ausführen — analog zu `cff_mix` in `mba_trace_deobf.py`.)*

---

## 5. Verifikation (`test_emu_toy_vm_x64.py`)

`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_toy_vm_x64.py -v` → **`Ran 4 tests in 5.165s — OK`**:
1. `test_four_primary_vectors_and_jt_consistency`: Prüft alle 4 Hauptwerte (`0x971dd791`, `0x00f00000`, `0xfff0ffff`, `0xff00ffff`), `main_jt_total_hits == T'_vm`, `callee_saved_ok` und die exakten `vbraddr`-Ereignisse (`0x200001ca3`, VIP `97`/`136`).
2. `test_60_random_and_edge_cases`: `30` `vm_pure_mix`- und `30` `vm_bitwise_func`-Läufe (inkl. `0`, `0xFFFFFFFF`, `flag ∈ {0,1,2,3,42,0xFFFFFFFF}`) bit-exakt gegen die C-Referenzformeln.
3. `test_generated_toy_vm_traces_are_valid`: Validiert alle 4 Trace-Dateien (`<= 500 KB`, `# META_JSON`, relozierte `0x20000xxxx`-VAs, Hex-Längen, `RET_SENTINEL`, `RAX`).
4. `test_cli_suite_json`: End-to-End `--suite --json`.

### Reproduktion
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_toy_vm_x64.py --suite
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_toy_vm_x64.py -v
```
