# x86-64-Emulation von `toy_reg_vm.dll` & Head-to-Head vs. `toy_stack_vm.dll` (`re_lab`)

> [!IMPORTANT]
> Dieser Bericht dokumentiert die **reale x86-64-Interpreter-Emulation** unserer eigenen 8-Register-VM (`re_lab/toy_reg_vm.dll`, `reg_vm_exec` @ **`0x200000000`**, `24 DIR64`, Null-Page unmapped, ohne `trace_hook`, gehoistete Jump-Table `0x200004060`) im direkten Head-to-Head-Vergleich zu `toy_stack_vm.dll` (`18_emulating_toy_vm_x64_dll.md`). Kein VMProtect-Code, kein `pip`-Install, keine `__pycache__`-Reste.

---

## 1. Implementierung (`emu_toy_reg_vm_x64.py`)

`re_lab/emu_toy_reg_vm_x64.py` erbt von `ToyVmX64Emulator` (`emu_toy_vm_x64.py`) — alle Altdateien blieben unverändert. Es ergänzt lediglich **3** fehlende 2-Operand-ALU-Encodings (`0x0B` `or`, `0x23` `and`, `0x2B` `sub r, r/m`) sowie die exakte Erfassung der gehoisteten `.rdata`-Jump-Table **`0x200004060`** (`36` Einträge, `0x00..0x23`, über `movsxd rcx, [r13+rcx*4]`).

---

## 2. x86-64-Head-to-Head: Register-VM vs. Stack-VM

```mermaid
flowchart LR
    subgraph REG["Register-VM (toy_reg_vm.dll)"]
        R1["T=2-3 Ops"] --> R2["T'_reg=7-19 VM-Ops"] --> R3["T'_x64_reg=326-758 Insn (40-47/Op)"]
    end
    subgraph STK["Stack-VM (toy_stack_vm.dll)"]
        S1["T=2-3 Ops"] --> S2["T'_stack=40-53 VM-Ops"] --> S3["T'_x64_stack=2.551-3.436 Insn (63-65/Op)"]
    end
```

| Funktion & Eingabe | `RAX` | `T` | `T'_reg` vs. `T'_stack` | **`T'_x64_reg`** | **`T'_x64_stack`** | **`x64/Op` (Reg vs. Stack)** | **Faktor (Stack / Reg)** | `jt_hits` (`== T'_reg`) | Data R/W Ops (Reg vs. Stack) |
|---|---|---:|---|---:|---:|---|---:|---:|---|
| **`pure_mix(0x12345678)`** | `0x971dd791` | `3` | `19` vs. `53` | **`758`** | `3.436` | **`39,89`** vs. `64,83` | **`4,53×`** (`-77,9 %`) | `19` | `85/37` vs. `646/208` |
| **`bitwise(..., 0)`** (`&`) | `0x00f00000` | `2` | `7` vs. `40` | **`326`** | `2.551` | **`46,57`** vs. `63,77` | **`7,83×`** (`-87,2 %`) | `7` | `41/27` vs. `482/163` |
| **`bitwise(..., 1)`** (`\|`) | `0xfff0ffff` | `2` | `10` vs. `45` | **`431`** | `2.856` | **`43,10`** vs. `63,47` | **`6,63×`** (`-84,9 %`) | `10` | `50/28` vs. `541/177` |
| **`bitwise(..., 2)`** (`^`) | `0xff00ffff` | `2` | `10` vs. `46` | **`437`** | `2.937` | **`43,70`** vs. `63,85` | **`6,72×`** (`-85,1 %`) | `10` | `51/28` vs. `562/181` |

### Warum der x86-64-Vorteil noch größer ist als der reine VM-Op-Vorteil
1. **Weniger VM-Schritte (`2,8×–5,7×`):** Keine `PUSH`/`LOAD_REG`/`STORE_REG`/`POP`-Befehle.
2. **Günstigerer Dispatch pro VM-Schritt (`39,9–46,6` statt `63,5–64,8` x64-Insn/Op):** Fixed-Width-Fetch (`32-Bit-Wort`) ohne `read_le32`-, `vm_opcode_len`-Helper oder sekundäre ALU-Jump-Table.
3. **Dramatisch weniger Speicher-Traffic:** `85/37` statt `646/208` Daten-Reads/Writes bei `pure_mix` (`-86,8 %` Reads, `-82,2 %` Writes!).

---

## 3. Vollständige (unkompaktierte!) `r:`/`i:`-Traces

Weil alle 4 nativen x86-64-Traces deutlich unter `500 KB` liegen, sind sie **vollständig und unkompaktiert** gespeichert (`len(i_lines) == T'_x64_reg`, `len(r_lines) == len(i_lines) + 1`):

| Datei | Größe | `compact` | `i:`-Zeilen | Eindeutige VAs | `reg_jt` Hits (`0x200004060`) |
|---|---:|---|---:|---:|---:|
| [toy_reg_vm_x64_pure_mix.trace](traces/toy_reg_vm_x64_pure_mix.trace) | `199.533 B` | `False` | `758` | `226` | `19` |
| [toy_reg_vm_x64_bitwise_f0.trace](traces/toy_reg_vm_x64_bitwise_f0.trace) | `89.686 B` | `False` | `326` | `179` | `7` |
| [toy_reg_vm_x64_bitwise_f1.trace](traces/toy_reg_vm_x64_bitwise_f1.trace) | `115.890 B` | `False` | `431` | `190` | `10` |
| [toy_reg_vm_x64_bitwise_f2.trace](traces/toy_reg_vm_x64_bitwise_f2.trace) | `117.885 B` | `False` | `437` | `185` | `10` |

### `reg_jt`-Verteilung (`0x200004060`, relozierte Ziele)
- **`reg_vm_pure_mix` (`19` Hits):** `idx 1` `LOAD_IMM` (`5×`, `0x200001524`), `idx 16` `ADD` (`4×`, `0x2000015fd`), `idx 17` `SUB` (`2×`, `0x200001632`), `idx 23` `MUL` (`2×`, `0x20000176d`), `idx 18/19/20/21/22/35` je `1×`.
- **`reg_vm_bitwise_func f0/f1/f2` (`7`/`10`/`10` Hits):** `CMP_EQ` (`idx 32`: `1`/`2`/`2×`, `0x2000017a3`), `JNZ` (`idx 33`: `1`/`2`/`2×`, `0x2000017df`), `RET` (`idx 35`: `1`/`1`/`1×`, `0x200001820`), sowie jeweils nur der ausgeführte Branch (`NOT+OR+SUB` / `NOT+AND+ADD` / `OR+AND+SUB`).

---

## 4. Verifikation (`test_emu_reg_vm_x64.py`)

`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_reg_vm_x64.py -v` → **`Ran 4 tests in 1.338s — OK`**:
1. `test_four_primary_vectors_and_head_to_head_speedup`: Alle 4 Hauptwerte (`0x971dd791`, `0x00f00000`, `0xfff0ffff`, `0xff00ffff`), `reg_jt_total_hits == T'_reg`, `reg_jt_base == 0x200004060`, `T'_x64_reg < T'_x64_stack` (`> 4,0×` überall), `callee_saved_ok=True`.
2. `test_60_random_and_edge_cases`: `30` `reg_vm_pure_mix`- + `30` `reg_vm_bitwise_func`-Läufe bit-exakt.
3. `test_generated_full_traces_are_valid`: Validiert alle `4` vollständigen, unkompaktierten `.trace`-Dateien (`0x20000xxxx`-VAs, Hex-Längen, `RET_SENTINEL`, `RAX`).
4. `test_cli_suite_json`: End-to-End `--suite --json`.

### Reproduktion
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_toy_reg_vm_x64.py --suite
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_reg_vm_x64.py -v
```
