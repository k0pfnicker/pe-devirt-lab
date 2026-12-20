# Windows-PE-x64-CFG-Analyse & Dispatcher-Erkennung (`re_lab`)

Dieses Dokument beschreibt den statischen Disassembly- und CFG-Analyzer [pe_disasm_cfg.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/pe_disasm_cfg.py) sowie die gemessenen Kontrollfluss-Metriken unserer **eigenen ungeschützten Windows-x64-DLLs** (`vmp_c_demo_sdk.dll`, `vmp_c_demo.dll`, `re_lab/toy_stack_vm.dll`).

> **Abgrenzung:** Es werden ausschließlich eigene ungeschützte DLLs disassembliert. Es erfolgt kein Disassembly von VMProtect-eigenen Binaries oder geschützten Artefakten.

## 1. Werkzeug: `re_lab/pe_disasm_cfg.py`

Aufruf (nur Python-3-Stdlib + `x86_64-w64-mingw32-objdump`/`-nm`):

```bash
./re_lab/pe_disasm_cfg.py --dll vmp_c_demo_sdk.dll --func fn07_fold_hwid_and_disk [--mermaid] [--json]
```

**Analyse-Pipeline:**
1. **PE32+-IAT- & Symbolauflösung:** Liest ImageBase, Sections und Import Directory rein per `struct`, sodass indirekte Aufrufe wie `call *0x9412(%rip)` (`objdump` zeigt dort oft pauschal `<__IAT_start__>`) exakt auf `__imp_<API>` + DLL-Namen aufgelöst werden. Direkte Aufrufe werden über `x86_64-w64-mingw32-nm -n` (ohne `.text`-Sectionsymbole) bzw. `objdump`-Labels benannt.
2. **RIP-relative Jump-Table-Erkennung:** Erkennt GCC-typische `lea table(%rip), %base; movslq (%base,%idx,4), %off; add %base, %off; jmp *%off`-Muster, liest die signierten 32-Bit-Offsets direkt aus dem PE-Abbild (mit Schranken-Heuristik aus dem vorhergehenden `cmp`) und ergänzt alle im Funktionsbereich liegenden Ziele als Leader und `indirect_jmp`-Kanten.
3. **Basic-Block-Zerlegung (Leader):** Entry, alle direkten/Jump-Table-Sprungziele innerhalb der Funktion sowie jede Instruktion unmittelbar nach `jcc`, `jmp`, `jmp *`, `call`, `ret`, `ud2`/`hlt`/`int3`.
4. **CFG-, Dominator- & Register-Analyse:**
   - Kantentypen: `fallthrough`, `cond_jmp`, `uncond_jmp`, `indirect_jmp` (zzgl. separater Erfassung von `ret_blocks` und externen `tail_jmps`).
   - Zyklomatische Komplexität nach McCabe: $\text{CC} = E - N + 2$ auf eindeutigen gerichteten Block-Kanten (`calls` spalten einen Block um `+1` Knoten und `+1` Kante → `CC` bleibt invariant).
   - Natürliche Schleifen & Back-Edges über iterative Dominatorberechnung ($u \to v$ mit $v \in \mathrm{dom}(u)$).
   - Pro Basic Block normalisierte x64-AT&T-Register-`def`/`use`-Sets (`rax`, `rbx`, ..., `r15`, `rsp`, `xmm*`; `xor %r,%r` / `sub %r,%r` als reine Definition).

## 2. Vollständige Metriken-Tabelle

Gemessen via `./re_lab/pe_disasm_cfg.py --dll <dll> --func <fn> --json` (alle eigenen ungeschützten x64-DLLs; `vmp_c_demo_sdk.dll` wurde mit `-DVMP_TARGET_FN=7` gebaut, daher trägt nur `fn07` die beiden SDK-Marker-Aufrufe):

| DLL | Funktion | Insn (ohne NOP) | Blocks `N` | Edges `E` | `CC` | Loops / Back-Edges | Calls (IAT / VMP) | Indirect / Tables | Aufgelöste Ziele (`calls`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `vmp_c_demo_sdk.dll` | `fn01_fetch_and_store_hwid` | 61 (59) | 12 | 15 | 5 | 1 / 1 | 3 (1 / 0) | 0 / 0 | `read_reg_string_a`, `strlen`, `GetComputerNameA` (`KERNEL32.dll`) |
| `vmp_c_demo_sdk.dll` | `fn02_hash_hwid_param` | 49 (48) | 7 | 9 | 4 | 1 / 1 | 0 (0 / 0) | 0 / 0 | — |
| `vmp_c_demo_sdk.dll` | `fn03_fetch_disk_into_struct` | 61 (61) | 8 | 9 | 3 | 0 / 0 | 2 (2 / 0) | 0 / 0 | `GetDiskFreeSpaceExA`, `GetVolumeInformationA` (`KERNEL32.dll`) |
| `vmp_c_demo_sdk.dll` | `fn04_mix_disk_params` | 42 (42) | 1 | 0 | 1 | 0 / 0 | 0 (0 / 0) | 0 / 0 | — |
| `vmp_c_demo_sdk.dll` | `fn05_derive_hwid_key_inplace` | 54 (54) | 5 | 7 | 4 | 1 / 1 | 0 (0 / 0) | 0 / 0 | — |
| `vmp_c_demo_sdk.dll` | `fn06_fetch_system_score` | 89 (88) | 13 | 16 | 5 | 1 / 1 | 2 (0 / 0) | 0 / 0 | `read_sys_resources_internal`, `log2` |
| `vmp_c_demo_sdk.dll` | `fn07_fold_hwid_and_disk` | 87 (83) | 17 | 23 | 8 | 4 / 4 | 2 (2 / 2) | 0 / 0 | `VMProtectBeginVirtualization`, `VMProtectEnd` (`VMProtectSDK64.dll`) |
| `vmp_c_demo.dll` | `fn07_fold_hwid_and_disk` | 73 (69) | 15 | 21 | 8 | 4 / 4 | 0 (0 / 0) | 0 / 0 | — (Referenz ohne SDK-Marker) |
| `vmp_c_demo_sdk.dll` | `fn08_fetch_and_scramble_hostinfo` | 110 (106) | 20 | 27 | 9 | 1 / 1 | 4 (2 / 0) | 0 / 0 | `GetComputerNameA`, `GetNativeSystemInfo` (`KERNEL32.dll`), `snprintf`, `strlen` |
| `vmp_c_demo_sdk.dll` | `fn09_fetch_cpu_ram_fingerprint` | 56 (56) | 6 | 7 | 3 | 1 / 1 | 1 (0 / 0) | 0 / 0 | `read_sys_resources_internal` |
| `vmp_c_demo_sdk.dll` | `fn10_update_session_state` | 155 (113) | 15 | 19 | 6 | 2 / 2 | 0 (0 / 0) | 0 / 0 | — (42 Alignment-NOPs) |
| `toy_stack_vm.dll` | `vm_exec` | 521 (521) | 123 | 200 | **79** | **3 / 3** | 6 (0 / 0) | **2 / 2** | `read_le32` (×4), `vm_opcode_len`, `*%r14` (Trace-Hook) |
| `toy_stack_vm.dll` | `vm_pure_mix` | 22 (22) | 2 | 1 | 1 | 0 / 0 | 1 (0 / 0) | 0 / 0 | `vm_exec` |
| `toy_stack_vm.dll` | `vm_bitwise_func` | 24 (24) | 2 | 1 | 1 | 0 / 0 | 1 (0 / 0) | 0 / 0 | `vm_exec` |

*Hinweis zu `fn07` (`Loops = 4`):* Beide CRC32-Abschnitte (`hwid`-String und 8-Byte-`total_bytes`) bestehen aus je einer verschachtelten äußeren Byte-Schleife und einer inneren 8-Bit-Schleife — daher exakt `4` natürliche Schleifen mit `4` Back-Edges.

*Hinweis zu Def/Use:* Für das einblockige `fn04_mix_disk_params` liefert der Analyzer exakt `def=['r8','r9','rax','rcx','rdx']`, `use=['r8','r9','rax','rcx','rdx','rsp']` — deckungsgleich mit den Microsoft-x64-ABI-Parametern (`rcx`, `rdx`, `r8`), `mul` (`rax`/`rdx`), Rückgabewert `rax` und `ret` (`rsp`).

## 3. Vergleich: `fn07_fold_hwid_and_disk` mit vs. ohne SDK-Marker

| Kennzahl | `vmp_c_demo.dll` (ohne Marker) | `vmp_c_demo_sdk.dll` (mit Marker) | Differenz & Ursache |
| :--- | :---: | :---: | :--- |
| Instruktionen (ohne NOP) | 73 (69) | 87 (83) | `+14` (Leaf-Optimierung entfällt durch SDK-Calls) |
| Basic Blocks `N` | 15 | 17 | `+2` (je 1 Split nach `Begin`- und `End`-Call) |
| Kanten `E` | 21 | 23 | `+2` (`fallthrough` hinter den Marker-Calls) |
| Zyklomatische Komplexität `CC` | **8** | **8** | `0` (Calls ändern `E - N + 2` nicht) |
| Schleifen / Back-Edges | 4 / 4 | 4 / 4 | identische 2×2-CRC32-Schleifenstruktur |
| Prolog (`B0`) / Epilog | 10i / 3i (`ret`) | 17i / 7i (`ret`) | `+7i` Prolog (Frame + Callee-Saved), `+4i` Epilog (`pop`) |
| Marker-Aufrufe | 0 | 2 | `VMProtectBeginVirtualization` (`B2`), `VMProtectEnd` (`B12`) |

In der geschützten Variante würde exakt der Bereich zwischen `B2` und `B12` (die beiden verschachtelten CRC32-Schleifen `B5–B7` und `B9–B11`) in Virtualisierung verlagert — `B0`/`B1`/`B16` (NULL-Checks) und der Epilog `B14` bleiben außerhalb.

## 4. Mermaid-CFGs

### 4.1 `fn04_mix_disk_params` (`vmp_c_demo_sdk.dll`) — branchless Baseline

```mermaid
flowchart TD
    B0["B0 0x180001b4c [ENTRY,RET] (42i) ret"]
```

Ein einzelner Basic Block (`CC = 1`, `0` Loops, `0` Calls): idealer Kandidat für direktes statisches Lifting ohne Multi-Branch-CFG-Merge.

### 4.2 `fn07_fold_hwid_and_disk` — mit SDK-Markern vs. ohne Marker

```mermaid
flowchart TD
    B0["B0 0x180001e01 [ENTRY] (17i) jne 180001f30"]
    B1["B1 0x180001e30 (2i) je 180001f30"]
    B2["B2 0x180001e39 (2i) call VMProtectBeginVirtualization"]
    B3["B3 0x180001e46 (3i) je 180001f26"]
    B4["B4 0x180001e53 (2i) mov $0xffffffff,%eax"]
    B5["B5 0x180001e5d [LOOP] (6i) nopw"]
    B6["B6 0x180001e80 [LOOP] (8i) jne 180001e80"]
    B7["B7 0x180001e95 (4i) jne 180001e5d"]
    B8["B8 0x180001ea2 (2i) mov $0x8,%r8d"]
    B9["B9 0x180001eab [LOOP] (5i) nopw"]
    B10["B10 0x180001ec0 [LOOP] (8i) jne 180001ec0"]
    B11["B11 0x180001ed5 (2i) jne 180001eab"]
    B12["B12 0x180001edb (14i) call VMProtectEnd"]
    B13["B13 0x180001f16 (1i) mov $0x0,%eax"]
    B14["B14 0x180001f1b [RET] (7i) ret"]
    B15["B15 0x180001f26 (2i) jmp 180001ea2"]
    B16["B16 0x180001f30 (2i) jmp 180001f1b"]
    B0 -->|jcc| B16
    B0 --> B1
    B1 -->|jcc| B16
    B1 --> B2
    B2 --> B3
    B3 -->|jcc| B15
    B3 --> B4
    B4 --> B5
    B5 --> B6
    B6 ==>|back| B6
    B6 --> B7
    B7 ==>|back| B5
    B7 --> B8
    B8 --> B9
    B9 --> B10
    B10 ==>|back| B10
    B10 --> B11
    B11 ==>|back| B9
    B11 --> B12
    B12 --> B13
    B13 --> B14
    B15 -->|jmp| B8
    B16 -->|jmp| B14
```

*Ohne Marker (`vmp_c_demo.dll`)* ist der Graph bis auf das Fehlen von `B2` und den nicht gesplitteten Block `B12`/`B13` isomorph (`15` Blöcke, `21` Kanten, `CC = 8`, Loops an `B4`/`B5` und `B8`/`B9`).

### 4.3 `vm_exec` (`re_lab/toy_stack_vm.dll`) — Dispatcher-Schleife & Jump-Table-Fan-out

Der vollständige CFG umfasst `123` Basic Blocks und `200` Kanten (`CC = 79`). Die kompakte Strukturansicht bündelt alle aufgelösten Handler-Pfade um die **drei natürlichen Schleifen** (`B6`, `B18`, `B61`) und die **zwei RIP-relativen Jump-Tables** (`B77`, `B51`):

```mermaid
flowchart TD
    B0["B0 0x1800015ca [ENTRY] NULL/argc checks"]
    B6["B6 0x180001642 [LOOP] memset(stack, 0)"]
    B61["B61 0x180001a63 [LOOP] Fetch: vip check + vm_opcode_len"]
    B18["B18 0x1800017a2 [LOOP] Trace-Event byte copy (if cb!=NULL)"]
    B77["B77 0x180001b6e jmp *%rax (tbl 0x1800041b4: 36 -> 14)"]
    B9["B9 0x1800016b0 VM_ERR_BAD_OPCODE (17 Slots)"]
    HSTACK["B20/B27/B32/B36/B41/B45/B106 Stack, Reg, NOP"]
    B85["B85 0x180001bc9 OP_NOT (0x15)"]
    B49["B49 0x1800019ad Binary ALU Dispatch (7 Slots)"]
    B51["B51 0x1800019d4 jmp *%rax (tbl 0x180004194: 8 -> 8)"]
    HALU["B52, B78..B84 ADD/SUB/XOR/AND/OR/ROTL32/MUL/default"]
    HCF["B88/B94/B98 OP_CMP, OP_JZ, OP_JMP (read_le32)"]
    B102["B102 0x180001d24 OP_RET (0x23)"]
    B60["B60 0x180001a52 step++ / cmp 0x1000"]
    B10["B10 0x1800016b5 [RET] Epilog / return"]

    B0 --> B6
    B6 ==>|back| B6
    B6 --> B61
    B61 --> B18
    B18 ==>|back| B18
    B18 --> B77
    B61 --> B77
    B77 -.->|tbl 17| B9
    B77 -.->|tbl 7| HSTACK
    B77 -.->|tbl 1| B85
    B77 -.->|tbl 7| B49
    B77 -.->|tbl 3| HCF
    B77 -.->|tbl 1| B102
    B49 --> B51
    B51 -.->|tbl 8| HALU
    HSTACK --> B60
    B85 --> B60
    HALU --> B60
    HCF --> B60
    B60 ==>|back| B61
    B9 --> B10
    B102 --> B10
```

## 5. Jump-Table-Zuordnung & Deobfuskations-Einordnung

Beide von `pe_disasm_cfg.py` automatisch extrahierten Switch-Tabellen in `vm_exec`:

| Tabelle (`.rdata` VA) | Indirekter Sprung | Index-Reg | Slots → Eindeutige Ziele | Handler-Zuordnung |
| :--- | :--- | :---: | :---: | :--- |
| `0x1800041b4` | `0x180001b80` (`B77`) | `rax` (`0x00..0x23`) | `36 → 14` | `B9` (`0x00, 0x08..0x0F, 0x18..0x1F`: Bad-Op), `B20` (`PUSH`), `B27` (`LOAD_ARG`), `B32` (`LOAD_REG`), `B36` (`STORE_REG`), `B41` (`DUP`), `B45` (`POP`), `B106` (`NOP`), `B49` (`0x10..0x14, 0x16..0x17`: Binop-ALU), `B85` (`NOT`), `B88` (`CMP`), `B94` (`JZ`), `B98` (`JMP`), `B102` (`RET`) |
| `0x180004194` | `0x1800019e6` (`B51`) | `rdi` (`op - 0x10`) | `8 → 8` | `B52` (`ADD`), `B78` (`SUB`), `B79` (`XOR`), `B80` (`AND`), `B81` (`OR`), `B84` (`0x15`, unerreichbarer `default`-Zweig), `B82` (`ROTL32`), `B83` (`MUL`) |

**Warum das für statisches Deobfuskieren sofort trennt:**
- Gewöhnliche Geschäftslogik (`fn01..fn10`) besitzt **`CC = 1..9`**, **`0` indirekte Sprünge** und kompakte Schleifenkörper (`1..3` Blöcke).
- Selbst eine kompakte C-Stack-VM (`vm_exec`) springt sofort auf **`CC = 79`**, **`2` indirekte Jump-Tables** und eine zentrale Interpreter-Schleife (`B61 ← B60`) mit **`107` Blöcken** im Schleifenkörper, während die exportierten Wrapper (`vm_pure_mix`, `vm_bitwise_func`) winzige 2-Block-Stubs (`CC = 1`, `call vm_exec`) bleiben.
- Genau diese Struktur erklärt, warum Black-Box-Dynamic-Tracing (`re_lab/traces/*.trace`) plus symbolische Reduktion (`mini_lifter.py`) den Dispatcher-Ballast direkt eliminiert, statt den 123-Block-Interpreter statisch für jede Eingabe neu zu durchdringen.
