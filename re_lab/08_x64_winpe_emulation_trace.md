# Reine Python-x64-Emulation auf reloziertem Windows-PE64 (`re_lab`)

> [!IMPORTANT]
> Dieser Bericht dokumentiert ausschließlich die **statische/emulierte Ausführung eigener, ungeschützter Windows-DLLs** (`vmp_c_demo_sdk.dll` und `vmp_c_demo.dll`). Es wurden keine VMProtect-eigenen Binaries disassembliert oder emuliert, keine Anti-Debug-Bypasses implementiert und keine Drittpakete (`pip`) installiert.

---

## 1. Architektur & Zusammenspiel mit `win_pe_emu_harness.py`

`re_lab/mini_x64_emu.py` baut direkt auf `re_lab/win_pe_emu_harness.py` (Welle 2, Bericht `05_windows_pe_emulation_blueprint.md`) auf und ersetzt das fehlende optionale `unicorn`-Backend für eine klar abgegrenzte, exakt spezifizierte x86-64-Teilmenge vollständig durch **Python-3-Stdlib**:

```mermaid
flowchart LR
    DLL["Eigene PE32+ DLL (0x180000000)"] --> LDR["win_pe_emu_harness.load_pe64_image(base=0x200000000)"]
    LDR --> MAP["VirtualMemoryMap (R/W/X, 24 DIR64, Null-Page unmapped)"]
    LDR --> IAT["IAT_TRAP (0x7fff00000000, --X)"]
    MAP --> EMU["MiniX64Emulator (MS x64 ABI, Fetch/Decode/Execute)"]
    IAT --> MOCK["Win32MockEnv (laut bei unbekannter API)"]
    EMU --> MOCK
    EMU --> RET["RET_SENTINEL (0x7fff00010000)"]
    EMU --> TRC["hackyboiz-kompatibler r:/i:-Trace"]
```

### Zentrale Designentscheidungen
- **Echte Relokation statt Hardcoded-Basis:** Beide DLLs werden auf `--base 0x200000000` (`delta +0x80000000`) verschoben; `24 DIR64`-Relocations werden real angewandt (`0 ABSOLUTE`). Alle Trace-Adressen sind echte relozierte VAs (`0x200001b4c..`, `0x200001972..`).
- **Strenge `R/W/X`- & Null-Page-Durchsetzung:** Instruktions-Fetches prüfen `PROT_X` auf dem tatsächlichen Code-Region-Fenster (`min(15, region.end - va)`). Reads/Writes prüfen `PROT_R`/`PROT_W`; ungemappte Zugriffe (z. B. `0x1000` oder Schreiben in `.rdata`) werfen `MemoryAccessViolation`.
- **Microsoft x64 ABI & Callee-Saved-Prüfung:** Argumente `RCX, RDX, R8, R9` + Stack `[RSP+0x28+...]`, initiales `RSP = 0x70000fffd8` (`(RSP+8) % 16 == 0`) mit `RET_SENTINEL = 0x7fff00010000`. Vor jedem Aufruf werden die Callee-Saved-Register (`rbx, rbp, rdi, rsi, r12..r15`) mit Sentinels belegt und beim Rücksprung exakt gegen `RSP == rsp_start + 8` geprüft.
- **Lautes Scheitern bei unbekannten Opcodes:** Jedes nicht implementierte Prefix/Opcode-Muster wirft `UnsupportedInstructionError` mit VA und Rohbytes — kein stilles Überspringen.
- **Echter IAT-Trap-Dispatch (`fn07` SDK):** Indirektes `call qword ptr [rip+0x9412]` liest den gepatchten IAT-Slot (`0x20000b258`), erkennt den `--X`-Trap-Thunk in `pe.thunk_map`, übergibt das RIP-relativ aus `.rdata` (`0x200005110`) geladene `"fn07_fold_hwid_and_disk"` an `Win32MockEnv` und springt sauber zum Return-Ziel zurück.

---

## 2. Implementierte x86-64-Befehlsabdeckung

Die Dekodierung unterstützt Legacy-Prefixes `0x66` (16-Bit-Operand-Size / Multi-Byte-NOP) und `0x2E` (CS-Override in GCC-NOPs), vollständiges `REX.W/R/X/B`, ModRM/SIB/Displacement inkl. `[rip+disp32]`, korrekte 32-Bit-Zero-Extension in 64-Bit-GPRs (inkl. `cmovcc` bei nicht erfüllter Bedingung!) sowie `RFLAGS` (`CF, PF, ZF, SF, OF`).

| Gruppe | Opcodes | Mnemonics |
|---|---|---|
| Stack & Steuerung | `50..57`, `58..5F`, `C3`, `EB`, `E9`, `70..7F`, `0F 80..8F`, `FF /2` | `push`, `pop`, `ret`, `jmp`, `jcc` (alle 16), indirektes `call r/m64` (+ IAT-Trap) |
| Datentransfer | `B8..BF`, `89`, `8B`, `8D`, `0F B6`, `0F 40..4F`, `0F 90..9F` | `mov`/`movabs`, `lea`, `movzx r/m8`, `cmovcc` (alle 16), `setcc` (alle 16) |
| ALU & Vergleich | `01`, `08`, `09`, `21`, `25`, `29`, `31`, `33`, `39`, `81`, `83`, `84`, `85` | `add`, `or`, `and`, `sub`, `xor`, `cmp`, `test` |
| Multiplikation & Unär | `69`, `6B`, `0F AF`, `F7 /2,/3,/4` | `imul` (2-/3-Operand), `not`, `neg`, unsigned `mul` (`RDX:RAX` 128-Bit) |
| Shift & Rotate | `C1 /0,/4,/5`, `D1 /4,/5`, `D3 /0,/4,/5` | `rol`, `shl`, `shr` (imm8, 1, `cl`) |
| Padding | `90`, `0F 1F /0` | 1-Byte- & Multi-Byte-`nop` (inkl. `66 2E 0F 1F ...`) |

### Gemessene dynamische Opcode-Häufigkeiten (`--preset --json`)

| Funktion (DLL) | Schritte | Eindeutige Mnemonics | Spitzenreiter / Auffälligkeiten |
|---|---:|---:|---|
| `fn04_mix_disk_params` (`vmp_c_demo_sdk.dll`) | `42` | `14` | `mov` (13), `shr` (7), `xor` (5), `imul` (4), `cmovb` (1), `mul` (1, `% 0xFFFFFFFB`) |
| `fn02_hash_hwid_param` (`vmp_c_demo_sdk.dll`) | `229` | `19` | `mov` (34), `xor` (31), `shl` (28), `imul` (17), `lea` (15), `rol` (14), `jb` (14), `movzx` (14) |
| `fn07_fold_hwid_and_disk` (`vmp_c_demo_sdk.dll`) | `1654` | `23` | `and` (353), `mov` (210), `xor` (200), `jne` (199), `sub` (185), `shr` (184), `neg` (176), `call` (2) |
| `fn07_fold_hwid_and_disk` (`vmp_c_demo.dll`) | `1640` | `22` | Exakt gleiche Kernlogik (`-14` Schritte: kein `call`, kein `sub/add rsp, 0x20`, keine Marker-Stubs) |

---

## 3. Erzeugte `hackyboiz`-kompatible `r:`/`i:`-Traces

| Trace-Datei | Größe | Funktion & Eingabe | Entry → Exit | Schritte | `RAX` | Callee-Saved |
|---|---:|---|---|---:|---|---|
| [win_fn04_x64.trace](traces/win_fn04_x64.trace) | `16.179 B` | `fn04_mix_disk_params(511033999360, 497145589760, 0x12345678)` | `0x200001b4c` → `0x7fff00010000` | `42` | `0xb45b88f5` (`3025897717`) | OK |
| [win_fn02_x64.trace](traces/win_fn02_x64.trace) | `85.600 B` | `fn02_hash_hwid_param(b"TEST-HWID-1234", 14)` (`hwid_ptr=0x8000000000`) | `0x200001972` → `0x7fff00010000` | `229` | `0x45e11f44aba47ae8` (`5035340238174845672`) | OK |

### Format & repräsentativer Auszug (`win_fn04_x64.trace`, Zeilen 1–16 & 84–87)
Jeder Trace beginnt mit `# META_JSON:` (relokations- und ABI-Metadaten). Danach folgen pro ausgeführter Instruktion ein Register-Snapshot `r:` vor dem Schritt und die Instruktionszeile `i:<va> <len> <hex> <insn> [; note]`, abgeschlossen durch einen finalen `r:`-Zustand am `RET_SENTINEL`:

```text
# META_JSON: {"schema":"re_lab.win_x64_emu_trace.v1","dll":"vmp_c_demo_sdk.dll","original_base":"0x180000000","loaded_base":"0x200000000","reloc_delta":"+0x80000000","relocs_applied":24,"function":"fn04_mix_disk_params","entry_va":"0x200001b4c","exit_va":"0x7fff00010000",...,"rax_hex":"0xb45b88f5","steps":42,"callee_saved_ok":true,"null_page_mapped":false,...}
r:rax=0x0 rcx=0x76fc000000 rdx=0x73c02fb000 ... r8=0x12345678 ... rsp=0x70000fffd8 ... rip=0x200001b4c rflags=0x00000202
i:0x200001b4c 3 4889c8 mov rax, rcx
...
i:0x200001b60 4 4c0f42c2 cmovb r8, rdx ; cond=0
...
i:0x200001be0 2 31d0 xor eax, edx
r:rax=0xb45b88f5 rcx=0x123339b8 rdx=0x13e6 ... rsp=0x70000fffd8 ... rip=0x200001be2 rflags=0x00000286
i:0x200001be2 1 c3 ret
r:rax=0xb45b88f5 rcx=0x123339b8 rdx=0x13e6 ... rsp=0x70000fffe0 ... rip=0x7fff00010000 rflags=0x00000286
```

### Bonus-Check: `fn07_fold_hwid_and_disk` mit echtem IAT-Trap
Beide DLLs (`vmp_c_demo_sdk.dll` und `vmp_c_demo.dll`) erzeugen für `hwid="TEST-HWID-1234", total=511033999360` bit-exakt `out_crc = 0xdf902d17` und `out_folded = 0xbcc48b8819f9232f` (`RAX = 0x0`). In der SDK-DLL werden dabei zusätzlich `VMProtectSDK64.dll!VMProtectBeginVirtualization` und `VMProtectSDK64.dll!VMProtectEnd` über `IAT_TRAP` aufgerufen (`marker_events = ["BEGIN:fn07_fold_hwid_and_disk", "END"]`).

---

## 4. Verifikation (`test_x64_emu.py`)

`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_x64_emu.py -v` → **`Ran 6 tests in 3.730s — OK`**:

| Test | Abdeckung | Ergebnis |
|---|---|---|
| `test_fn04_500_random_and_edge_cases` | 500 deterministische 64-Bit-Zufallstupel + 8 Randwerte (`total < free`, `0`, `U64_MASK`, Modulo-Grenze) vs. `sys_ops.c`-Referenz | OK (508/508) |
| `test_fn02_500_random_and_edge_cases` | 500 Zufalls-Puffer (`1..64 B`, beliebige Bytes inkl. `\x00`/`\xff`) + 8 Randpuffer + 3 `NULL`/`len==0`-Guards (`0xdead0000beef`) | OK (511/511) |
| `test_fn07_sdk_iat_trap_and_base_dll` | `NULL`-Fehlerpfade (`0xffffffff`), 4 Testvektoren inkl. `""` & `U64_MASK` auf SDK-DLL (mit IAT-Trap) und Base-DLL (0 API-Calls) | OK (11/11) |
| `test_memory_protection_and_unknown_opcode_fail_loudly` | Low-Address-Read `0x1000`, Write auf `R--`-`.rdata`, Fetch aus `RW-`-`.data` (`MemoryAccessViolation`), `CPUID` `0F A2` (`UnsupportedInstructionError`) | OK |
| `test_generated_trace_files_are_valid` | Prüft `# META_JSON`, relozierte `0x20000xxxx`-Adressen, Hex-Längen, `len(r) == len(i) + 1`, `RET_SENTINEL` und finalen `RAX` | OK |
| `test_cli_json_and_error_exit` | CLI `--preset --json` (`rc=0`, exaktes `RAX`) und unbekannter Export (`rc!=0`) | OK |

### Reproduktion
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/mini_x64_emu.py \
  --dll vmp_c_demo_sdk.dll --base 0x200000000 \
  --func fn04_mix_disk_params --preset \
  --write-trace re_lab/traces/win_fn04_x64.trace

PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/mini_x64_emu.py \
  --dll vmp_c_demo_sdk.dll --base 0x200000000 \
  --func fn02_hash_hwid_param --preset \
  --write-trace re_lab/traces/win_fn02_x64.trace

PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_x64_emu.py -v
```
