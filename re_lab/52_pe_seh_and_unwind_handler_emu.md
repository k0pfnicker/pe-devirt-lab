# 52 – Windows-PE64 SEH (`UNW_FLAG_EHANDLER`), `RtlVirtualUnwind`-Stack-Walker und Live-Fault-Recovery

Dieser Bericht dokumentiert **Wave 18 (`re-pe-seh-unwind-emu`)** des RE-Labors: eine vollständig eigene, harmlose Windows-PE32+-DLL ([`toy_eh_demo.c`](toy_eh_demo.c) / [`toy_eh_demo.dll`](toy_eh_demo.dll)) mit echten über MinGW-w64 GAS `.seh_*`-Direktiven erzeugten `.pdata`- und `.xdata`-Tabellen. Drei geschachtelte Frames (`eh_outer → eh_mid → eh_inner`) testen sowohl den Normalpfad als auch zwei echte Hardware-/Speicher-Faults (`EXCEPTION_ACCESS_VIOLATION` und `EXCEPTION_INT_DIVIDE_BY_ZERO`) sowie einen unbehandelten Negativfall (`UNHANDLED_EXCEPTION`). Der Walker [`emu_unwind_walker.py`](emu_unwind_walker.py) führt `RtlLookupFunctionEntry` und `RtlVirtualUnwind` strikt aus den binären `.xdata`-`UNWIND_CODE`s aus, allokiert `EXCEPTION_RECORD`, `CONTEXT` und `DISPATCHER_CONTEXT` im Emulator-Heap und ruft den relozierten `eh_custom_handler` **live auf x86-64** auf ([`traces/seh_unwind_trace.json`](traces/seh_unwind_trace.json), `6328` Bytes).

> **Abgrenzung:** Rein eigene harmlose C11-/Inline-ASM-DLL. Kein VMProtect-Disassembly, keine Anti-Debug-/Bypass-Tricks, keine offensiven APIs, keine Drittpakete (`pip`/`pacman`).

---

## 1. Artefakt- und PE32+-Übersicht

| Eigenschaft | Wert |
|---|---|
| Quellcode | [`toy_eh_demo.c`](toy_eh_demo.c) |
| Binary | [`toy_eh_demo.dll`](toy_eh_demo.dll) (`103431` Bytes) |
| Format / Architektur | `PE32+` / `x86_64` |
| `ImageBase` / `SizeOfImage` | `0x180000000` / `0x22000` |
| Emulierte Basis | `0x200000000` (`relocs_applied = 24`, `null_page_mapped = false`) |
| PE-`CheckSum` | `0x1ae4f` (`checksum_valid = true`) |
| `SHA-256` | `2a98bdd741479d7f50e9a3f95033f5ac9a3a98acd0de3d2f4114864be5cb5924` |
| Exporte (4/4 benannt) | `eh_inner` (`0x1450`), `eh_mid` (`0x1490`), `eh_outer` (`0x14c0`), `eh_unhandled_entry` (`0x1500`) |
| `.pdata`-Einträge / Parse-Fehler | `41` / `0` (geprüft via [`pe_exception_pdata_analyzer.py`](pe_exception_pdata_analyzer.py)) |
| Funktionen mit `UNW_FLAG_EHANDLER` | `1` (`eh_outer` → `eh_custom_handler @ 0x1517`) |

---

## 2. Echte `.pdata`- und `.xdata`-Hex-Einträge

| `RF` | Symbol | `[Begin, End)` | `UnwindData` | `Flags` | `Prolog` / `Codes` | `.xdata`-Hexbytes | Handler / Payload |
|---:|---|---|---|---|---|---|---|
| `[7]` | `eh_inner` | `[0x1450, 0x148e)` | `0x7040` | `0x0` | `8` / `4` | `01080400083204c002500130` | — (`NHANDLER`) |
| `[8]` | `eh_mid` | `[0x1490, 0x14b2)` | `0x704c` | `0x0` | `7` / `3` | `01070300074203d001300000` | — (`NHANDLER`) |
| **`[9]`** | **`eh_outer`** | **`[0x14c0, 0x14f4)`** | **`0x7058`** | **`0x1`** | `8` / `4` | `09080400083204c002500130` **`17150000`** `0100485ee4140000` | `eh_rva = 0x1517`, `magic = 0x5e480001`, `lp_rva = 0x14e4` |
| `[10]` | `eh_unhandled_entry` | `[0x1500, 0x1517)` | `0x7070` | `0x0` | `5` / `2` | `0105020005320130` | — (`NHANDLER`) |
| `[11]` | `eh_custom_handler` | `[0x1517, 0x1585)` | `0x7078` | `0x0` | `0` / `0` | `01000000` | — (Leaf-Routine) |

### Dekodierte `UNWIND_CODE`s & `winnt.h`-Offsets

- **`eh_outer` (`0x09` = `Version=1 | UNW_FLAG_EHANDLER<<3`):** `UWOP_ALLOC_SMALL(0x20)` (`08 32`), `UWOP_PUSH_NONVOL(r12)` (`04 c0`), `UWOP_PUSH_NONVOL(rbp)` (`02 50`), `UWOP_PUSH_NONVOL(rbx)` (`01 30`). Direkt dahinter folgen der 4-Byte-Handler-RVA (`17 15 00 00` = `0x1517`) und die 8-Byte-`.seh_handlerdata`-Payload (`magic = 0x5e480001`, `landing_pad_rva = 0x14e4`).
- **Exakte MS-x64-ABI-Offsets (im kompilierten `eh_custom_handler` bestätigt):**
  - `EXCEPTION_RECORD`: `ExceptionCode` @ `+0x00`, `ExceptionAddress` @ `+0x10`
  - `CONTEXT`: `Rax` @ `+0x78`, `Rbx` @ `+0x90`, `Rsp` @ `+0x98`, `Rbp` @ `+0xa0`, `R12` @ `+0xd8`, `Rip` @ `+0xf8`
  - `DISPATCHER_CONTEXT`: `ImageBase` @ `+0x08`, `EstablisherFrame` @ `+0x18`, `ContextRecord` @ `+0x28`, `LanguageHandler` @ `+0x30`, **`HandlerData` @ `+0x38`**

---

## 3. Mehrstufiger Unwind-Ablauf & Live-Handler-Aufruf

```mermaid
flowchart LR
    F["Fault in eh_inner<br/>0x200001479 (AV) / 0x200001483 (DIV0)"] --> U0["RtlVirtualUnwind eh_inner<br/>restore r12=0xcccc3333, rbp=0xbbbb2222, rbx=0x1111aaaa"]
    U0 --> U1["RtlVirtualUnwind eh_mid<br/>restore r13=caller, rbx=0xaaaa1111"]
    U1 --> U2["eh_outer: UNW_FLAG_EHANDLER (0x1)<br/>live: rbx=0xaaaa1111, rbp=0xbbbb2222, r12=0xcccc3333"]
    U2 --> H["Live Call: eh_custom_handler @ 0x200001517<br/>CONTEXT.Rip = 0x2000014e4<br/>CONTEXT.Rax = 0xec000005 / 0xec000094"]
    H --> R["Resume @ 0x2000014e4 (.Leh_outer_recover)<br/>eax ^= ebx ^ ebp ^ r12d<br/>=> 0x31dd0005 / 0x31dd0094"]
```

**Mathematischer Restaurationsbeweis:** `eh_mid` und `eh_inner` überschreiben gezielt `rbx` (`0x1111aaaa` bzw. `0xdead1111`), `rbp` (`0xdead2222`) und `r12` (`0xdead3333`). Nach dem Recovery-Sprung nach `0x2000014e4` verknüpft `eh_outer` die wiederhergestellten Register mit `CONTEXT.Rax`:

- `0xaaaa1111 ^ 0xbbbb2222 ^ 0xcccc3333 = 0xdddd0000`
- AV: `0xec000005 ^ 0xdddd0000 =` **`0x31dd0005`**
- Div0: `0xec000094 ^ 0xdddd0000 =` **`0x31dd0094`**

Wäre auch nur ein einzelnes Register falsch vom Stack zurückgelesen worden, stimmte das Ergebnis nicht.

---

## 4. Verifizierte Szenarien ([`traces/seh_unwind_trace.json`](traces/seh_unwind_trace.json))

| Szenario | Status | Exception (`Fault-RVA`) | Frames | `resumed_rip` | Ergebnis | x64-Schritte | `callee_saved_ok` |
|---|---|---|---:|---|---|---:|---|
| `normal` (`mode=0`, `0x42`) | `RETURNED_NORMAL` | — | `0` | — | `0x00000159` (`0x42+7+0x10+0x100`) | `44` | `true` |
| `fault_access_violation` (`mode=1`) | **`RECOVERED_BY_SEH`** | `0xc0000005` (`0x1479`) | `3` (`SKIP`, `SKIP`, `EHANDLER`) | `0x2000014e4` | **`0x31dd0005`** | `62` (`30` im Handler) | `true` |
| `fault_div_by_zero` (`mode=2`) | **`RECOVERED_BY_SEH`** | `0xc0000094` (`0x1483`) | `3` (`SKIP`, `SKIP`, `EHANDLER`) | `0x2000014e4` | **`0x31dd0094`** | `68` (`32` im Handler) | `true` |
| `unhandled_negative` (`eh_unhandled_entry`) | **`UNHANDLED_EXCEPTION`** | `0xc0000005` (`0x1479`) | `2` (`SKIP`, `SKIP`) | — | `0x00000000` | `15` | `N/A` (Abort) |

### Ergänzte x86-64-Opcodes in `SehX64Emulator`

Aufbauend read-only auf [`win_pe_emu_harness.py`](win_pe_emu_harness.py), [`mini_x64_emu.py`](mini_x64_emu.py) und [`pe_exception_pdata_analyzer.py`](pe_exception_pdata_analyzer.py): `0xE8` (`call rel32`), `0x05` (`add eax, imm32`), `0x3D` (`cmp eax, imm32`), `0x03` (`add r, r/m`) und `F7 /6` (`div r/m32` mit `ZeroDivisionError → 0xc0000094`).

---

## 5. Verifikation & Reproduktion

Die Unit-Test-Suite [`test_unwind_walker.py`](test_unwind_walker.py) prüft **4/4 Tests (`0.268s`)**:

- `test_pe_metadata_and_real_ehandler_xdata`: `PE32+`/`x86_64`, gültige `CheckSum` (`0x1ae4f`), 4/4 Exporte, echtes `UNW_FLAG_EHANDLER` (`0x1`) an `eh_outer` (`0x14c0`, `eh_rva=0x1517`, `handler_data_rva=0x7068`) vs. `0x0` an `eh_inner`/`eh_mid`/`eh_unhandled_entry`.
- `test_normal_and_both_fault_recoveries`: Normalpfad (`0x159`), beide Fault-Recoveries (`0x31dd0005`, `0x31dd0094`), exakte Non-Volatile-Restauration über alle 3 Frames, `callee_saved_ok == True`.
- `test_unhandled_exception_negative`: `eh_unhandled_entry` überspringt 2 `NHANDLER`-Frames und liefert sauber `UNHANDLED_EXCEPTION` ohne Handler.
- `test_saved_json_and_cli`: Gleichheit von [`traces/seh_unwind_trace.json`](traces/seh_unwind_trace.json) mit dem Live-Lauf plus CLI-Test `emu_unwind_walker.py --json`.

```bash
x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 -shared -static-libgcc \
  -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 \
  re_lab/toy_eh_demo.c -o re_lab/toy_eh_demo.dll
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_unwind_walker.py \
  --write-json re_lab/traces/seh_unwind_trace.json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unwind_walker.py -v
```
