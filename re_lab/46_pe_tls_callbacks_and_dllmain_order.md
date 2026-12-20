# 46 – PE64-TLS-Callbacks vor `DllMain`: Aufbau, `DIR64`-Relocations und Loader-Reihenfolge

Dieser Bericht dokumentiert **Wave 16 (`re-tls-loader`)** des RE-Labors: eine vollständig eigene, harmlose Windows-PE32+-DLL ([`toy_tls_demo.c`](toy_tls_demo.c) / [`toy_tls_demo.dll`](toy_tls_demo.dll)) mit zwei eigenen TLS-Callbacks (`tls_cb_stage1` in `.CRT$XLB`, `tls_cb_stage2` in `.CRT$XLC`) und einer nativen `_Thread_local`-Variable (`g_tls_val` in `.tls`, adressiert über `gs:[0x58]`). Der Loader-Emulator [`emu_tls_loader.py`](emu_tls_loader.py) reloziert die DLL auf `0x200000000` (26 `DIR64`-Relocations, Null-Page unmapped), parst `IMAGE_TLS_DIRECTORY64` samt `AddressOfCallBacks`-Array, trennt **eigene** von **MinGW-CRT-eigenen** Callbacks und führt die exakte Windows-Loader-Startreihenfolge aus ([`traces/tls_init_timeline.json`](traces/tls_init_timeline.json), `4945` Bytes).

> **Abgrenzung:** 100 % eigene harmlose Demo-DLL. Kein VMProtect-Disassembly, keine Anti-Debug-/AV-Evasion-Tricks, keine offensiven APIs, keine Drittpakete (`pip`/`pacman`).

---

## 1. Artefakt- und PE32+-Übersicht

| Eigenschaft | Wert |
|---|---|
| Quellcode | [`toy_tls_demo.c`](toy_tls_demo.c) |
| Binary | [`toy_tls_demo.dll`](toy_tls_demo.dll) (`103791` Bytes) |
| Format / Architektur | `PE32+` / `x86_64` |
| `ImageBase` / `SizeOfImage` | `0x180000000` / `0x22000` |
| Emulierte Basis | `0x200000000` (`relocs_applied = 26`, `null_page_mapped = false`) |
| PE-`CheckSum` | `0x29499` (`checksum_valid = true`) |
| `SHA-256` | `19ccac3ee724a7ef16f4c5f2d8ba68a5056a0cd97a40b130ff83a43b24dd85cd` |
| EntryPoint-RVA | `0x11f0` (`DllMainCRTStartup`; `DllMain` liegt bei `0x14fc`) |
| Exporte (2/2 benannt) | `tls_get_count` (`0x154d`), `tls_get_log` (`0x1554`) |
| Importe | 6 DLLs, 27 Funktionen |
| Synthetischer `gs:[0x58]`-Slot | `0x7fff00300000` (`Slot[0] → 0x7fff00300100`, 16-Byte-`.tls`-Kopie) |

---

## 2. `IMAGE_TLS_DIRECTORY64` und `DIR64`-Relocations

`DataDirectory[9]` zeigt auf RVA `0x4080` (`40` Bytes, Symbol `_tls_used`). **8 der 26 `DIR64`-Relocations** der DLL patchen direkt die TLS-Struktur und das zugehörige Callback-Pointer-Array:

| Feld / Eintrag | RVA (`.reloc`) | Wert auf Platte (`0x180000000`) | Reloziert (`0x200000000`) |
|---|---|---|---|
| `StartAddressOfRawData` | `0x4080` | `0x18000b000` | `0x20000b000` |
| `EndAddressOfRawData` | `0x4088` | `0x18000b010` (`16` B) | `0x20000b010` |
| `AddressOfIndex` | `0x4090` | `0x1800080cc` (`_tls_index`) | `0x2000080cc` |
| `AddressOfCallBacks` | `0x4098` | `0x1800045f0` | `0x2000045f0` |
| `SizeOfZeroFill` / `Characteristics` | — | `0` / `0x0` | `0` / `0x0` |
| `Callback[0]` (`.CRT$XLB`) | `0x45f0` | `0x180001479` (`tls_cb_stage1`) | **`0x200001479`** |
| `Callback[1]` (`.CRT$XLC`) | `0x45f8` | `0x1800014ba` (`tls_cb_stage2`) | **`0x2000014ba`** |
| `Callback[2]` (MinGW CRT) | `0x4600` | `0x1800016d0` (`__dyn_tls_init`) | **`0x2000016d0`** |
| `Callback[3]` (MinGW CRT) | `0x4608` | `0x1800016b0` (`__dyn_tls_dtor`) | **`0x2000016b0`** |
| `Callback[4]` (Terminator) | — | `0x0` | `0x0` |

> **Relocation-Korrektheit:** Ohne Anwendung der `DIR64`-Einträge an `0x4080..0x4098` und `0x45f0..0x4608` würden sowohl `AddressOfCallBacks` als auch jeder Callback-Zeiger noch auf die nicht gemappte Wunschbasis `0x180000000` zeigen.

---

## 3. Ausgeführte Loader-Startreihenfolge & `.bss`-Mutationen

```mermaid
flowchart LR
    CB0["Callback[0]: tls_cb_stage1<br/>(custom, .CRT$XLB)<br/>log='1', tls_val=0x10"] --> CB1["Callback[1]: tls_cb_stage2<br/>(custom, .CRT$XLC)<br/>log='12', tls_val=0x32"]
    CB1 --> CB2["Callback[2]: __dyn_tls_init<br/>(mingw_crt)<br/>InitializeCriticalSection"]
    CB2 --> CB3["Callback[3]: __dyn_tls_dtor<br/>(mingw_crt)<br/>No-op bei ATTACH"]
    CB3 --> DM["DllMain(DLL_PROCESS_ATTACH)<br/>(custom)<br/>log='12M', dm_flag=1, tls_val=0x37"]
    DM --> EXP["tls_get_count() = 3<br/>tls_get_log() = '12M'"]
```

Ergebnisse direkt aus [`traces/tls_init_timeline.json`](traces/tls_init_timeline.json) (`callee_saved_ok = true`, insgesamt **`164`** x86-64-Schritte inkl. `tls_get_count`/`tls_get_log`):

| Stage | Herkunft | Symbol | VA (`0x200000000`) | x64-Schritte | `.bss` mutiert (RVAs) | `g_tls_log` | `g_tls_count` | `tls_val` (`gs:[0x58]`) | `g_dllmain_flag` |
|---|---|---|---|---:|---|---|---:|---|---:|
| `tls_callback_0` | `custom` | `tls_cb_stage1` | `0x200001479` | `24` | `3` B (`0x8080`, `0x8088`, `0x8090`) | `'1'` | `1` | `0x10` | `0` |
| `tls_callback_1` | `custom` | `tls_cb_stage2` | `0x2000014ba` | `26` | `3` B (`0x8080`, `0x8088`, `0x8091`) | `'12'` | `2` | `0x32` | `0` |
| `tls_callback_2` | `mingw_crt` | `__dyn_tls_init` | `0x2000016d0` | `30` | `1` B (`0x8108`) + `InitializeCriticalSection` | `'12'` | `2` | `0x32` | `0` |
| `tls_callback_3` | `mingw_crt` | `__dyn_tls_dtor` | `0x2000016b0` | `5` | `0` B (nur `DETACH`) | `'12'` | `2` | `0x32` | `0` |
| `dllmain` | `custom` | `DllMain` | `0x2000014fc` | `28` | `4` B (`0x8080`, `0x8084`, `0x8088`, `0x8092`) | `'12M'` | `3` | `0x37` | `1` |

### Eigene vs. MinGW-CRT-Callbacks

- **Eigene Callbacks (`custom = 2`)** wurden in `.CRT$XLB` und `.CRT$XLC` platziert, werden **vor** den CRT-Einträgen aufgerufen, nutzen die native PE64-`.tls`-Variable über `mov rdx, QWORD PTR gs:0x58` und verändern die globalen Nutzdaten `g_tls_val_snapshot` (`0x8080`), `g_tls_count` (`0x8088`) sowie `g_tls_log` (`0x8090..0x8092`).
- **MinGW-CRT-Callbacks (`mingw_crt = 2`)** folgen automatisch im selben `AddressOfCallBacks`-Array: `__dyn_tls_init` ruft `KERNEL32.dll!InitializeCriticalSection` auf und setzt ein internes CRT-Flag (`0x8108`); `__dyn_tls_dtor` kehrt bei `DLL_PROCESS_ATTACH` sofort ohne Seiteneffekte zurück.
- **Konsequenz für Loader-Emulation & Analyse:** Wer eine PE64-DLL nur ab `AddressOfEntryPoint` oder `DllMain` emuliert, verpasst sämtliche Vorinitialisierungen in `AddressOfCallBacks` – im Demo-Artefakt würden `tls_get_log()` nur `'M'` statt `'12M'` und `g_tls_val` nur `0x05` statt `0x37` ergeben.

### Ergänzte x86-64-Opcodes in `TlsLoaderEmulator`

Aufbauend auf [`win_pe_emu_harness.py`](win_pe_emu_harness.py) und [`mini_x64_emu.py`](mini_x64_emu.py) (beide read-only importiert) ergänzt [`emu_tls_loader.py`](emu_tls_loader.py) lediglich:
- `65 48 8b <modrm> 25 58 00 00 00` (`mov reg64, QWORD PTR gs:0x58`) für nativen Win64-TLS-Zugriff,
- `E8 rel32` (`call rel32`), `88 /r` (`mov r/m8, r8`), `C6 /0` (`mov r/m8, imm8`) und `C7 /0` (`mov r/m32/64, imm32`).

---

## 4. Verifikation & Reproduktion

Die Unit-Test-Suite [`test_tls_loader.py`](test_tls_loader.py) verifiziert **3/3 Tests (`0.334s`)**:

- `test_pe_metadata_and_exports`: `PE32+`/`x86_64`, `ImageBase=0x180000000`, gültige `CheckSum` (`0x29499`), 2/2 Exporte (`tls_get_count`, `tls_get_log`).
- `test_callbacks_registered_and_order_12m`: `relocs_applied == 26`, `null_page_mapped == False`, exakte Trennung `2 custom` (`tls_cb_stage1`, `tls_cb_stage2`) vs. `2 mingw_crt` (`__dyn_tls_init`, `__dyn_tls_dtor`), schrittweiser Nachweis `'1' → '12' → '12' → '12' → '12M'`, `tls_val` `0x10 → 0x32 → 0x37`, `g_dllmain_flag` `0 → 1`, `callee_saved_ok == True`.
- `test_saved_json_and_cli`: Identität von [`traces/tls_init_timeline.json`](traces/tls_init_timeline.json) mit dem Live-Lauf plus CLI-Test `emu_tls_loader.py --json`.

```bash
x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 -shared -static-libgcc \
  -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 \
  re_lab/toy_tls_demo.c -o re_lab/toy_tls_demo.dll
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_tls_loader.py \
  --write-json re_lab/traces/tls_init_timeline.json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_tls_loader.py -v
```
