# Emulation *impure* Win32-API-Funktionen (`fn01 → fn03 → fn08 → fn10`) (`re_lab`)

> [!IMPORTANT]
> Dieser Bericht dokumentiert die vollständige sequenzielle x86-64-Emulation der **zustandsbehafteten und API-abhängigen** Funktionen (`fn01`, `fn03`, `fn08`, `fn10`) unserer eigenen, ungeschützten `vmp_c_demo_sdk.dll` (`--base 0x200000000`, `24 DIR64`, Null-Page unmapped). Keine Änderungen an bestehenden Dateien, kein VMProtect-Disassembly, keine Anti-Debug-/TitanHide-Bypasses, kein `pip`-Install.

---

## 1. Architektur & entdeckter Win64-ABI-Bugfix

`re_lab/emu_win32_impure.py` erweitert `MiniX64Emulator` und `Win32MockEnv` **per Vererbung** (`ImpureWin32Emulator`, `LoggingWin32MockEnv`), ohne `mini_x64_emu.py` oder `win_pe_emu_harness.py` zu modifizieren:

```mermaid
sequenceDiagram
    participant Test as "Driver (shared PE64 @ 0x200000000)"
    participant BSS as ".bss (0x200009080 / 0x200009100)"
    participant Mock as "IAT_TRAP + LoggingWin32MockEnv"
    Test->>Mock: fn01() -> RegOpenKeyExA / RegQueryValueExA / RegCloseKey / strlen
    Mock-->>BSS: schreibt g_cached_hwid_raw & g_cached_hwid_hash
    Test->>Mock: fn03(&disk) -> GetDiskFreeSpaceExA / GetVolumeInformationA
    Test->>Mock: fn08(buf, 64) -> GetComputerNameA / GetNativeSystemInfo / vsprintf / strlen
    Test->>BSS: fn10(&state, 4) liest g_cached_hwid_hash
```

### Ergänzte x86-64-Befehle (`ImpureWin32Emulator`)
- **Byte-/Bit-/ALU-Befehle:** `0x3C` (`cmp al, imm8`), `0x80` (8-Bit-ALU `imm8`), `0x88` (`mov r/m8, r8`), `0xC0`/`0xC1 /1` (`rol`/`ror`/`shl`/`shr`), `0xC6 /0` (`mov r/m8, imm8`), `0xC7 /0` (`mov r/m, imm32`), `0xF6 /0` (`test r/m8, imm8`), `0x0F A3` (`bt` für GCCs Whitespace-Bitmaske `0x800013` in `trim_newline`!), `0x0F B7` (`movzx r/m16`).
- **XMM-Inline-Zeroing:** `66 0F EF` (`pxor xmm, xmm`) und `0F 29` (`movaps [mem], xmm`) — GCC `-O1` hat alle `memset(..., 0, ...)`-Aufrufe in `fn03` und `fn08` inline als `pxor`/`movaps` emittiert.
- **Direkte Calls & Tail-Call-IAT-Traps:** `0xE8` (`call rel32` für `read_reg_string_a`, `snprintf`, `__local_stdio_printf_options`) und `0xFF /4` (`jmp [rip+disp]`, damit die UCRT-Import-Stubs `strlen` @ `0x200003350` und `__stdio_common_vsprintf` @ `0x200003370` ohne zusätzliches `push` direkt in `IAT_TRAP` verzweigen).
- **UCRT-`__stdio_common_vsprintf`-Mock:** Liest das echte `va_list`-Layout auf dem Stack (von `snprintf` eingerichtet) und formatiert sicher `%s`, `%u`, `%d`, `%x`, `%X`, `%%` mit Längenbegrenzung und Nullterminierung.

> [!NOTE]
> **Realer Win64-Befund durch echte Emulation:** Im ersten Testlauf lieferte `RegOpenKeyExA` unerwartet `0x57` (`ERROR_INVALID_PARAMETER`), weil GCC `HKEY_LOCAL_MACHINE` nach Win64-ABI **sign-extended als `0xffffffff80000002`** übergibt, während `Win32MockEnv._root_name()` in `win_pe_emu_harness.py` nur `0x80000002` prüfte. In `LoggingWin32MockEnv._root_name()` wurden beide Formen (`0x80000002`, `0xffffffff80000002`) akzeptiert — dadurch lief der echte Registry-Pfad sofort sauber durch.

---

## 2. Sequenzielle Ergebnisse (`fn01 → fn03 → fn08 → fn10` im selben Speicher)

### Deterministisches Mock-Szenario
- Registry: `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid = "00112233-4455-6677-8899-aabbccddeeff"`
- Laufwerk `C:\`: `total = 512 GiB` (`549.755.813.888 B`), `free = 256 GiB` (`274.877.906.944 B`), `serial = 0xAABBCCDD`
- Host/CPU: `ComputerName = "DEMO-WIN64"`, `wProcessorArchitecture = 9` (`PROCESSOR_ARCHITECTURE_AMD64` → `"x86_64"` in `sys_ops.c`)
- `fn10`-Seed: `hwid_hash = 0x1122334455667788`, `disk_mix = 0xb45b88f5`, `hwid_crc = 0xdf902d17`, `folded_pair = 0xbcc48b8819f9232f`, `cpu_ram_fp = 0xcafebabedeadbeef`, `extra_rounds = 4`

| Funktion | Schritte (Normal) | Schritte (Fallback) | Ergebnis (Normalpfad) | Ergebnis (Registry-Fallback) |
|---|---:|---:|---|---|
| `fn01_fetch_and_store_hwid` | `462` | `169` | `raw='00112233-4455-6677-8899-aabbccddeeff'`, `.bss` `0x200009100 = 0x0c83ca885557f750` | `raw='DEMO-WIN64'`, `.bss` `0x200009100 = 0x9eedc046367775d9` |
| `fn03_fetch_disk_into_struct` | `58` | `58` | `sectors=1.073.741.824`, `fs_id=0xaabbccdd`, `derived_tag=0x53240825d1efe78d` | identisch |
| `fn08_fetch_and_scramble_hostinfo` | `380` | `380` | `scrambled_host='1E1DA897C470BC3BA1B223FE284B16B1'` | identisch |
| `fn10_update_session_state` | `367` | `362` | `token=0x09cac9c9b38f1607`, `checksum=0x6f96e9f8`, **`flags=0x07`**, `popcount=30` | `token=0xd2b0539031e49477`, `checksum=0x3687f1d1`, **`flags=0x03`**, `popcount=29` |

*(Im Normalpfad ist `checksum` gerade → Flag `0x04` gesetzt, `0x01|0x02|0x04 = 0x07`; im Fallback-Pfad ist `checksum` ungerade → `0x01|0x02 = 0x03`.)*

---

## 3. Vollständiges Klartext-API-Call-Log

### Normalpfad (`11` Calls — gespeichert in [win_fn01_api.log](traces/win_fn01_api.log), `2.445 B`)
```text
[01] fn01_fetch_and_store_hwid @ 0x2000014b1 -> ADVAPI32.dll!RegOpenKeyExA(hKey=0xffffffff80000002 (HKLM), subkey='SOFTWARE\\Microsoft\\Cryptography', samDesired=0x20019, phkResult=0x70000fff58) => 0x0 | out: hKeyOut=0x1000
[02] fn01_fetch_and_store_hwid @ 0x2000014fe -> ADVAPI32.dll!RegQueryValueExA(hKey=0x1000, valueName='MachineGuid', lpData=0x200009080, cbIn=127) => 0x0 | out: data='00112233-4455-6677-8899-aabbccddeeff', cbOut=37
[03] fn01_fetch_and_store_hwid @ 0x20000150a -> ADVAPI32.dll!RegCloseKey(hKey=0x1000) => 0x0
[04] fn01_fetch_and_store_hwid @ 0x200003350 -> api-ms-win-crt-string-l1-1-0.dll!strlen(str='00112233-4455-6677-8899-aabbccddeeff') => 0x24 | out: len=36
[05] fn01_fetch_and_store_hwid @ 0x200003350 -> api-ms-win-crt-string-l1-1-0.dll!strlen(str='00112233-4455-6677-8899-aabbccddeeff') => 0x24 | out: len=36
[06] fn03_fetch_disk_into_struct @ 0x200001a7a -> KERNEL32.dll!GetDiskFreeSpaceExA(root='C:\\', lpAvail=0x70000fffa8, lpTotal=0x70000fffb0, lpTotalFree=0x70000fffb8) => 0x1 | out: total_bytes=549755813888, free_avail=274877906944
[07] fn03_fetch_disk_into_struct @ 0x200001ad7 -> KERNEL32.dll!GetVolumeInformationA(root='C:\\', lpSerial=0x70000fffa4) => 0x1 | out: serial=0xaabbccdd
[08] fn08_fetch_and_scramble_hostinfo @ 0x200001fe8 -> KERNEL32.dll!GetComputerNameA(lpBuffer=0x70000fff80, nSizeIn=63) => 0x1 | out: name='DEMO-WIN64', len=10
[09] fn08_fetch_and_scramble_hostinfo @ 0x200002007 -> KERNEL32.dll!GetNativeSystemInfo(lpSystemInfo=0x70000ffd50) => 0x0 | out: wProcessorArchitecture=9 (AMD64)
[10] fn08_fetch_and_scramble_hostinfo @ 0x200003370 -> api-ms-win-crt-stdio-l1-1-0.dll!__stdio_common_vsprintf(options=0x26, buf=0x70000ffd80, cap=320, fmt='%s|%s|%s') => 0x19 | out: rendered='DEMO-WIN64|Windows|x86_64'
[11] fn08_fetch_and_scramble_hostinfo @ 0x200003350 -> api-ms-win-crt-string-l1-1-0.dll!strlen(str='DEMO-WIN64|Windows|x86_64') => 0x19 | out: len=25
```

### Registry-Fallback (`--no-registry`, `9` Calls)
`RegOpenKeyExA` liefert `0x2` (`ERROR_FILE_NOT_FOUND`), woraufhin `fn01` `RegQueryValueExA`/`RegCloseKey` überspringt und direkt auf `KERNEL32.dll!GetComputerNameA(lpBuffer=0x200009080, nSizeIn=127)` zurückfällt (`'DEMO-WIN64'`, `len=10`). Die übrigen Calls (`fn03`/`fn08`) bleiben unverändert.

*Hinweis:* In `vmp_c_demo_sdk.dll` trägt nur `fn07` VMProtect-SDK-Marker; `fn01`/`fn03`/`fn08`/`fn10` erzeugen deshalb hier `0` `VMProtectSDK64.dll`-Calls.

---

## 4. Vergleich: Pure vs. Impure Emulation & Verifikation

| Eigenschaft | Pure Funktionen (`fn04`, `fn02`) | Impure Funktionen (`fn01`, `fn03`, `fn08`, `fn10`) |
|---|---|---|
| Abhängigkeiten | Nur Register / Eingabe-Puffer | Win32-APIs (`ADVAPI32`, `KERNEL32`), UCRT (`strlen`, `vsprintf`), `.bss`-Zustand |
| Aufruf-Reihenfolge | Beliebig, idempotent | Reihenfolge-abhängig (`fn10` liest `.bss` von `fn01`!) |
| Symbolische Liftbarkeit | Direkt in reines SSA LLVM IR liftbar (`06_*`, `09_*`) | Nur an API-/Cache-Grenzen mit expliziten Modellen/Stubs |
| Fehlerverhalten bei API-Lücke | n/a | Lautes `UnimplementedApiError` (kein stilles `STATUS_SUCCESS`) |

### `test_emu_win32.py` (`6/6 OK`, `0.283s`)
`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_win32.py -v` prüft:
1. `test_full_sequence_registry_path`: Alle 4 Funktionen bit-exakt gegen `sys_ops.c` (`flags=0x07`, `11` API-Calls, `callee_saved_ok=True`).
2. `test_registry_error_triggers_computer_name_fallback`: `ERROR_FILE_NOT_FOUND` (`0x2`) → `GetComputerNameA` (`flags=0x03`, `9` API-Calls).
3. `test_fn10_without_fn01_sees_empty_bss_cache`: Isolierter `fn10`-Lauf bestätigt `(flags & 0x01) == 0` ohne vorheriges `fn01`.
4. `test_fn08_capacity_edge_cases`: `out_cap=3` (0 API-Calls) und `out_cap=10` (exakt 8 Hex-Zeichen + NUL).
5. `test_api_log_file_and_unknown_api_fails_loudly`: Prüft `win_fn01_api.log` + `UnimplementedApiError` für unbekannte APIs.
6. `test_cli_json`: End-to-End `--json` CLI-Ausgabe.

### Reproduktion
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_win32_impure.py --write-log re_lab/traces/win_fn01_api.log
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_win32_impure.py --no-registry
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_win32.py -v
```
