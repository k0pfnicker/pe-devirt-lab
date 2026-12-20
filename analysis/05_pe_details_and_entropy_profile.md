# PE-Header-Tiefenanalyse, DataDirectory-Details & Entropie-Profile (Welle 2)

Rein statische Inspektion der bestehenden Artefakte in `/home/sule/.gemini/antigravity/scratch/vmp_c_demo/` (`vmp_c_demo.dll`, `vmp_c_demo_sdk.dll`, `dist_win/vmp_c_demo_sdk_protected.dll`, `dist_win/vmp_c_demo_sdk_all_protected.dll`, sowie Linux `libvmp_c_demo_sdk.so` und `dist/libvmp_c_demo_sdk_protected.so`; als direkte Basis für `sdk_all_protected.dll` wird `vmp_c_demo_sdk_all.dll` in den relevanten Vergleichsspalten mitgeführt). Keine Laufzeittests, kein VMProtect-Disassembly, keine Änderungen an bestehenden Projektdateien, `dist/`, `dist_win/` oder Berichten 01–03.

Ergänzung zu [02_vmp_sections_layout.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/02_vmp_sections_layout.md): Dieser Bericht geht ins Detail bei COFF-/OptionalHeader-Feldern, konkreten `TLS`- / `.pdata`- / `.reloc`-Einträgen, der vollständigen Import-API-Liste, Sliding-Window-Entropieprofilen und der Umbenennung `.eh_frame` → `.eh_fram`.

---

## 1. PE `COFF`- und `OptionalHeader` im Vergleich

| Feld | `vmp_c_demo.dll` | `vmp_c_demo_sdk.dll` | `vmp_c_demo_sdk_all.dll` | `sdk_protected.dll` | `sdk_all_protected.dll` | Befund |
| --- | --- | --- | --- | --- | --- | --- |
| `Dateigröße` | 135.741 B (`0x2123d`) | 137.291 B (`0x2184b`) | 141.297 B (`0x227f1`) | 1.108.992 B (`0x10ec00`) | 1.164.800 B (`0x11c600`) | 8,1× / 8,2× größer |
| `e_lfanew` / DOS-Stub | `0x80` (Standard) | `0x80` (Standard) | `0x80` (Standard) | `0x80` (Standard) | `0x80` (Standard) | Byte-identischer Stub (`This program cannot be run in DOS mode.`) |
| `Machine` / `Magic` | `0x8664` / `0x020b` | `0x8664` / `0x020b` | `0x8664` / `0x020b` | `0x8664` / `0x020b` | `0x8664` / `0x020b` | PE32+ (AMD64), unverändert |
| `NumberOfSections` | 20 | 20 | 20 | **14** | **14** | 9 `.debug_*` weg, +3 `.vmp0`–`.vmp2` |
| `TimeDateStamp` | `0x6b274595`<br>*(2026-12-20 03:03:49Z)* | `0x6b27459e`<br>*(2026-12-20 03:03:58Z)* | `0x6b274596`<br>*(2026-12-20 03:03:50Z)* | `0x6b27459e`<br>*(unverändert)* | `0x6b274596`<br>*(unverändert)* | Wird aus Ursprungs-DLL übernommen |
| `PointerToSymbolTable` | `0x19800` | `0x19a00` | `0x1a800` | **`0x0`** | **`0x0`** | COFF-Symtab/Strtab komplett entfernt |
| `NumberOfSymbols` | 1.422 | 1.470 | 1.488 | **`0`** | **`0`** | – |
| `SizeOfOptionalHeader` | `0xf0` (240 B) | `0xf0` (240 B) | `0xf0` (240 B) | `0xf0` (240 B) | `0xf0` (240 B) | unverändert |
| `COFF Characteristics` | `0x2026` | `0x2026` | `0x2026` | `0x2026` | `0x2026` | `EXECUTABLE_IMAGE \| LINE_NUMS_STRIPPED \| LARGE_ADDRESS_AWARE \| DLL` |
| `LinkerVersion` | `2.47` (GNU ld) | `2.47` (GNU ld) | `2.47` (GNU ld) | `2.47` | `2.47` | unverändert |
| `OS` / `Image` / `SubsysVer` | `4.0` / `0.0` / `5.2` | `4.0` / `0.0` / `5.2` | `4.0` / `0.0` / `5.2` | **`5.2`** / `0.0` / `5.2` | **`5.2`** / `0.0` / `5.2` | **`OSVersion` von `4.0` auf `5.2` angehoben** |
| `SizeOfCode` | `0x2600` (9.728 B) | `0x2600` (9.728 B) | `0x2600` (9.728 B) | `0x2600` | `0x2600` | **nicht** aktualisiert |
| `SizeOfInitializedData` | `0x2000` (8.192 B) | `0x2200` (8.704 B) | `0x2600` (9.728 B) | `0x2200` | `0x2600` | **nicht** aktualisiert |
| `SizeOfUninitializedData` | `0x400` (1.024 B) | `0x400` (1.024 B) | `0x400` (1.024 B) | `0x400` | `0x400` | **nicht** aktualisiert |
| `AddressOfEntryPoint` | `0x000011f0` | `0x000011f0` | `0x000011f0` | **`0x00268eaf`** | **`0x00285c65`** | nach `.vmp2` verlegt |
| `BaseOfCode` / `ImageBase` | `0x1000` / `0x180000000` | `0x1000` / `0x180000000` | `0x1000` / `0x180000000` | unverändert | unverändert | – |
| `SectionAlignment` / `FileAlign` | `0x1000` / `0x200` | `0x1000` / `0x200` | `0x1000` / `0x200` | `0x1000` / `0x200` | `0x1000` / `0x200` | unverändert |
| `SizeOfHeaders` | `0x600` (1.536 B) | `0x600` (1.536 B) | `0x600` (1.536 B) | `0x600` (1.536 B) | `0x600` (1.536 B) | unverändert |
| `SizeOfImage` | `0x28000` (163.840 B) | `0x28000` (163.840 B) | `0x28000` (163.840 B) | **`0x2b0000`** (2.818.048 B) | **`0x2c8000`** (2.916.352 B) | 17,2× / 17,8× größer |
| `CheckSum` (berechnet = gültig?) | `0x00023306` (**ja**) | `0x00023d9f` (**ja**) | `0x0002cd8f` (**ja**) | **`0x0011ad11`** (**ja**) | **`0x00129f12`** (**ja**) | neu berechnet, alle 5 korrekt |
| `Subsystem` | `3` (Windows CUI) | `3` (Windows CUI) | `3` (Windows CUI) | `3` (Windows CUI) | `3` (Windows CUI) | unverändert |
| `DllCharacteristics` | `0x0160` | `0x0160` | `0x0160` | `0x0160` | `0x0160` | siehe Aufschlüsselung unten |
| `StackReserve/Commit` | `0x200000` / `0x1000` | `0x200000` / `0x1000` | `0x200000` / `0x1000` | unverändert | unverändert | – |
| `HeapReserve/Commit` | `0x100000` / `0x1000` | `0x100000` / `0x1000` | `0x100000` / `0x1000` | unverändert | unverändert | – |
| `LoaderFlags` / `NumRvaAndSizes` | `0x0` / `16` | `0x0` / `16` | `0x0` / `16` | `0x0` / `16` | `0x0` / `16` | – |

**`DllCharacteristics = 0x0160` (alle 5 DLLs identisch):**
- Gesetzt: `HIGH_ENTROPY_VA` (`0x0020`), `DYNAMIC_BASE` / ASLR (`0x0040`), `NX_COMPAT` / DEP (`0x0100`).
- **Nicht** gesetzt: `FORCE_INTEGRITY` (`0x0080`), `NO_ISOLATION` (`0x0200`), `NO_SEH` (`0x0400`), `NO_BIND` (`0x0800`), `APPCONTAINER` (`0x1000`), `WDM_DRIVER` (`0x2000`), `GUARD_CF` / CFG (`0x4000`), `TERMINAL_SERVER_AWARE` (`0x8000`).

*(Hinweis: Das einzig unerwartet geänderte Versionsfeld ist `OSVersion = 4.0 → 5.2`; `SizeOfCode`, `SizeOfInitializedData`, `SizeOfUninitializedData` bleiben auf den ungeschützten Werten stehen.)*

---

## 2. Konkrete DataDirectory-Einträge: `TLS`, `.pdata`, `.reloc` und Importe

### 2.1 `TLS`-Directory (`DataDirectory[9]`, jeweils 40 B)

| Datei | Dir-RVA (Section) | `Start..EndAddressOfRawData` (8 B, Inhalt) | `AddressOfIndex` | `AddressOfCallBacks` | `ZeroFill` / `Chars` | Callbacks (Reihenfolge bis `NULL`-Terminator) |
| --- | --- | --- | --- | --- | --- | --- |
| `vmp_c_demo.dll` | `0x0051a0` (`.rdata`) | `0x18000c000..c008` (`.tls`, `00×8`) | `0x18000914c` (`.bss`) | `0x180005730` (`.rdata`) | `0` / `0x0` | `[0]` `0x1800024f0` (`.text+0x14f0`, raw)<br>`[1]` `0x1800024d0` (`.text+0x14d0`, raw) |
| `vmp_c_demo_sdk.dll` | `0x0051c0` (`.rdata`) | `0x18000c000..c008` (`.tls`, `00×8`) | `0x18000914c` (`.bss`) | `0x180005750` (`.rdata`) | `0` / `0x0` | `[0]` `0x180002540` (`.text+0x1540`, raw)<br>`[1]` `0x180002520` (`.text+0x1520`, raw) |
| `vmp_c_demo_sdk_all.dll` | `0x0052a0` (`.rdata`) | `0x18000c000..c008` (`.tls`, `00×8`) | `0x18000914c` (`.bss`) | `0x180005830` (`.rdata`) | `0` / `0x0` | `[0]` `0x180002650` (`.text+0x1650`, raw)<br>`[1]` `0x180002630` (`.text+0x1630`, raw) |
| `sdk_protected.dll` | **`0x25caa8`** (`.vmp2`) | **`0x18019f0c8..f0d0`** (`.vmp1+0xc8`, `00×8`) | `0x18000914c` (`.bss`) | **`0x18025cad0`** (`.vmp2`) | `0` / `0x0` | **`[0]` `0x1801a88a2` (`.vmp2+0x88a2`, raw)**<br>`[1]` `0x180002540` (`.text+0x1540`, *nur virt.*)<br>`[2]` `0x180002520` (`.text+0x1520`, *nur virt.*) |
| `sdk_all_protected.dll` | **`0x1b3958`** (`.vmp2`) | **`0x1801aa0c8..a0d0`** (`.vmp1+0xc8`, `00×8`) | `0x18000914c` (`.bss`) | **`0x1801b3980`** (`.vmp2`) | `0` / `0x0` | **`[0]` `0x1802892af` (`.vmp2+0xde2af`, raw)**<br>`[1]` `0x180002650` (`.text+0x1650`, *nur virt.*)<br>`[2]` `0x180002630` (`.text+0x1630`, *nur virt.*) |

In beiden geschützten DLLs wird der neue 8-Byte-TLS-Datenblock direkt an das Ende von `.vmp1` (`+0xc8..+0xd0`) hinter die IAT gehängt, während der neue `TLS`-Header und das erweiterte Callback-Array in `.vmp2` liegen und dort von den `.reloc`-Einträgen abgedeckt werden (s. 2.3).

### 2.2 Exception-Tabelle (`.pdata`, `DataDirectory[3]`, 12 B pro `RUNTIME_FUNCTION`)

In allen 5 DLLs ist die Tabelle sauber sortiert (`unsorted = 0`), ohne Überlappungen (`overlaps = 0`) und ohne ungültige Intervalle (`End <= Begin: 0`).

| Datei | Dir-RVA / Größe | Einträge | `BeginAddress` nach Section | `UnwindInfo` nach Section | Adressbereiche (`Begin..End`) |
| --- | --- | ---: | --- | --- | --- |
| `vmp_c_demo.dll` | `0x007000` / `0x024c` (588 B) | 49 | `.text`: 49 | `.xdata`: 49 | `.text`: `0x001000..0x003435` (9.269 B) |
| `vmp_c_demo_sdk.dll` | `0x007000` / `0x024c` (588 B) | 49 | `.text`: 49 | `.xdata`: 49 | `.text`: `0x001000..0x003495` (9.365 B) |
| `vmp_c_demo_sdk_all.dll` | `0x007000` / `0x024c` (588 B) | 49 | `.text`: 49 | `.xdata`: 49 | `.text`: `0x001000..0x003595` (9.621 B) |
| `sdk_protected.dll` | `0x2ab040` / `0x3108` (12.552 B) | **1.046** | `.text`: 49<br>`.vmp0`: 972<br>`.vmp2`: 25 | `.xdata`: 49<br>`.vmp0`: 971, **`.text`: 1**<br>`.vmp2`: 25 | `.text`: `0x001000..0x003495` (9.365 B)<br>`.vmp0`: `0x00d000..0x0f7725` (960.293 B)<br>`.vmp2`: `0x1a0276..0x1a7547` (29.393 B) |
| `sdk_all_protected.dll` | `0x2c39e0` / `0x3174` (12.660 B) | **1.055** | `.text`: 49<br>`.vmp0`: 981<br>`.vmp2`: 25 | `.xdata`: 49<br>`.vmp0`: 972, **`.text`: 9**<br>`.vmp2`: 25 | `.text`: `0x001000..0x003595` (9.621 B)<br>`.vmp0`: `0x00d000..0x13d926` (1.247.526 B)<br>`.vmp2`: `0x1ab00c..0x1b264c` (30.272 B) |

**Abdeckung von `fn01`–`fn10` in `.pdata`:**
**Alle 10 exportierten Funktionen liegen in beiden geschützten DLLs weiterhin exakt (`BeginAddress == Export-RVA`, identische Länge, identisches `UnwindInfo` in `.xdata`) in `.pdata`:**

| Ord | Funktion | `sdk` & `sdk_protected`: `[Begin..End]` (Länge, `UI`) | `sdk_all` & `sdk_all_protected`: `[Begin..End]` (Länge, `UI`) |
| ---: | --- | --- | --- |
| 1 | `fn01_fetch_and_store_hwid` | `EXACT` `0x00182f..0x001972` (323 B, `0x8070`) | `EXACT` `0x00182f..0x001979` (330 B, `0x8070`) |
| 2 | `fn02_hash_hwid_param` | `EXACT` `0x001972..0x001a38` (198 B, `0x807c`) | `EXACT` `0x001979..0x001a85` (268 B, `0x807c`) |
| 3 | `fn03_fetch_disk_into_struct` | `EXACT` `0x001a38..0x001b4c` (276 B, `0x8088`) | `EXACT` `0x001a85..0x001bad` (296 B, `0x808c`) |
| 4 | `fn04_mix_disk_params` | `EXACT` `0x001b4c..0x001be3` (151 B, `0x8094`) | `EXACT` `0x001bad..0x001c6c` (191 B, `0x8098`) |
| 5 | `fn05_derive_hwid_key_inplace` | `EXACT` `0x001be3..0x001c8a` (167 B, `0x8098`) | `EXACT` `0x001c6c..0x001d34` (200 B, `0x80a8`) |
| 6 | `fn06_fetch_system_score` | `EXACT` `0x001c8a..0x001e01` (375 B, `0x80ac`) | `EXACT` `0x001d34..0x001ecb` (407 B, `0x80bc`) |
| 7 | `fn07_fold_hwid_and_disk` | `EXACT` `0x001e01..0x001f37` (310 B, `0x80c0`) | `EXACT` `0x001ecb..0x001ff7` (300 B, `0x80d0`) |
| 8 | `fn08_fetch_and_scramble_hostinfo` | `EXACT` `0x001f37..0x00216f` (568 B, `0x80d4`) | `EXACT` `0x001ff7..0x002236` (575 B, `0x80e4`) |
| 9 | `fn09_fetch_cpu_ram_fingerprint` | `EXACT` `0x00216f..0x002235` (198 B, `0x80e4`) | `EXACT` `0x002236..0x002313` (221 B, `0x80f4`) |
| 10 | `fn10_update_session_state` | `EXACT` `0x002235..0x0023d8` (419 B, `0x80f0`) | `EXACT` `0x002313..0x0024d7` (452 B, `0x8108`) |

**Auffälligkeit bei `.vmp0`-`UnwindInfo`-Zeigern:**
- In `sdk_protected.dll` (1 geschützte Funktion `fn07`) verweist **1** `.vmp0`-Eintrag (`#881`: `0x4f76f..0x4f868`, 249 B) mit `UnwindInfo = 0x1e80` in den Adressbereich von `fn07` in `.text` (`0x1e01..0x1f37`).
- In `sdk_all_protected.dll` (10 geschützte Funktionen) verweisen **9** `.vmp0`-Einträge mit `UnwindInfo` in `.text`: `0x1914`/`0x1948` (`fn01`), `0x1ad0`/`0x1aec`/`0x1b18` (`fn03`), `0x1c20` (`fn04`), `0x1cb8` (`fn05`), `0x21a8` (`fn08`), `0x227c` (`fn09`). *(Da `.text` gepackt ist [`RawSize = 0`], ist statisch nur die RVA-Kollision in der Tabelle sichtbar, nicht der Inhalt an diesen Adressen.)*

### 2.3 Base-Relocations (`.reloc`, `DataDirectory[5]`)

| Datei | Dir-RVA / Größe | Blöcke | Typen | Konkrete Einträge (`PageRVA`, Blockgröße, `Typ@RVA` / Rohwert) |
| --- | --- | ---: | --- | --- |
| `vmp_c_demo.dll` | `0x00d000` / `0x40` (64 B) | 2 | `DIR64`: 24 | `[0]` `0x004000` (`.data`, 12 B): `0x4020`, `0x4060`<br>`[1]` `0x005000` (`.rdata`, 52 B): `0x5180`, `0x51a0..b8`, `0x5360..0x5430`, `0x56e8`, `0x5730`, `0x5738` |
| `vmp_c_demo_sdk.dll` | `0x00d000` / `0x40` (64 B) | 2 | `DIR64`: 24 | `[0]` `0x004000` (`.data`, 12 B): `0x4020`, `0x4060`<br>`[1]` `0x005000` (`.rdata`, 52 B): `0x51a0`, `0x51c0..d8`, `0x5380..0x5450`, `0x5708`, `0x5750`, `0x5758` |
| `vmp_c_demo_sdk_all.dll` | `0x00d000` / `0x40` (64 B) | 2 | `DIR64`: 24 | `[0]` `0x004000` (`.data`, 12 B): `0x4020`, `0x4060`<br>`[1]` `0x005000` (`.rdata`, 52 B): `0x5280`, `0x52a0..b8`, `0x5460..0x5530`, `0x57e8`, `0x5830`, `0x5838` |
| `sdk_protected.dll` | `0x2af000` / `0x24` (36 B) | 2 | `DIR64`: **8**<br>`ABSOLUTE`: **2** | `[0]` `0x1a4000` (`.vmp2`, 12 B): `DIR64@0x1a4e57` (`0xae57`), `ABSOLUTE` (`0x0e00`)<br>`[1]` `0x25c000` (`.vmp2`, 24 B): `DIR64@0x25caa8, b0, b8, c0, d0, d8, e0` (TLS-Header + 3 Callbacks), `ABSOLUTE` (`0x0a00`) |
| `sdk_all_protected.dll` | `0x2c7000` / `0x24` (36 B) | 2 | `DIR64`: **8**<br>`ABSOLUTE`: **2** | `[0]` `0x1ad000` (`.vmp2`, 12 B): `DIR64@0x1ad775` (`0xa775`), `ABSOLUTE` (`0x0700`)<br>`[1]` `0x1b3000` (`.vmp2`, 24 B): `DIR64@0x1b3958, 60, 68, 70, 80, 88, 90` (TLS-Header + 3 Callbacks), `ABSOLUTE` (`0x0900`) |

**Detailbeobachtung:** Bei den `ABSOLUTE`-Padding-Wörtern (`Typ = 0`, 4-Byte-Block-Ausrichtung) stehen nicht-null Offset-Bits (`0x0e00`, `0x0a00` bzw. `0x0700`, `0x0900`), die jeweils exakt dem High-Nibble des vorherigen Offsets (`prev & 0x0f00`) entsprechen; der Windows-Loader ignoriert den Offset bei `IMAGE_REL_BASED_ABSOLUTE`.

### 2.4 Vollständige Liste der sichtbaren Import-APIs & Erklärung der 3× `KERNEL32.dll`

#### Ungeschützte DLLs (`TS=0`, `Fwd=0`, `IAT == ILT` für alle Einträge)

- **`vmp_c_demo.dll`** (`Import`: `0xb000` / 2.024 B, `IAT`: `0xb230` / 376 B, **8 Deskriptoren, 39 APIs**):
  - `[0] ADVAPI32.dll` (3): `RegCloseKey(614)`, `RegOpenKeyExA(662)`, `RegQueryValueExA(675)`
  - `[1] KERNEL32.dll` (20): `DeleteCriticalSection(295)`, `DisableThreadLibraryCalls(312)`, `EnterCriticalSection(333)`, `FreeLibrary(458)`, `GetComputerNameA(508)`, `GetDiskFreeSpaceExA(586)`, `GetLastError(648)`, `GetModuleHandleA(670)`, `GetNativeSystemInfo(686)`, `GetProcAddress(730)`, `GetSystemInfo(785)`, `GetVolumeInformationA(848)`, `GlobalMemoryStatusEx(878)`, `InitializeCriticalSection(918)`, `LeaveCriticalSection(1012)`, `LoadLibraryA(1016)`, `Sleep(1449)`, `TlsGetValue(1485)`, `VirtualProtect(1533)`, `VirtualQuery(1535)`
  - `[2] api-ms-win-crt-heap-l1-1-0.dll` (2): `calloc(23)`, `free(24)`
  - `[3] api-ms-win-crt-math-l1-1-0.dll` (1): `log2(175)`
  - `[4] api-ms-win-crt-private-l1-1-0.dll` (1): `memcpy(1085)`
  - `[5] api-ms-win-crt-runtime-l1-1-0.dll` (7): `_execute_onexit_table(35)`, `_exit(36)`, `_initialize_onexit_table(52)`, `_initterm(54)`, `_initterm_e(55)`, `_register_onexit_function(60)`, `abort(84)`
  - `[6] api-ms-win-crt-stdio-l1-1-0.dll` (3): `__acrt_iob_func(0)`, `__stdio_common_vfprintf(3)`, `__stdio_common_vsprintf(13)`
  - `[7] api-ms-win-crt-string-l1-1-0.dll` (2): `strlen(129)`, `strncmp(132)`
- **`vmp_c_demo_sdk.dll`** (`Import`: `0xb000` / 2.164 B, `IAT`: `0xb258` / 400 B, **9 Deskriptoren, 41 APIs**):
  - wie oben, **zusätzlich** `[0] VMProtectSDK64.dll` (2): `VMProtectBeginVirtualization(6)`, `VMProtectEnd(11)`
- **`vmp_c_demo_sdk_all.dll`** (`Import`: `0xb000` / 2.252 B, `IAT`: `0xb268` / 416 B, **9 Deskriptoren, 43 APIs**):
  - wie `vmp_c_demo.dll`, **zusätzlich** `[0] VMProtectSDK64.dll` (4): `VMProtectBeginMutation(3)`, `VMProtectBeginUltra(4)`, `VMProtectBeginVirtualization(6)`, `VMProtectEnd(11)`

#### Geschützte DLLs (`TS=0`, `Fwd=0`, alle `hint=0`, `IAT == ILT`, `OFT`/Namen in `.vmp2`, `FT`/IAT in `.vmp1`)

Beide geschützten DLLs haben **exakt dieselben 10 Deskriptoren / 15 APIs** (`Import`: 220 B = 11 × 20 B; `IAT`: 200 B = 25 × 8 B = 15 Thunks + 10 Null-Terminatoren):

| # | DLL | `sdk_prot` `NameRVA` / `OFT` / `FT` | `sdk_all_prot` `NameRVA` / `OFT` / `FT` | Sichtbare APIs (alle `hint=0`) | Herkunft vs. Original |
| ---: | --- | --- | --- | --- | --- |
| 0 | `ADVAPI32.dll` | `0x291202` / `0x1a537c` / `0x19f000` | `0x2a77da` / `0x2b5afc` / `0x1aa000` | `RegCloseKey` | 1. Eintrag aus Orig.-Deskriptor `[1]`/`[0]` |
| 1 | **`KERNEL32.dll`** | **`0x2633e8`** / `0x1a538c` / `0x19f010` | **`0x2a127c`** / `0x2b5b0c` / `0x1aa010` | `DeleteCriticalSection` | 1. Eintrag aus Orig.-`KERNEL32.dll` |
| 2 | `api-ms-win-crt-heap-l1-1-0.dll` | `0x270402` / `0x1a539c` / `0x19f020` | `0x2bfdec` / `0x2b5b1c` / `0x1aa020` | `calloc` | 1. Eintrag aus Orig. |
| 3 | `api-ms-win-crt-math-l1-1-0.dll` | `0x2777e6` / `0x1a53ac` / `0x19f030` | `0x2969ae` / `0x2b5b2c` / `0x1aa030` | `log2` | 1. Eintrag aus Orig. |
| 4 | `api-ms-win-crt-private-l1-1-0.dll` | `0x272708` / `0x1a53bc` / `0x19f040` | `0x1c43da` / `0x2b5b3c` / `0x1aa040` | `memcpy` | 1. Eintrag aus Orig. |
| 5 | `api-ms-win-crt-runtime-l1-1-0.dll` | `0x29cf22` / `0x1a53cc` / `0x19f050` | `0x28da76` / `0x2b5b4c` / `0x1aa050` | `_execute_onexit_table` | 1. Eintrag aus Orig. |
| 6 | `api-ms-win-crt-stdio-l1-1-0.dll` | `0x283636` / `0x1a53dc` / `0x19f060` | `0x28fbd2` / `0x2b5b5c` / `0x1aa060` | `__acrt_iob_func` | 1. Eintrag aus Orig. |
| 7 | `api-ms-win-crt-string-l1-1-0.dll` | `0x2795b2` / `0x1a53ec` / `0x19f070` | `0x1beefc` / `0x2b5b6c` / `0x1aa070` | `strlen` | 1. Eintrag aus Orig. |
| 8 | **`KERNEL32.dll`** | **`0x2633e8`** / `0x1a53fc` / `0x19f080` | **`0x2a127c`** / `0x2b5b7c` / `0x1aa080` | **`GetSystemTimeAsFileTime`** | **neu** (nicht im Original) |
| 9 | **`KERNEL32.dll`** | **`0x2633e8`** / `0x1a540c` / `0x19f090` | **`0x2a127c`** / `0x2b5b8c` / `0x1aa090` | `GetModuleHandleA`, `LoadLibraryA`, `GetProcAddress`, **`HeapAlloc`**, **`HeapFree`**, **`ExitProcess`** | 3 aus Orig. + **3 neu** |

**Bilanz (`sdk` → `sdk_protected`):** 30 Original-APIs aus der sichtbaren Importtabelle entfernt (inkl. 2× `VMProtectSDK64.dll`, 2× `ADVAPI32`, 16× `KERNEL32`, 10× CRT), 11 übernommen, 4 neu (`41 − 30 + 4 = 15`; bei `sdk_all`: `43 − 32 + 4 = 15`).

**Warum taucht `KERNEL32.dll` genau 3× auf?** (rein aus der PE-Deskriptorstruktur abgeleitet, ohne VMProtect-Interna zu disassemblieren):
1. **Deskriptor `[1]` (`DeleteCriticalSection`):** Gehört zum reduzierten Originalblock `[0]`–`[7]`, in dem VMProtect **jede** der 8 nicht-SDK-Original-DLLs in Originalreihenfolge mit genau **einem** Platzhalter-Eintrag (dem jeweils ersten Original-API-Eintrag) beibehält — damit der Windows-Loader alle benötigten DLLs weiterhin vorab mappt.
2. **Deskriptor `[8]` (`GetSystemTimeAsFileTime`):** Ein separat angehängter Einzel-Deskriptor mit einer im Original nicht importierten Zeit-API.
3. **Deskriptor `[9]` (6 APIs):** Ein zweiter angehängter Deskriptor für dynamisches Laden (`GetModuleHandleA`, `LoadLibraryA`, `GetProcAddress`), Heap-Verwaltung (`HeapAlloc`, `HeapFree`) und Prozessabbruch (`ExitProcess`).
4. Alle drei Deskriptoren teilen sich **denselben `NameRVA`-String** (`0x2633e8` bzw. `0x2a127c`) — der String existiert also nur einmal in `.vmp2`, wurde aber beim Anhängen der Gruppen `[8]` und `[9]` nicht in Deskriptor `[1]` zusammengeführt.

---

## 3. Sliding-Window-Shannon-Entropie-Profile (ASCII)

### 3.1 `.vmp1` (beide geschützten PE-DLLs, 512 B Raw / 208 B Virtual)

Beide Dateien zeigen exakt dasselbe Muster: `nz = 45` Nicht-Null-Bytes, aufgeteilt auf **15 Läufe à 3 Bytes** (`(0..3), (16..19), ..., (184..187)`) — das entspricht exakt den 15 64-Bit-`IMAGE_THUNK_DATA64`-RVAs nach `.vmp2` (`0x001aXXXX`/`0x001bXXXX`, 3 relevante Little-Endian-Bytes pro Slot). Danach folgen 8 Null-Bytes (`+0xc8..+0xd0` = TLS-Datenbereich) und 304 Null-Bytes Alignment-Padding (`+0xd0..+0x200`).

| Datei | `ent_raw` (512 B) | `ent_vs` (208 B) | 128-B-Slices (`+0x0`, `+0x80`, `+0x100`, `+0x180`) |
| --- | ---: | ---: | --- |
| `sdk_protected.dll` | 0,8569 | 1,8057 | `1,49` / `1,31` / `0,00` / `0,00` |
| `sdk_all_protected.dll` | 0,8645 | 1,8244 | `1,50` / `1,33` / `0,00` / `0,00` |

### 3.2 `dist_win/vmp_c_demo_sdk_protected.dll` — `.vmp2` (32-KB-Blöcke, 34 Blöcke, ges. 7,6250)

Verteilung: `4,00–5,99`: **7** (20,6 %) · `6,00–6,99`: **6** (17,6 %) · `7,50–7,89`: **1** (2,9 %) · `7,90–8,00`: **20** (58,8 %). Min `5,8026`, Max `7,9952`.

```text
RVA-Bereich          (FileOff)  Entr.  |0      2      4      6      8| Marker
0x1a0000..0x1a8000 (0x000800) 6.7545 |####################....| <- Import
0x1a8000..0x1b0000 (0x008800) 7.8769 |########################| <- TLS_CB0
0x1b0000..0x1b8000 (0x010800) 7.9939 |########################|
0x1b8000..0x248000 (18×32 KB) 7.9936..7.9952 |########################| (Plateau)
0x248000..0x250000 (0x0a8800) 7.9942 |########################|
0x250000..0x258000 (0x0b0800) 6.8642 |#####################...|
0x258000..0x260000 (0x0b8800) 5.8610 |##################......| <- TLS
0x260000..0x268000 (0x0c0800) 6.2999 |###################.....|
0x268000..0x270000 (0x0c8800) 6.4700 |###################.....| <- EP
0x270000..0x278000 (0x0d0800) 5.9619 |##################......| <- Export
0x278000..0x280000 (0x0d8800) 6.1527 |##################......|
0x280000..0x288000 (0x0e0800) 5.8118 |#################.......|
0x288000..0x290000 (0x0e8800) 5.8859 |##################......|
0x290000..0x298000 (0x0f0800) 5.8357 |##################......|
0x298000..0x2a0000 (0x0f8800) 5.8993 |##################......|
0x2a0000..0x2a8000 (0x100800) 5.8026 |#################.......|
0x2a8000..0x2ae200 (0x108800) 6.1067 |##################......| <- Exception (25.088 B)
```

*(4-KB-Feinprüfung `≥ 7,90`: **169 Blöcke = 676 KB** — Hauptplateau `0x1aa000..0x252000` [672 KB; Ränder `0x1a9000`: 7,68, `0x1aa000`: 7,96, `0x251000`: 7,96, `0x252000`: 7,07] **plus** ein einzelner isolierter 4-KB-Block `0x26d000..0x26e000` mit **7,9549** zwischen `0x26c000` [6,82] und `0x26e000` [6,06].)*

### 3.3 `dist_win/vmp_c_demo_sdk_all_protected.dll` — `.vmp2` (32-KB-Blöcke, 36 Blöcke, ges. 7,7175)

Verteilung: `6,00–6,99`: **13** (36,1 %) · `7,50–7,89`: **1** (2,8 %) · `7,90–8,00`: **22** (61,1 %). Min `6,0172`, Max `7,9952`.

```text
RVA-Bereich          (FileOff)  Entr.  |0      2      4      6      8| Marker
0x1ab000..0x1b3000 (0x000800) 6.8081 |####################....|
0x1b3000..0x1bb000 (0x008800) 6.3384 |###################.....| <- TLS
0x1bb000..0x1c3000 (0x010800) 6.4654 |###################.....|
0x1c3000..0x1cb000 (0x018800) 6.2217 |###################.....|
0x1cb000..0x1d3000 (0x020800) 7.9948 |########################|
0x1d3000..0x26b000 (19×32 KB) 7.9934..7.9952 |########################| (Plateau)
0x26b000..0x273000 (0x0c0800) 7.9947 |########################|
0x273000..0x27b000 (0x0c8800) 7.9944 |########################|
0x27b000..0x283000 (0x0d0800) 7.7694 |#######################.|
0x283000..0x28b000 (0x0d8800) 6.1798 |###################.....| <- EP, TLS_CB0
0x28b000..0x293000 (0x0e0800) 6.3972 |###################.....| <- Export
0x293000..0x29b000 (0x0e8800) 6.5158 |####################....|
0x29b000..0x2a3000 (0x0f0800) 6.0488 |##################......|
0x2a3000..0x2ab000 (0x0f8800) 6.1470 |##################......|
0x2ab000..0x2b3000 (0x100800) 6.1505 |##################......|
0x2b3000..0x2bb000 (0x108800) 6.3860 |###################.....| <- Import
0x2bb000..0x2c3000 (0x110800) 6.1315 |##################......|
0x2c3000..0x2c6c00 (0x118800) 6.0172 |##################......| <- Exception (15.360 B)
```

*(4-KB-Feinprüfung `≥ 7,90`: **181 zusammenhängende Blöcke = 724 KB**, `0x1cb000..0x280000`, **0** interne Einbrüche. Die Reihenfolge von `TLS`, `Import`, `EP` und Hoch-Entropie-Plateau wird zwischen Builds offenbar neu angeordnet.)*

### 3.4 Linux ELF: `dist/libvmp_c_demo_sdk_protected.so` (`LOAD[5]`–`LOAD[7]`)

*(Referenz `libvmp_c_demo_sdk.so`: gesamt `5,1746`; `LOAD[0]` `3,3166`, `LOAD[1]` `6,1608`, `LOAD[2]` `5,4358`, `LOAD[3]` `1,6513`.)*

**`LOAD[5]` `R-X` (32-KB-Blöcke, 28 Blöcke, 908.400 B, ges. 7,7724):**
Verteilung: `6,00–6,99`: **8** (28,6 %) · `7,50–7,89`: **1** (3,6 %) · `7,90–8,00`: **19** (67,9 %). Min `6,1712`, Max `7,9953`.

```text
VA-Bereich           (FileOff)  Entr.  |0      2      4      6      8| Marker
0x16d390..0x175390 (0x000390) 6.5218 |####################....| <- DT_INIT, PT_GNU_PROP.off->VA
0x175390..0x17d390 (0x008390) 6.2179 |###################.....|
0x17d390..0x185390 (0x010390) 6.4103 |###################.....|
0x185390..0x18d390 (0x018390) 6.3589 |###################.....| <- e_entry
0x18d390..0x195390 (0x020390) 7.5695 |#######################.|
0x195390..0x19d390 (0x028390) 7.9949 |########################|
0x19d390..0x225390 (17×32 KB) 7.9937..7.9953 |########################| (Plateau)
0x225390..0x22d390 (0x0b8390) 7.9946 |########################|
0x22d390..0x235390 (0x0c0390) 6.3020 |###################.....|
0x235390..0x23d390 (0x0c8390) 6.4514 |###################.....|
0x23d390..0x245390 (0x0d0390) 6.2936 |###################.....| <- DT_FINI
0x245390..0x24b000 (0x0d8390) 6.1712 |###################.....| (23.664 B)
```

*(4-KB-Feinprüfung `≥ 7,90`: **156 zusammenhängende Blöcke = 624 KB**, `0x191390..0x22d390`, **0** interne Einbrüche.)*

**`LOAD[6]` und `LOAD[7]` `RW-` (4-KB-Blöcke):**

```text
LOAD[6] (4.732 B, ges. 6.1507):
  0x24b000..0x24c000 (0x0de000, 4096 B) 6.0575 |##################......| <- DT_PLTGOT
  0x24c000..0x24c27c (0x0df000,  636 B) 6.1727 |###################.....|

LOAD[7] (24.016 B, ges. 4.4869):
  0x24d280..0x24e280 (0x0df280, 4096 B) 2.7148 |########................| <- DT_GNU_HASH, DT_SYMTAB, .dynstr
  0x24e280..0x24f280 (0x0e0280, 4096 B) 5.6796 |#################.......| <- PT_GNU_EH_FRAME
  0x24f280..0x250280 (0x0e1280, 4096 B) 4.4153 |#############...........|
  0x250280..0x251280 (0x0e2280, 4096 B) 4.2059 |#############...........|
  0x251280..0x252280 (0x0e3280, 4096 B) 4.8833 |###############.........|
  0x252280..0x253050 (0x0e4280, 3536 B) 2.0511 |######..................| <- DT_RELA, DT_JMPREL, DT_DYNAMIC
```

**Gesamtbild der Entropieverteilung:** Sowohl `.vmp2` (PE) als auch `LOAD[5]` (ELF) sind klar **bimodal**: ein großer Block nahe der theoretischen Obergrenze (`7,95–7,995`, 624–724 KB in 4-KB-Fenstern bzw. 58,8–67,9 % der 32-KB-Blöcke) umgeben von strukturiertem Code/Metadaten bei `5,80–6,86`. Die dynamischen ELF-Tabellen in `LOAD[7]` heben sich mit `2,05–2,71` deutlich nach unten ab.

---

## 4. Warum wird `.eh_frame` zu `.eh_fram`?

Der PE/COFF-Section-Header reserviert exakt **8 Bytes** für das `Name`-Feld (`IMAGE_SECTION_HEADER.Name[8]`). Der Name `.eh_frame` ist jedoch **9 Bytes** lang.

| Zustand | Roh-Bytes in `section[3].Name` | COFF-Symbol-/Stringtabelle | Auflösung |
| --- | --- | --- | --- |
| MinGW-DLLs (`vmp_c_demo*.dll`) | `2f 34 00 00 00 00 00 00` (`"/4"`) | vorhanden (`SymPtr = 0x19800` / `0x19a00` / `0x1a800`; Strtab direkt dahinter: `b'...\x00.eh_frame\x00.debug_aranges\x00...'`) | Offset `4` in der COFF-Stringtabelle → `.eh_frame` (ebenso die 9 `.debug_*`-Sections `/14`–`/123`) |
| Geschützte DLLs (`sdk*_protected.dll`) | **`2e 65 68 5f 66 72 61 6d`** (`".eh_fram"`) | **entfernt** (`SymPtr = 0x0`, `NumSyms = 0`) | Keine Stringtabelle mehr vorhanden; der aufgelöste Name wurde direkt in das 8-Byte-Feld kopiert und dabei auf 8 Zeichen abgeschnitten (`b'.eh_frame'` kommt nirgends mehr in der Datei vor) |

Ursache ist also die Kombination aus dem **8-Byte-Namenslimit des PE-Section-Headers** und dem **Stripping der COFF-Stringtabelle** durch VMProtect (die 9 übrigen `/N`-Sections `.debug_*` werden komplett entfernt; nur `.eh_frame` mit `VS = 4 B`, vier Null-Bytes in den ungeschützten DLLs, bleibt als Section-Header-Eintrag erhalten und wird auf `.eh_fram` gekürzt).
