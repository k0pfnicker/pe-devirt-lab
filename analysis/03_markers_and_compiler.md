# Statische Analyse: SDK-Marker, Compiler-Optimierung und Schutzmodi

**Projekt:** `/home/sule/.gemini/antigravity/scratch/vmp_c_demo`  
**Analysiert:** Eigener C-Code ([sys_ops.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c), [sys_ops.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.h), [vmp_markers.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/vmp_markers.h)), Build/Wrapper ([Makefile](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/Makefile), [protect.sh](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh)), VMProtect Demo CLI (`VMProtect Ultimate v 3.12.0 (build 2903)`, `Demo Version`).  
**Toolchain:** `x86_64-w64-mingw32-gcc (GCC) 16.2.0`, `x86_64-w64-mingw32-objdump`, `x86_64-w64-mingw32-nm`, Python 3 (PE-Header-Parser ohne Drittpakete).  
**Methodik / Grenzen:** Rein statisch — **keine Laufzeittests / kein Wine**, **kein Disassemblieren/RE von VMProtect-eigenen Binaries oder `.vmp*`-Sections**. Nur unsere eigenen ungeschützten DLLs wurden disassembliert; bei geschützten DLLs wurden ausschließlich PE-Header, Sections, Größen, Imports, Exports und CLI-Logs ausgewertet. Bestehende Projektdateien sowie `dist/` und `dist_win/` blieben unverändert.

---

## Kurzfassung der wichtigsten Befunde

1. **SDK-Marker-Overhead (ungeschützt, `-O1`):** Im Code selbst kosten Marker kaum Platz: `vmp_c_demo_sdk.dll` (1 Marker in `fn07`) fügt exakt **+51 B realen Code** (ohne Alignment-NOPs; +48 B inkl. NOPs im `fn07`-Span), **+32 B `.rdata`** und **+140 B `.idata`** hinzu. `vmp_c_demo_sdk_all.dll` (10 Marker) fügt **+290 B realen Code** (~29 B/Marker), **+256 B `.rdata`** und **+228 B `.idata`** hinzu.
2. **Compiler-Optimierung (`-O0` vs. `-O1` vs. `-O2`, `VMP_TARGET_FN=7`):**
   - `-O0` erzeugt deutlich mehr `.text` (**11.312 B** vs. **9.376 B** bei `-O1` vs. **9.312 B** bei `-O2`), weil sämtliche `static`-Helfer nicht geinlinet werden (`fn07`: **400 B** realer Code). Zudem werden `VMProtectBeginVirtualization` und `VMProtectEnd` bei `-O0` indirekt (`mov rax, [rip+...]; call rax`) aufgerufen — **VMProtect 3.12.0 erkennt den Marker trotzdem zuverlässig** (`Lade [V] 180002490`).
   - Überraschung bei der Gesamtdateigröße: `sdk_O0.dll` ist mit **132.366 B** *kleiner* als `-O1` (**137.291 B**) und `-O2` (**137.827 B**), da `-g` bei höheren Optimierungsstufen größere DWARF-Debug-Sections erzeugt (`/N`-Sections inkl. `/4` `.eh_frame`: 77.312 B vs. 85.504 B vs. 86.016 B; ohne die 512-B-`.eh_frame`-Section ergibt sich bei `-O0`/`-O1` 76.800 B bzw. 84.992 B für die 9 `.debug_*`-Sections).
   - Bei `-O2` sinkt der reale Code von `fn07` auf **272 B** (`-O1`: 279 B), die Funktionsspanne wächst durch zusätzliche Loop-/Jump-Alignment-NOPs jedoch auf **308 B** (bzw. **320 B** inkl. 12 B End-Padding). `fn01..fn10` werden auf 16-Byte-Grenzen ausgerichtet, `read_reg_string_a` und `read_sys_resources_internal` zu `*.constprop.0` spezialisiert.
3. **Wichtige Entdeckung zu `protect.sh` und `COMPILATION_MODE`:**
   - Auf **expliziten** SDK-Markern (`VMProtectBeginMutation`, `VMProtectBeginVirtualization`, `VMProtectBeginUltra`, wie in `vmp_markers.h` verwendet) ist `fn:setCompilationType(0|1|2)` in `protect.sh` (Lua `OnBeforeCompilation`) **ein stiller No-Op** (`ok=true, err=nil`, `fn:compilationType()` bleibt unverändert!). Selbst ein XML-`<Procedure ... CompilationType="1"/>`-Eintrag ließ `ct=0` unverändert.
   - Mit dem **generischen** `VMProtectBegin(name)` (lädt standardmäßig als `[V]`) funktioniert `fn:setCompilationType(0|1|2)` hingegen wie erwartet (`mutation` / `virtualization` / `ultra`).
4. **Echte Kosten der Schutzmodi (`OPT_PACK=0`, Options-Bitmaske `332288`):**
   - **0 Marker (`vmp_c_demo.dll`):** VMProtect erzeugt trotz `[Warnung] Functions for protection not selected` bereits **2.058.240 B** (`.vmp0` = 1.636.352 B Raw, `.vmp2` = 401.408 B Raw).
   - **10 Marker im Quellcode umgestellt:** `all_src_mut` (10× M) = **2.060.288 B** (+2 KB über 0M), `sdk_all` (5M/4V/1U) = **2.107.392–2.116.096 B** (+49–58 KB über 0M; **8.704 B Lauf-zu-Lauf-Varianz!**), `all_src_virt` (10× V) = **2.174.976 B** (+117 KB), `all_src_ultra` (10× U) = **2.253.824 B** (+196 KB).
   - **Exports vs. EntryPoint:** In **allen** 22 geschützten Läufen bleiben alle 10 Export-RVAs (`fn01..fn10`) **bitgenau unverändert in `.text`**. Nur `AddressOfEntryPoint` wandert in jedem Lauf in `.vmp2`.

---

## 1. Vergleich der ungeschützten DLLs (`vmp_c_demo.dll` vs. `sdk` vs. `sdk_all`)

Alle drei DLLs wurden laut [Makefile](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/Makefile#L52-L64) mit identischen Basisflags gebaut (`-std=c11 -Wall -Wextra -Werror -Wno-unknown-pragmas -O1 -g -fno-omit-frame-pointer -shared -static-libgcc -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 -ladvapi32 -lm`).

### 1.1 Gesamt- und Section-Vergleich

| Metrik / Section | `vmp_c_demo.dll` (0 Marker) | `vmp_c_demo_sdk.dll` (1 Marker: `fn07`) | `vmp_c_demo_sdk_all.dll` (10 Marker) | Delta `sdk` vs. `base` | Delta `sdk_all` vs. `base` |
|---|---:|---:|---:|---:|---:|
| Dateigröße (Bytes) | 135.741 | 137.291 | 141.297 | +1.550 | +5.556 |
| `SizeOfImage` | `0x28000` | `0x28000` | `0x28000` | 0 | 0 |
| `AddressOfEntryPoint` (`.text`) | `0x11f0` | `0x11f0` | `0x11f0` | 0 | 0 |
| COFF-Symbole (`num_syms`) | 1.422 | 1.470 | 1.488 | +48 | +66 |
| Standard-Sections inkl. `.eh_frame` Raw-Summe (B) | 17.920 | 18.432 | 19.456 | +512 | +1.536 |
| `.debug_*`-Sections (9 Stk., `/14`–`/123`, Raw B) | 84.992 | 84.992 | 87.552 | 0 | +2.560 |
| `/4` `.eh_frame` (VSize / Raw B) | 4 / 512 | 4 / 512 | 4 / 512 | 0 / 0 | 0 / 0 |
| `.text` (VSize / Raw B) | 9.280 / 9.728 | 9.376 / 9.728 | 9.632 / 9.728 | +96 / 0 | +352 / 0 |
| `.data` (VSize / Raw B) | 112 / 512 | 112 / 512 | 112 / 512 | 0 / 0 | 0 / 0 |
| `.rdata` (VSize / Raw B) | 1.880 / 2.048 | 1.912 / 2.048 | 2.136 / 2.560 | +32 / 0 | +256 / +512 |
| `.pdata` (VSize / Raw B) | 588 / 1.024 | 588 / 1.024 | 588 / 1.024 | 0 / 0 | 0 / 0 |
| `.xdata` (VSize / Raw B) | 484 / 512 | 492 / 512 | 520 / 1.024 | +8 / 0 | +36 / +512 |
| `.bss` (VSize / Raw B) | 528 / 0 | 528 / 0 | 528 / 0 | 0 / 0 | 0 / 0 |
| `.edata` (VSize / Raw B) | 418 / 512 | 422 / 512 | 426 / 512 | +4 / 0 | +8 / 0 |
| `.idata` (VSize / Raw B) | 2.024 / 2.048 | 2.164 / 2.560 | 2.252 / 2.560 | +140 / +512 | +228 / +512 |
| `.tls` (VSize / Raw B) | 16 / 512 | 16 / 512 | 16 / 512 | 0 / 0 | 0 / 0 |
| `.reloc` (VSize / Raw B) | 64 / 512 | 64 / 512 | 64 / 512 | 0 / 0 | 0 / 0 |

**Unterschiede in `.rdata`, `.idata`, `.edata`, `.text`:**
- **`.rdata`:** `sdk` ergänzt `"fn07_fold_hwid_and_disk\0"` (24 B, +32 B VSize inkl. Alignment). `sdk_all` ergänzt alle 10 Marker-Namenstrings (zusammen **263 B inkl. NUL**, Netto-VSize +256 B durch dichtere Einbettung/Alignment vor den folgenden Double-Konstanten). Dadurch verschieben sich z. B. die `fn06`-Double-Konstanten von `0x5140..0x5168` (`base`) auf `0x5160..0x5188` (`sdk`) bzw. `0x5250..0x5278` (`sdk_all`).
- **`.idata`:** `base` importiert **8 DLLs (39 Funktionen)**: `ADVAPI32.dll` (3), `KERNEL32.dll` (20), `api-ms-win-crt-heap-l1-1-0.dll` (2), `api-ms-win-crt-math-l1-1-0.dll` (1: `log2`), `api-ms-win-crt-private-l1-1-0.dll` (1), `api-ms-win-crt-runtime-l1-1-0.dll` (7), `api-ms-win-crt-stdio-l1-1-0.dll` (3), `api-ms-win-crt-string-l1-1-0.dll` (2: `strlen`, `strncmp`).
  - `sdk` ergänzt `VMProtectSDK64.dll` (**2 Importe**: `VMProtectBeginVirtualization`, `VMProtectEnd`; IAT `0x18000b258`/`0x18000b260`, +140 B VSize).
  - `sdk_all` ergänzt `VMProtectSDK64.dll` (**4 Importe**: `VMProtectBeginMutation`, `VMProtectBeginUltra`, `VMProtectBeginVirtualization`, `VMProtectEnd`; IAT `0x18000b268`..`0x18000b280`, +228 B VSize).
  - **Hinweis zur `objdump`-Anzeige:** `__IAT_start__` liegt auf demselben Slot wie der erste VMProtect-Import (`0x18000b258` = `__imp_VMProtectBeginVirtualization` in `sdk`, `0x18000b268` = `__imp_VMProtectBeginMutation` in `sdk_all`), weshalb `objdump -d` dort `<__IAT_start__>` statt des Funktionsnamens druckt. Die Zuordnung wurde per `x86_64-w64-mingw32-nm -n` verifiziert.
- **`.text`-Thunks:** `VMProtectSDK64.a` linkt zusätzlich je einen 6-Byte-JMP-Thunk pro genutztem Import ans Ende des User-Codes (`sdk`: 2 Thunks = 12 B ab `0x2400`; `sdk_all`: 4 Thunks = 24 B ab `0x2500`). Die Aufrufe in `fn01..fn10` nutzen direkt `call QWORD PTR [rip+...]` auf den IAT-Slot.
- **`.edata`:** Der Zuwachs (+4 B bzw. +8 B) entspricht exakt der längeren DLL-Namenszeichenkette (`vmp_c_demo.dll` → `_sdk` → `_sdk_all`).

### 1.2 Codegröße und Marker-Calls pro Funktion (`fn01..fn10`)

Angegeben sind `code` (Bytes bis vor abschließendem `nop`-Padding), `non_nop` (echte Instruktionsbytes ohne innere Alignment-NOPs) sowie `span` (in Klammern, falls abweichend — nur bei `fn10` durch 40/41 B End-Padding bis zur 16-Byte-Grenze).

| Funktion | `base` RVA | `base` `code` / `non_nop` | `sdk` RVA | `sdk` `code` / `non_nop` | `sdk_all` RVA | `sdk_all` `code` / `non_nop` | Marker-Import (`sdk_all`, RVA `Begin` → `End`) | `sdk` Marker? |
|---|---|---:|---|---:|---|---:|---|---|
| `fn01_fetch_and_store_hwid` | `0x182f` | 323 / 308 | `0x182f` | 323 / 308 | `0x182f` | 330 / 327 | `Mutation` (`0x183e` → `0x1905`) | — |
| `fn02_hash_hwid_param` | `0x1972` | 198 / 190 | `0x1972` | 198 / 190 | `0x1979` | 268 / 221 | `Virtualization` (`0x19a4` → `0x1a68`) | — |
| `fn03_fetch_disk_into_struct` | `0x1a38` | 276 / 276 | `0x1a38` | 276 / 276 | `0x1a85` | 296 / 295 | `Mutation` (`0x1aa3` → `0x1b8e`) | — |
| `fn04_mix_disk_params` | `0x1b4c` | 151 / 151 | `0x1b4c` | 151 / 151 | `0x1bad` | 191 / 191 | `Mutation` (`0x1bca` → `0x1c5b`) | — |
| `fn05_derive_hwid_key_inplace` | `0x1be3` | 167 / 167 | `0x1be3` | 167 / 167 | `0x1c6c` | 200 / 199 | `Virtualization` (`0x1c9f` → `0x1d20`) | — |
| `fn06_fetch_system_score` | `0x1c8a` | 375 / 370 | `0x1c8a` | 375 / 370 | `0x1d34` | 407 / 393 | `Mutation` (`0x1d4d` → `0x1e6a`) | — |
| `fn07_fold_hwid_and_disk` | `0x1e01` | 262 / 228 | `0x1e01` | 310 / 279 | `0x1ecb` | 300 / 279 | `Virtualization` (`0x1f0a` → `0x1fd0`) | **Ja** (`0x1e40` → `0x1f10`) |
| `fn08_fetch_and_scramble_hostinfo` | `0x1f07` | 552 / 529 | `0x1f37` | 568 / 529 | `0x1ff7` | 575 / 548 | `Mutation` (`0x2029` → `0x21fd`) | — |
| `fn09_fetch_cpu_ram_fingerprint` | `0x212f` | 198 / 198 | `0x216f` | 198 / 198 | `0x2236` | 221 / 221 | `Virtualization` (`0x224e` → `0x22e5`) | — |
| `fn10_update_session_state` | `0x21f5` | 419 / 404 (`span` 459) | `0x2235` | 419 / 404 (`span` 459) | `0x2313` | 452 / 437 (`span` 493) | `Ultra` (`0x2335` → `0x24ae`) | — |
| **Summe `fn01..fn10`** | — | **2.921 / 2.821** (`span` 2.961) | — | **2.985 / 2.872** (`span` 3.025) | — | **3.240 / 3.111** (`span` 3.281) | **5× M, 4× V, 1× U** | **1× V** |

*Beobachtungen zum Alignment:*
- In `sdk` wächst `fn08` scheinbar um **+16 B** (`552 → 568 B`), obwohl `fn08` keinen Marker enthält. Tatsächlich bleibt `non_nop` exakt **529 B** — weil `fn07` um +48 B gewachsen ist, verschob sich `fn08` relativ zur 32-Byte-Ausrichtung und der Assembler fügte 16 B mehr Loop-Alignment-NOPs ein (`nop WORD PTR` + `data16 cs nop`).
- Umgekehrt ist `fn07` in `sdk_all` **10 B kleiner** als in `sdk` (`300` vs. `310 B`), bei exakt identischen **279 B realem Code** (21 B vs. 31 B NOPs).
- Stand-alone-Helfer bei `-O1` (in allen drei DLLs identisch): `DllMain` (32 B), `read_reg_string_a` (307 B), `read_sys_resources_internal` (604 B). Geinlinet bei `-O1`: `read_machine_id_internal`, `read_disk_internal`, `read_host_pair_internal`, `reverse_bits32`, `trim_newline`, `rotl64`, `rotr64`, `rotl8`, `popcount64`.

### 1.3 Datenquellen, API-Aufrufe und Konstanten pro Funktion

| Funktion | Datenquellen / Win32-APIs / Globals / CRT | Helfer-Aufrufe (`-O1`) | Wesentliche Strings & Konstanten (Code / `.rdata`) |
|---|---|---|---|
| `fn01` | Registry `HKLM\SOFTWARE\Microsoft\Cryptography` → `MachineGuid`, Fallback `GetComputerNameA`, schreibt `.bss` `g_cached_hwid_raw[128]` & `g_cached_hwid_hash` | `read_reg_string_a` (Advapi32), `strlen` (`read_machine_id_internal` geinlinet) | `"fallback-win-0000"` (ab `-O1` inline `movabs`), `0xCBF29CE484222325`, `0x100000001B3`, `0xBF58476D1CE4E5B9`, `rotl64(..., 7)` |
| `fn02` | Nur Parameter (`hwid`, `len`); kein externer State | keine | `0xDEAD0000BEEF`, `0x9E3779B97F4A7C15`, `0x2545F4914F6CDD1D`, `0x94D049BB133111EB`, `0xFF51AFD7ED558CCD`, `0xC4CEB9FE1A85EC53`, `rotl64(..., 11)` |
| `fn03` | `GetDiskFreeSpaceExA("C:\\")`, `GetVolumeInformationA("C:\\")`, schreibt `DiskMetrics *out` | keine (`read_disk_internal` geinlinet) | `"C:\\"`, Fallback `fs_id = 0x13572468`, `512` (Sektoren), `0x5851F42D4C957F2D` (`6364136223846793005`), `rotr64(..., 9)` |
| `fn04` | Nur Parameter (`total_bytes`, `free_bytes`, `fs_id`) | keine | `0x9E3779B1`, `0x85EBCA77`, `% 0xFFFFFFFB` (Magic-Mult `0x800000028000000D`), `0x00FF00FF`/`0xFF00FF00`, `0x45D9F3B` |
| `fn05` | Nur Parameter (`buf`, `len`, `disk_seed`), In-Place-Modifikation | keine | `rotl8`, `% 7` (Magic-Mult `0x2492492492492493`), `37`, `13` |
| `fn06` | `GetSystemInfo`, `GlobalMemoryStatusEx`, `GetDiskFreeSpaceExA("C:\\")`, Registry `CurrentVersion\CurrentBuild` & `CentralProcessor\0\ProcessorNameString` | `read_sys_resources_internal` (2× `read_reg_string_a`), `log2` (`sqrt` → `sqrtsd` ab `-O1`) | `.rdata`-Doubles: `2^-30` (`1/1024³`), `0.035`, `1.0`, `14.5`, `9.2`, `25.0`, Fallback `0.5`; FNV-32 `0x811C9DC5`/`0x01000193`; `% 7` (`0x24924925`) |
| `fn07` | Nur Parameter (`hwid`, `total_bytes`, Out-Pointer `out_crc`, `out_folded`) | keine | CRC32 `0xFFFFFFFF`, `0xEDB88320`, `0x9E3779B97F4A7C15`, `0xA5A55A5A3C3CC3C3`, `rotl64(..., 17)` |
| `fn08` | `GetComputerNameA`, `GetNativeSystemInfo`, `snprintf`, `strlen`, schreibt `out_buf` | keine (`read_host_pair_internal` geinlinet) | `"%s\|%s\|%s"`, `"0123456789ABCDEF"` (`.rdata`); `"Windows"`, `"x86_64"`, `"arm64"`, `"x86"`, `"unknown"` (ab `-O1` inline `movabs`/`mov`); `0x5A`, `19` |
| `fn09` | Wie `fn06` (CPU/RAM/PageSize/Disk/Registry) + Parameter `salt` | `read_sys_resources_internal` | `0xFFFFF`, `0x9E3779B9` (im Code u. a. `0x78DDE6E4`, `0x61C88647`), `0x45D9F3B`, `17`, `rotr64(..., 5)` |
| `fn10` | `SessionState *state` + liest `.bss` `g_cached_hwid_hash` (aus `fn01`) | keine (`reverse_bits32`, `popcount64` geinlinet) | `0x9E3779B97F4A7C15`, `0x2545F4914F6CDD1D`, LCG `0x19660D`/`0x3C6EF35F`, Bit-Reversal-Masken `0x55555555`..`0xFF00FF00`, Flags `0x01`/`0x02`/`0x04` |

*(Alle drei DLLs referenzieren in `fn01..fn10` denselben Satz von 10 Exporten; `NOINLINE` aus [sys_ops.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.h#L13-L17) gilt für `fn01..fn10` durchgängig.)*

---

## 2. Compiler-Optimierung (`-O0` vs. `-O1` vs. `-O2`, `USE_VMP_SDK VMP_TARGET_FN=7`)

Alle drei Builds in `_work_markers/` wurden mit identischen Makefile-Flags gebaut (`NOINLINE` auf `fn01..fn10` aktiv, `-g -fno-omit-frame-pointer -DUSE_VMP_SDK -DVMP_TARGET_FN=7`), nur `-O0` / `-O1` / `-O2` wurde variiert. `sdk_O1.dll` entspricht exakt dem Repo-Build `vmp_c_demo_sdk.dll` (identisch 137.291 B, `.text` = 9.376 B; `.edata` 8 B kürzer wegen Dateiname `sdk_O1.dll`).

### 2.1 Ungeschützte Builds: Größen, Inlining und Marker-Erhalt

| Funktion / Metrik | `-O0` (`sdk_O0.dll`) | `-O1` (`sdk_O1.dll`) | `-O2` (`sdk_O2.dll`) |
|---|---:|---:|---:|
| Dateigröße (Bytes) | 132.366 | 137.291 | 137.827 |
| Standard-Sections ohne `/N` Raw (B) | 20.480 | 17.920 | 17.920 |
| `/N`-Sections inkl. `/4` `.eh_frame` Raw (B) | 77.312 | 85.504 | 86.016 |
| `.text` (VSize / Raw B) | 11.312 / 11.776 | 9.376 / 9.728 | 9.312 / 9.728 |
| `.rdata` / `.idata` (VSize B) | 1.944 / 2.220 | 1.912 / 2.164 | 1.912 / 2.164 |
| `SizeOfImage` | `0x26000` | `0x28000` | `0x28000` |
| CRT-Importe (`math` / `string`) | 2 (`log2`, `sqrt`) / 3 (`+memset`) | 1 (`log2`) / 2 | 1 (`log2`) / 2 |
| `fn01` `code` / `non_nop` (B) | 260 / 259 | 323 / 308 | 346 / 293 (`span` 352) |
| `fn02` `code` / `non_nop` (B) | 288 / 288 | 198 / 190 | 254 / 189 (`span` 256) |
| `fn03` `code` / `non_nop` (B) | 157 / 156 | 276 / 276 | 268 / 261 (`span` 272) |
| `fn04` `code` / `non_nop` (B) | 248 / 248 | 151 / 151 | 126 / 126 (`span` 128) |
| `fn05` `code` / `non_nop` (B) | 277 / 276 | 167 / 167 | 171 / 164 (`span` 176) |
| `fn06` `code` / `non_nop` (B) | 501 / 501 | 375 / 370 | 401 / 385 (`span` 416) |
| **`fn07` `code` / `non_nop` (B)** | **400 / 400** (110 Insn., 0 B NOP) | **310 / 279** (88 Insn., 31 B NOP) | **308 / 272** (91 Insn., 36 B NOP; `span` 320 inkl. 12 B Tail) |
| `fn08` `code` / `non_nop` (B) | 615 / 614 | 568 / 529 | 523 / 486 (`span` 528) |
| `fn09` `code` / `non_nop` (B) | 330 / 330 | 198 / 198 | 205 / 201 (`span` 208) |
| `fn10` `code` / `non_nop` (B) | 508 / 508 (`span` 519) | 419 / 404 (`span` 459) | 382 / 368 (`span` 384) |
| Summe `fn01..fn10` (`code` / `non_nop`) | 3.584 / 3.580 | 2.985 / 2.872 | 2.984 / 2.745 |
| Standalone-Helfer (B) | 2.357 (alle 11 Helfer + `DllMain` 52) | 943 (`DllMain` 32, `read_reg` 307, `read_sys` 604) | 857 (`DllMain` 64, `*.constprop.0`: 256 & 537) |
| `fn07` Marker-Aufrufe | **erhalten, indirekt:** `mov rax, [rip+...]; call rax` (`0x2489`/`0x2490` & `0x25c4`/`0x25cb`) | **erhalten, direkt:** `call QWORD PTR [rip+...]` (`0x1e40` & `0x1f10`) | **erhalten, direkt:** `call QWORD PTR [rip+...]` (`0x1e5f` & `0x1f30`) |

*Warum `fn01` und `fn03` bei `-O0` kleiner sind:* `read_machine_id_internal` (175 B) und `read_disk_internal` (309 B) werden bei `-O0` nicht geinlinet, sodass der Code in eigenen Funktionen liegt. Außerdem ruft `fn07` bei `-O0` innerhalb des markierten Bereichs `rotl64` (44 B) per `call` auf. Bei `-O2` richtet GCC `fn01..fn10` auf 16-Byte-Grenzen aus (`0x17e0`, `0x1940`, ..., `0x1e20`, ..., `0x2240`).

### 2.2 Reaktion von VMProtect (`protect.sh`, `OPT_PACK=0`, Options=`332288`)

| Optimierung | CLI-Marker-Zeile | Input (B) | Output (B) | `.text` V/R (B) | `.vmp0` V/R (B) | `.vmp1` V/R (B) | `.vmp2` V/R (B) | `EntryPoint` (`.vmp2`) | `fn07`-Export-RVA (`.text`) |
|---|---|---:|---:|---:|---:|---:|---:|---|---|
| `-O0` | `Lade [V] 180002490 VMProtectMarker "fn07_fold_hwid_and_disk"` | 132.366 | 2.078.720 | 11.312 / 11.776 | 1.651.520 / 1.651.712 | 200 / 512 | 403.364 / 403.456 | `0x1d92dc` | `0x2448` (unverändert) |
| `-O1` | `Lade [V] 180001E40 VMProtectMarker "fn07_fold_hwid_and_disk"` | 137.291 | 2.078.720 | 9.376 / 9.728 | 1.650.381 / 1.650.688 | 200 / 512 | 406.792 / 407.040 | `0x1bbc87` | `0x1e01` (unverändert) |
| `-O2` | `Lade [V] 180001E5F VMProtectMarker "fn07_fold_hwid_and_disk"` | 137.827 | 2.068.992 | 9.312 / 9.728 | 1.645.254 / 1.645.568 | 200 / 512 | 402.424 / 402.432 | `0x1dc8d2` | `0x1e20` (unverändert) |

**Bewertung:**
- In allen drei Optimierungsstufen wurde der Marker in `fn07` sauber erkannt und `rc=0` ohne Warnungen erreicht — selbst bei `-O0` mit indirektem `call rax` und `call rotl64` innerhalb des Markers.
- Die `.text`-Raw-Größe der ungeschützten DLL bleibt bei `OPT_PACK=0` vollständig erhalten (anders als in `dist_win/` mit `OPT_PACK=1`, wo `.text` RawSize = 0 wird).
- Die Output-Differenz zwischen `-O0`, `-O1` und `-O2` (9.728 B = ~0,47 % bei 2,07 MB) liegt **in derselben Größenordnung wie die Lauf-zu-Lauf-Randomisierung** von VMProtect (~7,7–8,7 KB, siehe Abschnitt 3.1/3.2). Die Wahl von `-O0`/`-O1`/`-O2` verändert bei einem einzelnen kleinen Marker somit primär `.text` und die Marker-Adresse, nicht spürbar die Gesamtgröße der geschützten DLL.

---

## 3. Schutzmodi & Marker-Anzahl (`OPT_PACK=0`, Options=`332288`)

Alle Läufe verwendeten `OPT_PACK=0`, `OPT_IMPORT_PROTECTION=1`, `OPT_MEMORY_PROTECTION=1`, `OPT_RESOURCE_PROTECTION=1`, `OPT_STRIP_DEBUG_INFO=1`, sonst 0 (`Options=332288`), `KEEP_CONFIG_FILES=0`. In **allen** Läufen sind die Section-Flags identisch: `.vmp0` = `0x60000020` (RX), `.vmp1` = `0xc0000040` (RW, stets VSize=200 / Raw=512 B), `.vmp2` = `0x68000060` (**RX** + `MEM_NOT_PAGED`, `CNT_CODE | CNT_INITIALIZED_DATA | MEM_NOT_PAGED | MEM_EXECUTE | MEM_READ` — kein `MEM_WRITE`). Auch die Import-Tabelle bleibt in allen Läufen identisch bei **10 Einträgen / 15 Funktionen** (ohne `VMProtectSDK64.dll`; `KERNEL32.dll` 3× gelistet).

### 3.1 Wichtiger Befund: `COMPILATION_MODE` in `protect.sh` ist bei expliziten SDK-Markern wirkungslos

In den direkten `protect.sh`-Läufen auf `vmp_c_demo_sdk.dll` und `vmp_c_demo_sdk_all.dll` blieben die von `fn:compilationType()` gemeldeten Typen **trotz `fn:setCompilationType(MODE_NUM)` unverändert** — selbst bei `COMPILATION_MODE=mutation`, `virtualization` oder `ultra`:

| Test | Input / `COMPILATION_MODE` | CLI-`Lade`-Typ | Lua-Ausgabe nach `setCompilationType()` | Gesamtgröße (B) | Δ vs. 0M (B) | `.vmp0` Raw (B) | `.vmp2` Raw (B) | `EntryPoint` |
|---|---|---|---|---:|---:|---:|---:|---|
| `0M` | `vmp_c_demo.dll` / `keep` | *(0 Marker)* | `Erkannte Marker/Funktionen=0` | 2.058.240 | 0 | 1.636.352 | 401.408 | `0x1d4178` |
| `1M keep` | `sdk.dll` / `keep` | `[V]` | `[1] -> virtualization` | 2.065.920 | +7.680 | 1.644.544 | 400.384 | `0x1b08c8` |
| `1M virt r1` | `sdk.dll` / `virtualization` | `[V]` | `[1] -> virtualization` | 2.071.552 | +13.312 | 1.647.104 | 403.456 | `0x1e45ce` |
| `1M virt r2` | `sdk.dll` / `virtualization` | `[V]` | `[1] -> virtualization` | 2.073.600 | +15.360 | 1.648.128 | 404.480 | `0x1c9ace` |
| `1M mut` | `sdk.dll` / `mutation` | `[V]` | **`[1] -> virtualization`** (No-Op!) | 2.066.432 | +8.192 | 1.644.544 | 400.896 | `0x1b0ceb` |
| `1M ultra` | `sdk.dll` / `ultra` | `[V]` | **`[1] -> virtualization`** (No-Op!) | 2.064.896 | +6.656 | 1.643.520 | 400.384 | `0x1cca2b` |
| `10M keep r1` | `sdk_all.dll` / `keep` | `5M/4V/1U` | `5M/4V/1U` | 2.116.096 | +57.856 | 1.690.112 | 403.968 | `0x1b0886` |
| `10M keep r2` | `sdk_all.dll` / `keep` | `5M/4V/1U` | `5M/4V/1U` | 2.107.392 | +49.152 | 1.684.480 | 400.896 | `0x1f50bc` |
| `10M virt` | `sdk_all.dll` / `virtualization` | `5M/4V/1U` | **`5M/4V/1U`** (No-Op!) | 2.111.488 | +53.248 | 1.687.552 | 401.920 | `0x1c0f57` |
| `10M mut` | `sdk_all.dll` / `mutation` | `5M/4V/1U` | **`5M/4V/1U`** (No-Op!) | 2.115.072 | +56.832 | 1.688.576 | 404.480 | `0x1d93b5` |
| `10M ultra` | `sdk_all.dll` / `ultra` | `5M/4V/1U` | **`5M/4V/1U`** (No-Op!) | 2.114.560 | +56.320 | 1.688.064 | 404.480 | `0x1fdb08` |

**Diagnose-Nachweis (Lua- und XML-Test auf `vmp_c_demo_sdk.dll`):**
- `CompilationType.Virtualization = 0`, `Mutation = 1`, `Ultra = 2` existieren korrekt; `fn:setCompilationType(1)`, `fn:setCompilationType(CompilationType.Mutation)` und `fn:setCompilationType(2)` liefern alle `ok=true, err=nil`, lassen `fn:compilationType()` auf `VMProtectMarker` (`type=4`) aber durchgehend auf `0` stehen.
- Auch ein XML-Override `<Procedure MapAddress="VMProtectMarker &quot;fn07_fold_hwid_and_disk&quot;" Options="0" CompilationType="1"/>` ließ `ct=0` unverändert.
- **Lauf-zu-Lauf-Varianz (Randomisierung):** Identische Wiederholungsläufe differieren um **2.048 B** (1 Marker: `2.071.552` vs. `2.073.600`, bzw. `1M keep` = `2.065.920` → bis **7.680 B** Spannweite!) bzw. **8.704 B** (10 Marker: `2.116.096` vs. `2.107.392`). Alle Differenzen der `10M`-Override-Läufe liegen komplett innerhalb dieser Varianz!

### 3.2 Echter Modus-Vergleich (Quellcode-Varianten in `_work_markers/` & generisches `VMProtectBegin`)

Um die **tatsächliche** Wirkung von Mutation vs. Virtualization vs. Ultra messbar zu machen, wurden temporäre Kopien von `sys_ops.c` in `_work_markers/` kompiliert (Originaldateien unverändert): (a) `fn07` mit generischem `VMProtectBegin(...)` (überschreibbar per `protect.sh`!) sowie (b) `fn07` bzw. alle 10 Funktionen explizit auf `M`, `V` oder `U` gesetzt.

| Variante | Mechanismus | CLI-Typ → Lua-Typ | Input (B) | Output (B) | Δ vs. 0M (B) | `.vmp0` Raw (B) | Δ `.vmp0` vs. 0M | `.vmp2` Raw (B) | `EntryPoint` |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `0M` (`vmp_c_demo.dll`) | keine Marker | — | 135.741 | 2.058.240 | 0 | 1.636.352 | 0 | 401.408 | `0x1d4178` |
| `fn07_src_mut` | `VMP_BEGIN_MUT` | `[M]` → `mutation` | 137.791 | 2.061.824 | +3.584 | 1.638.400 | +2.048 | 402.432 | `0x1c1fc5` |
| `fn07_begin_mut` | `VMProtectBegin` + `mutation` | `[V]` → **`mutation`** | 137.796 | 2.067.456 | +9.216 | 1.645.056 | +8.704 | 401.408 | `0x1d653d` |
| `fn07_begin_virt` | `VMProtectBegin` + `virtualization` | `[V]` → **`virtualization`** | 137.796 | 2.071.552 | +13.312 | 1.647.104 | +10.752 | 403.456 | `0x1d2d0a` |
| `fn07_begin_ultra` | `VMProtectBegin` + `ultra` | `[V]` → **`ultra`** | 137.796 | 2.066.432 | +8.192 | 1.644.544 | +8.192 | 400.896 | `0x1dea36` |
| `fn07_src_ultra` | `VMP_BEGIN_ULTRA` | `[U]` → `ultra` | 137.806 | 2.074.112 | +15.872 | 1.651.712 | +15.360 | 401.408 | `0x1b39d6` |
| `all_src_mut` (10× M) | `10× VMP_BEGIN_MUT` | `10× [M]` → `mutation` | 141.375 | **2.060.288** | **+2.048** | **1.637.888** | **+1.536** | 400.384 | `0x1f52b4` |
| `sdk_all` (5M/4V/1U) | gemischt (Original) | `5M/4V/1U` | 141.297 | **2.107.392–2.116.096** | **+49.152–+57.856** | **1.684.480–1.690.112** | **+48.128–+53.760** | 400.896–403.968 | `0x1b0886` / `0x1f50bc` |
| `all_src_virt` (10× V) | `10× VMP_BEGIN_VIRT` | `10× [V]` → `virtualization` | 141.387 | **2.174.976** | **+116.736** | **1.748.992** | **+112.640** | 403.968 | `0x1ce2af` |
| `all_src_ultra` (10× U) | `10× VMP_BEGIN_ULTRA` | `10× [U]` → `ultra` | 141.389 | **2.253.824** | **+195.584** | **1.831.424** | **+195.072** | 400.384 | `0x1e994c` |

**Interpretation:**
- Bei **einem** kleinen Marker (`fn07`, 279 B realer Code) überlappt der Modus-Unterschied teilweise mit der ~8-KB-Randomisierung von `.vmp0`/`.vmp2`.
- Bei **10 Markern** trennen sich die Modi eindeutig in `.vmp0` (`.vmp2` bleibt rund um 400–404 KB konstant, da dort vor allem die gemeinsame VM/Loader-Infrastruktur liegt):
  - **Mutation (10× M):** nahezu kostenlos (**+1,5 KB `.vmp0`** über 0 Markern).
  - **Mixed (5M/4V/1U):** **+48–54 KB `.vmp0`** (~10–11 KB pro virtualisierter/Ultra-Funktion).
  - **Virtualization (10× V):** **+113 KB `.vmp0`** (~11,3 KB/Funktion im Mittel).
  - **Ultra (10× U):** **+195 KB `.vmp0`** (~19,5 KB/Funktion, also +82 KB über reinem Virtualization).

### 3.3 Verhalten bei 0 Markern (`vmp_c_demo.dll`) und CLI-Ausgaben

- **0 Marker:** `protect.sh` bricht **nicht** ab (`rc=0`). Das CLI loggt:
  - `[Skript] [Lua] Options=332288 | Erkannte Marker/Funktionen=0 | Modus=keep`
  - `[Warnung] Functions for protection not selected`
  - Trotzdem werden `.vmp0` (1.636.352 B), `.vmp1` (512 B) und `.vmp2` (401.408 B) angelegt und `AddressOfEntryPoint` nach `.vmp2` (`0x1d4178`) umgeleitet — der Basis-Overhead (~1,92 MB) entsteht allein durch die globalen Optionen (`ImportProtection`, `MemoryProtection`, `ResourceProtection`, Demo-Runtime-Stubs).
- **1 Marker (`sdk`):** `Lade [V] 180001E40 VMProtectMarker "fn07_fold_hwid_and_disk"`, keine Warnungen.
- **10 Marker (`sdk_all`):** Alle 10 Marker erkannt (`18000183E`, `1800019A4`, `180001AA3`, `180001BCA`, `180001C9F`, `180001D4D`, `180001F0A`, `180002029`, `18000224E`, `180002335`), keine Warnungen.

### 3.4 Export-RVAs von `fn01..fn10` (alle Schutzläufe)

In **sämtlichen** geschützten Varianten (Task 2: `-O0/-O1/-O2`; Task 3: `0M`, `1M`, `10M`, alle `protect.sh`-Modi sowie alle Quellcode-Varianten `M/V/U` und `VMProtectBegin`) bleiben alle 10 Export-RVAs **identisch zu den ungeschützten Ausgangs-DLLs und zeigen weiterhin in `.text`** — es findet **keine** Umleitung der Export-Tabelle nach `.vmp0`/`.vmp1`/`.vmp2` statt:

| Export | `vmp_c_demo.dll` (`0M`, auch geschützt) | `vmp_c_demo_sdk.dll` (`1M`, auch geschützt) | `vmp_c_demo_sdk_all.dll` (`10M`, auch geschützt) | Section (geschützt) |
|---|---|---|---|---|
| `fn01_fetch_and_store_hwid` | `0x182f` | `0x182f` | `0x182f` | `.text` |
| `fn02_hash_hwid_param` | `0x1972` | `0x1972` | `0x1979` | `.text` |
| `fn03_fetch_disk_into_struct` | `0x1a38` | `0x1a38` | `0x1a85` | `.text` |
| `fn04_mix_disk_params` | `0x1b4c` | `0x1b4c` | `0x1bad` | `.text` |
| `fn05_derive_hwid_key_inplace` | `0x1be3` | `0x1be3` | `0x1c6c` | `.text` |
| `fn06_fetch_system_score` | `0x1c8a` | `0x1c8a` | `0x1d34` | `.text` |
| `fn07_fold_hwid_and_disk` | `0x1e01` | `0x1e01` | `0x1ecb` | `.text` |
| `fn08_fetch_and_scramble_hostinfo` | `0x1f07` | `0x1f37` | `0x1ff7` | `.text` |
| `fn09_fetch_cpu_ram_fingerprint` | `0x212f` | `0x216f` | `0x2236` | `.text` |
| `fn10_update_session_state` | `0x21f5` | `0x2235` | `0x2313` | `.text` |
| **`AddressOfEntryPoint`** | `0x11f0` → `0x1d4178` | `0x11f0` → `0x1b08c8`..`0x1e45ce` | `0x11f0` → `0x1b0886`..`0x1fdb08` | `.text` → **`.vmp2`** |
