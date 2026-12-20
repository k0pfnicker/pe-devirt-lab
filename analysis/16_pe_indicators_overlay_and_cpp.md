# Statische Struktur-Indikatoren, MinGW-COFF-Overlay & C++-Vergleich (Welle 6)

Rein deskriptive, statische Strukturanalyse aller vorhandenen PE-/ELF-Artefakte sowie temporärer Vergleichs-Fixtures in `analysis/_work_w6_sections/` (direkt via `x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-g++`, `x86_64-w64-mingw32-strip` und `vmprotect_con`, ohne `protect.sh`). Keine Laufzeittests, **kein** VMProtect-Disassembly, keine Umgehungs- oder Evasion-Anleitungen, keine Änderungen an Projektdateien, `dist/`, `dist_win/` oder Berichten `00`–`14`.

---

## 1. Struktur-Indikatoren-Matrix (ungeschützt vs. `Pack=0` vs. `Pack=1`)

Für die `Pack=0`-Spalten wurden je ein temporärer `Options=332288 / CompressionMode=0`-Lauf für `vmp_c_demo_sdk.dll` (`2.067.968 B`) und `libvmp_c_demo_sdk.so` (`1.782.528 B`) erzeugt. `hi4K` = Anteil der 4-KB-Blöcke über die **gesamte** Datei mit Shannon-Entropie `H ≥ 7,90`.

### 1.1 Windows PE32+ (`.dll`)

| Artefakt | Größe (B) | Secs / `Raw=0` | `Img/File` | Max `VS/Raw` | `EP` (1. Sec?) | `MEM_NOT_PAGED` | Import-DLLs / Dups | `TLS`-CBs | `Exp` / `IAT` | `hi4K` (ges.) | `CS_OK` | COFF-Overlay |
| --- | ---: | :---: | ---: | --- | --- | --- | --- | --- | --- | ---: | :---: | ---: |
| `vmp_c_demo.dll` | 135.741 | `20` / `1` (`.bss`) | 1,21× | 0,99 (`.debug_info`) | `.text` (ja) | – | `8` / keine | `2` (`.text`, `.text`) | `.edata` / `.idata` | `0/34` (0,0 %) | ja | 31.293 B |
| `vmp_c_demo_sdk.dll` | 137.291 | `20` / `1` (`.bss`) | 1,19× | 1,00 (`.debug_line_str`) | `.text` (ja) | – | `9` / keine | `2` (`.text`, `.text`) | `.edata` / `.idata` | `0/34` (0,0 %) | ja | 32.331 B |
| `vmp_c_demo_sdk_all.dll` | 141.297 | `20` / `1` (`.bss`) | 1,16× | 1,00 (`.debug_line_str`) | `.text` (ja) | – | `9` / keine | `2` (`.text`, `.text`) | `.edata` / `.idata` | `0/35` (0,0 %) | ja | 32.753 B |
| `sdk_p0.dll` (`Pack=0`) | 2.067.968 | `14` / `1` (`.bss`) | 1,02× | 1,00 (`.vmp0`) | **`.vmp2` (nein)** | **`.vmp2`** | `10` / **`kernel32.dll` ×3** | **`3` (`.vmp2`, `.text`×2)** | `.edata` / **`.vmp1`** | `3/505` (0,6 %) | ja | **0 B** |
| `sdk_protected.dll` (`Pack=1`) | 1.108.992 | `14` / **`11`** | **2,54×** | 1,00 (`.vmp2`) | **`.vmp2` (nein)** | **`.vmp2`** | `10` / **`kernel32.dll` ×3** | **`3` (`.vmp2`, `.text`×2)** | **`.vmp2`** / **`.vmp1`** | **`168/271` (62,0 %)** | ja | **0 B** |
| `sdk_all_protected.dll` (`Pack=1`) | 1.164.800 | `14` / **`11`** | **2,50×** | 1,00 (`.vmp2`) | **`.vmp2` (nein)** | **`.vmp2`** | `10` / **`kernel32.dll` ×3** | **`3` (`.vmp2`, `.text`×2)** | **`.vmp2`** / **`.vmp1`** | **`182/285` (63,9 %)** | ja | **0 B** |

### 1.2 Linux ELF64 (`.so`)

| Artefakt | Größe (B) | `LOAD` / `Fsz=0` | `SH` | `Mem/File` | `e_entry` | `DT_NEEDED` | `UND`-Dups (`.dynsym`) | `GOT`-Seg | `hi4K` (ges.) |
| --- | ---: | :---: | ---: | ---: | --- | ---: | --- | --- | ---: |
| `libvmp_c_demo.so` | 47.448 | `4` / `0` | 36 | 0,20× | `-` (`0x0`) | 2 | `0` (32) | `LOAD[3]` | `0/12` (0,0 %) |
| `libvmp_c_demo_sdk.so` | 48.112 | `4` / `0` | 36 | 0,21× | `-` (`0x0`) | 3 | `0` (37) | `LOAD[3]` | `0/12` (0,0 %) |
| `libvmp_c_demo_sdk_all.so` | 50.120 | `4` / `0` | 36 | 0,22× | `-` (`0x0`) | 3 | `0` (39) | `LOAD[3]` | `0/13` (0,0 %) |
| `sdk_p0.so` (`Pack=0`) | 1.782.528 | **`8`** / `0` | **`4`** | 1,00× | **`LOAD[5]` (`0x18b118`)** | **`5`** | **`35`** (130) | **`LOAD[6]`** | `0/436` (0,0 %) |
| `sdk_protected.so` (`Pack=1`) | 938.352 | **`8`** / **`4`** | **`4`** | **2,57×** | **`LOAD[5]` (`0x1872f3`)** | **`5`** | **`35`** (130) | **`LOAD[6]`** | **`156/230` (67,8 %)** |

**Trennung zwischen `Pack=0`- und `Pack=1`-Merkmalen:**
- **Bereits bei `Pack=0` sichtbar:** `EP` außerhalb `.text`/`0x0`, `MEM_NOT_PAGED` auf `.vmp2`, 3× `KERNEL32.dll` (PE) bzw. 35 `UND`-Duplikate (ELF), zusätzlicher `TLS`-Callback in `.vmp2`, `IAT` in `.vmp1` bzw. `GOT` in `LOAD[6]`, `SH` `36 → 4`, COFF-Overlay `→ 0 B`.
- **Typisch erst für `Pack=1`:** `Raw=0`-Sections (`1 → 11` in PE, `0 → 4` `PT_LOAD` in ELF), hohes `SizeOfImage/FileSize` bzw. `Mem/File` (`~2,5×`), Export-Directory nach `.vmp2`, hoher `hi4K`-Anteil (`62–68 %` statt `0,0–0,6 %`).

---

## 2. MinGW-COFF-Overlay (Offset, Inhalt, `--file-alignment` & `strip`)

Alle drei ungeschützten MinGW-DLLs hängen unmittelbar hinter dem letzten Section-`RawEnd` ein exakt bündiges **COFF-Overlay** an (`Symtab = NumberOfSymbols × 18 B` + `COFF-Stringtable`, beginnend mit 4-Byte-Längenfeld). In `sdk_strip_all.dll` bleibt nach `strip -s` ein winziges 14-Byte-Reststück zurück.

| Datei | Größe (B) | `RawEnd` = `SymPtr` | Overlay (B) | Aufteilung (`Symtab` + `Strtab`) | `NumSyms` (`prim + aux`, `long`) | `strtab`-Strings | Storage-Classes (`prim`) |
| --- | ---: | --- | ---: | --- | --- | ---: | --- |
| `vmp_c_demo.dll` | 135.741 | `0x19800` | **31.293** | `25.596` + `5.697` *(exakt)* | `1.422` (`966 + 456`, `396`) | 259 | `C_FILE: 38`, `C_EXT: 226`, `C_STAT: 700`, `C_WEAK_EXT: 2` |
| `vmp_c_demo_sdk.dll` | 137.291 | `0x19a00` | **32.331** | `26.460` + `5.871` *(exakt)* | `1.470` (`1.002 + 468`, `402`) | 265 | `C_FILE: 40`, `C_EXT: 232`, `C_STAT: 728`, `C_WEAK_EXT: 2` |
| `vmp_c_demo_sdk_all.dll` | 141.297 | `0x1a800` | **32.753** | `26.784` + `5.969` *(exakt)* | `1.488` (`1.020 + 468`, `406`) | 269 | `C_FILE: 40`, `C_EXT: 236`, `C_STAT: 742`, `C_WEAK_EXT: 2` |
| `sdk_fa4096.dll` *(`--file-alignment,4096`)* | 192.075 | **`0x27000`** | **32.331** | `26.460` + `5.871` *(exakt)* | `1.470` (`1.002 + 468`, `402`) | 265 | identisch zu `sdk.dll` |
| `sdk_strip_dbg.dll` *(`--strip-debug`)* | 45.109 | `0x4c00` | **25.653** | `20.088` + `5.565` *(exakt)* | `1.116` (`825 + 291`, `265`) | 245 | **`C_FILE: 0`**, `C_EXT: 232`, `C_STAT: 591`, `C_WEAK_EXT: 2` |
| `sdk_strip_all.dll` *(`strip -s`)* | 19.470 | `0x4c00` | **`14`** | `0` + **`14`** | `0` | 1 | – *(Rest: `0e 00 00 00 ".eh_frame\0"`!)* |

**Beobachtungen:**
- **`-Wl,--file-alignment,4096`** bläht die Datei um `+54.784 B` Section-Alignment-Padding auf und verschiebt `SymPtr` auf `0x27000`, lässt das COFF-Overlay selbst jedoch **byte-genau unverändert** (`32.331 B`).
- **`--strip-debug`** löscht die 9 `.debug_*`-Sections und alle 40 `C_FILE`-Einträge (`−137` `C_STAT`-Symbole), lässt aber noch **25.653 B** COFF-Symboltabelle stehen.
- **`strip -s`** entfernt alle `1.470` Symbole (`NumSyms = 0`), behält aber bei `SymPtr = 0x4c00` eine **14-Byte-Minimal-Stringtable** (`b'\x0e\x00\x00\x00.eh_frame\x00'`), damit der Section-Name `/4` weiter auf `.eh_frame` aufgelöst werden kann (vgl. `.eh_frame` → `.eh_fram` in [05_pe_details_and_entropy_profile.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/05_pe_details_and_entropy_profile.md)).

---

## 3. C++ (`std::string` + `try/catch`) vs. reines C (`Pack=0` & `Pack=1`)

Fixture: unverändertes `sys_ops.c` (`-DUSE_VMP_SDK -DVMP_TARGET_FN=7`, C11-Objekt) gelinkt mit einem minimalen C++17-Wrapper `cpp_wrap.cpp` (exportiert `cpp_run_demo` mit `std::string`, `std::runtime_error`, `try/catch`, ruft `fn02` und `fn07` auf) per `x86_64-w64-mingw32-g++` — einmal **statisch** (`-static-libgcc -static-libstdc++`), einmal **dynamisch** gegen `libstdc++-6.dll`/`libgcc_s_seh-1.dll`.

| Artefakt | Größe (B) | `.pdata` Eintr. (`B`, Aufteilung) | `.xdata` (`VS/Raw`) | `.eh_fram(e)` (`VS/Raw`) | `.vmp0` (`VS/Raw`) | `.vmp2` (`VS/Raw`) | Importe (Deskr. / APIs) | Zusätzliche Import-DLLs ggü. C |
| --- | ---: | --- | --- | --- | --- | --- | :---: | --- |
| `c_orig` (`sdk.dll`) | 137.291 | `49` (`588`, `.text:49`) | `492/512` | `4/512` | – | – | `9 / 41` | *(Basis)* |
| `c_p0` (`Pack=0`) | 2.067.968 | `1.046` (`12.552`, `49/972/25`) | `492/512` | `4/512` | `1.645.409 / 1.645.568` | `401.320 / 401.408` | `10 / 15` | `KERNEL32.dll` ×3 |
| `c_p1` (`Pack=1`) | 1.108.992 | `1.046` (`12.552`, `49/972/25`) | `492/0` | `4/0` | `1.644.935 / 0` | `1.106.248 / 1.106.432` | `10 / 15` | `KERNEL32.dll` ×3 |
| `cpp_stat_orig` | **2.218.350** *(16,2×)* | **`798`** (`9.576`, `.text:798`) | **`8.148/8.192`** | `4/512` | – | – | `13 / 69` | `crt-convert`, `crt-environment`, `crt-utility`, **`libwinpthread-1.dll`** |
| `cpp_stat_p0` (`Pack=0`) | 2.226.176 *(100 %)* | **`1.795`** (`21.540`, `798/972/25`) | `8.148/8.192` | `4/512` | `1.647.164 / 1.647.616` | `412.548 / 412.672` | `14 / 19` | alle 4 bleiben (je 1 API) + `KERNEL32` ×3 |
| **`cpp_stat_p1` (`Pack=1`)** | **1.257.984** *(**56 %**!)* | **`1.795`** (`21.540`, `798/972/25`) | `8.148/0` | `4/0` | `1.647.114 / 0` | `1.255.188 / 1.255.424` | `14 / 19` | alle 4 bleiben + `KERNEL32` ×3 |
| `cpp_dyn_orig` | 200.596 | `50` (`600`, `.text:50`) | `560/1.024` | `4/512` | – | – | `11 / 57` | **`libgcc_s_seh-1.dll`**, **`libstdc++-6.dll`** |
| `cpp_dyn_p0` (`Pack=0`) | 2.075.648 *(1.034 %)* | `1.047` (`12.564`, `50/972/25`) | `560/1.024` | `4/512` | `1.647.411 / 1.647.616` | `404.356 / 404.480` | `12 / 17` | beide bleiben (je 1 API) + `KERNEL32` ×3 |
| `cpp_dyn_p1` (`Pack=1`) | 1.144.832 *(570 %)* | `1.047` (`12.564`, `50/972/25`) | `560/0` | `4/0` | `1.646.215 / 0` | `1.142.100 / 1.142.272` | `12 / 17` | beide bleiben + `KERNEL32` ×3 |

*(Aufteilung bei `.pdata` in geschützten Läufen jeweils `.text / .vmp0 / .vmp2`.)*

**Wichtige Befunde:**
- **SEH statt DWARF-`.eh_frame`:** Auch bei C++ mit `try/catch` bleibt `.eh_frame`/`.eh_fram` bei `VS = 4 B` (vier Null-Bytes); die gesamte C++-Ausnahme-Metadatenlast liegt in **`.pdata`** (`49 → 798` statisch bzw. `50` dynamisch) und **`.xdata`** (`492 → 8.148 B` statisch bzw. `560 B` dynamisch).
- **VMProtect-eigener `.pdata`-Anteil ist exakt konstant:** In allen 6 geschützten Läufen (`c`, `cpp_stat`, `cpp_dyn`, `Pack=0` und `Pack=1`) fügt VMProtect identisch **`972` `.vmp0`- + `25` `.vmp2`-Einträge = `997` Einträge** hinzu.
- **Statische `libstdc++` unter `Pack=1`:** Obwohl `cpp_stat_orig` **`+2.081.059 B`** größer als `c_orig` ist, liegt `cpp_stat_p1` nur **`+148.992 B`** über `c_p1` — und ist damit sogar **43 % kleiner als das ungeschützte C++-Original** (`56 %`), während `.vmp0` bei beiden C++-Varianten (`1,646–1,647 MB`) praktisch gleich groß bleibt wie in reinem C (`1,645 MB`).
- **Sichtbare C++-Laufzeit-Importe:** Sowohl statische (`libwinpthread-1.dll`, `crt-convert/environment/utility`) als auch dynamische (`libstdc++-6.dll`, `libgcc_s_seh-1.dll`) Abhängigkeiten bleiben unter `ImportProtection=1` mit je 1 Platzhalter-API sichtbar.
