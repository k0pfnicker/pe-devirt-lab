# Linux-ELF-Tiefenanalyse: `.dynamic`, Relocations, `.dynsym`, Hardening & Komprimierbarkeit (Welle 4)

Rein statische Analyse (`readelf` + eigener Python-Stdlib-ELF64-Parser) von `libvmp_c_demo.so`, `libvmp_c_demo_sdk.so`, `libvmp_c_demo_sdk_all.so`, `dist/libvmp_c_demo_sdk_protected.so` (`Pack=1`, `Options="332544"`) sowie einem temporär in `_work_w4_sections/` direkt über `vmprotect_con` (ohne `protect.sh`) erzeugten `Pack=0`-Lauf (`Options="332288"`, `CompressionMode="0"`, `VMCodeSectionName=".vmp"`, `VMExecutorCount="1"`):
- `libvmp_c_demo_sdk_pack0.so`: **1.778.384 B** (`e_entry = 0x18d189`, `PH = 12`, `SH = 4`, erkannter Marker `[V] 00001D4D "fn07_fold_hwid_and_disk"`).

Keine Laufzeittests, **kein** VMProtect-Disassembly, keine Änderungen an Projektdateien, `dist/`, `dist_win/` oder Berichten `01`–`09`.

---

## 1. `.dynamic` (`PT_DYNAMIC`) im Vergleich

`PT_DYNAMIC` wandert von `LOAD[3]` (`0x4dd8` / `0x4df8`, `464–496 B` inkl. 4 Reserve-`DT_NULL`-Slots) nach `LOAD[7]` (`RW-`): in `sdk_pack0` auf `0x1b5fd0` (`480 B` = 30 Slots), in `sdk_pack1` auf `0x252e90` (`448 B` = 28 Slots).

| Tag | `demo` | `sdk` | `sdk_all` | `sdk_pack0` (`Pack=0`) | `sdk_pack1` (`Pack=1`) |
| --- | --- | --- | --- | --- | --- |
| `DT_NEEDED` | `libm.so.6`, `libc.so.6` (2) | `libVMProtectSDK64.so`, `libm.so.6`, `libc.so.6` (3) | wie `sdk` (3) | `libm.so.6`, `libc.so.6`, `libdl.so.2`, `libstdc++.so.6`, `libgcc_s.so.1` (5) | identisch zu `sdk_pack0` (5) |
| `DT_RUNPATH` | *(fehlt)* | `.../VMProtectDemo/Lib/Linux` | wie `sdk` | erhalten | erhalten |
| `DT_INIT` | `0x1000` (`LOAD[1]`) | `0x1000` (`LOAD[1]`) | `0x1000` (`LOAD[1]`) | **`0x1a5b27`** (`LOAD[5]`) | **`0x171061`** (`LOAD[5]`) |
| `DT_FINI` | `0x22a4` (`LOAD[1]`) | `0x2324` (`LOAD[1]`) | `0x2488` (`LOAD[1]`) | **`0x17bea5`** (`LOAD[5]`) | **`0x23fb41`** (`LOAD[5]`) |
| `DT_INIT_ARRAY` / `SZ` | `0x4de8` / `8 B` (`LOAD[3]`) | `0x4dc8` / `8 B` (`LOAD[3]`) | `0x4dc8` / `8 B` | `0x4dc8` / `8 B` (`0x1240`) | `0x4dc8` / `8 B` *(nur virtuell!)* |
| `DT_FINI_ARRAY` / `SZ` | `0x4df0` / `8 B` (`LOAD[3]`) | `0x4dd0` / `8 B` (`LOAD[3]`) | `0x4dd0` / `8 B` | `0x4dd0` / `8 B` (`0x11f0`) | `0x4dd0` / `8 B` *(nur virtuell!)* |
| `DT_GNU_HASH` | `0x2d0` (`LOAD[0]`) | `0x2d0` (`LOAD[0]`) | `0x2d0` (`LOAD[0]`) | `0x1b01e0` (`LOAD[7]`) | `0x24d280` (`LOAD[7]`) |
| `DT_HASH` | *(fehlt)* | *(fehlt)* | *(fehlt)* | *(fehlt)* | *(fehlt)* |
| `DT_SYMTAB` / `DT_SYMENT` | `0x320` / `24` (`LOAD[0]`) | `0x320` / `24` (`LOAD[0]`) | `0x320` / `24` | `0x1b022c` / `24` (`LOAD[7]`) | `0x24d2cc` / `24` (`LOAD[7]`) |
| `DT_STRTAB` / `DT_STRSZ` | `0x620` / `558 B` (`LOAD[0]`) | `0x698` / `690 B` (`LOAD[0]`) | `0x6c8` / `733 B` | `0x1b0e5c` / `1.433 B` (`LOAD[7]`) | `0x24defc` / `1.433 B` (`LOAD[7]`) |
| `DT_PLTGOT` | `0x4fe8` (`LOAD[3]`) | `0x4fe8` (`LOAD[3]`) | `0x4fe8` (`LOAD[3]`) | `0x1ae000` (`LOAD[6]`) | `0x24b000` (`LOAD[6]`) |
| `DT_JMPREL` / `DT_PLTRELSZ` | `0x998` / `408 B` (`LOAD[0]`) | `0xaa0` / `456 B` (`LOAD[0]`) | `0xb00` / `504 B` | `0x1b581c` / **`1.968 B`** (`LOAD[7]`) | `0x2526dc` / **`1.968 B`** (`LOAD[7]`) |
| `DT_PLTREL` / `DT_RELAENT` | `7` (`RELA`) / `24` | `7` / `24` | `7` / `24` | `7` / `24` | `7` / `24` |
| `DT_RELA` / `DT_RELASZ` | `0x8f0` / `168 B` (`LOAD[0]`) | `0x9f8` / `168 B` (`LOAD[0]`) | `0xa58` / `168 B` | `0x1b52c4` / **`1.368 B`** (`LOAD[7]`) | `0x252364` / **`888 B`** (`LOAD[7]`) |
| `DT_RELACOUNT` | `3` | `3` | `3` | **`20`** | *(fehlt)* |
| `DT_TEXTREL` (`0x16`) | *(fehlt)* | *(fehlt)* | *(fehlt)* | **`0x0` (gesetzt!)** | *(fehlt)* |
| `DT_VERSYM` | `0x84e` (`LOAD[0]`) | `0x94a` (`LOAD[0]`) | `0x9a6` (`LOAD[0]`) | `0x1b13f5` (`LOAD[7]`) | `0x24e495` (`LOAD[7]`) |
| `DT_VERNEED` / `NUM` | `0x890` / `2` (`LOAD[0]`) | `0x998` / `2` (`LOAD[0]`) | `0x9f8` / `2` | `0x1b14f9` / **`5`** (`LOAD[7]`) | `0x24e599` / **`5`** (`LOAD[7]`) |
| `DT_FLAGS` / `DT_FLAGS_1` | *(fehlen)* | *(fehlen)* | *(fehlen)* | *(fehlen)* | *(fehlen)* |

**Wesentliche Differenzen `Pack=0` → `Pack=1`:**
- `sdk_pack0` setzt **`DT_TEXTREL`** (verursacht durch 12 Relocations in das nicht-schreibbare `R-X`-Segment `LOAD[4]`, s. Abschnitt 2) und `DT_RELACOUNT = 20`.
- `sdk_pack1` entfernt die 20 `R_X86_64_RELATIVE`-Einträge aus `DT_RELA` (`1.368 − 20×24 = 888 B`) und konsolidiert die übrigen 37 Einträge vollständig in `LOAD[6]` (`RW-`), sodass `DT_TEXTREL` und `DT_RELACOUNT` entfallen.
- `DT_VERNEED` wächst von 2 Bibliotheken (`libc.so.6`, `libm.so.6`) auf **5**: zusätzlich `libgcc_s.so.1` (`GCC_3.0`), `libdl.so.2` (`GLIBC_2.2.5`) und `libstdc++.so.6` (`CXXABI_1.3`, `GLIBCXX_3.4`); bei `libc.so.6` kommen `GLIBC_2.3` und `GLIBC_2.3.4` hinzu.

---

## 2. Relocations (`DT_RELA` + `DT_JMPREL`) nach Typ & Ziel-`PT_LOAD`

| Datei | Tabelle | Einträge (B) | `R_X86_64_RELATIVE` (`sym=0`) | `R_X86_64_GLOB_DAT` (`UND`) | `R_X86_64_64` (`UND`) | `R_X86_64_JUMP_SLOT` (`UND`) | Ziel-`PT_LOAD`-Verteilung |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `demo` | `DT_RELA` / `JMPREL` | 7 (168) / 17 (408) | 3 | 4 | 0 | 17 | `LOAD[3]` (`RW-`): alle 24 |
| `sdk` | `DT_RELA` / `JMPREL` | 7 (168) / 19 (456) | 3 | 4 | 0 | 19 | `LOAD[3]` (`RW-`): alle 26 |
| `sdk_all` | `DT_RELA` / `JMPREL` | 7 (168) / 21 (504) | 3 | 4 | 0 | 21 | `LOAD[3]` (`RW-`): alle 28 |
| **`sdk_pack0`** | `DT_RELA` | **57** (1.368) | **20** (`LOAD[3]`) | **33** (`4` `LOAD[3]`, **`8` `LOAD[4]`**, `21` `LOAD[6]`) | **4** (**`LOAD[4]`**) | – | `LOAD[3]`: 24 · **`LOAD[4]` (`R-X`): 12** · `LOAD[6]`: 21 |
| **`sdk_pack0`** | `DT_JMPREL` | **82** (1.968) | – | – | – | **82** | `LOAD[6]` (`RW-`): alle 82 |
| **`sdk_pack1`** | `DT_RELA` | **37** (888) | **0** | **33** (`LOAD[6]`) | **4** (`LOAD[6]`) | – | `LOAD[6]` (`RW-`): alle 37 |
| **`sdk_pack1`** | `DT_JMPREL` | **82** (1.968) | – | – | – | **82** | `LOAD[6]` (`RW-`): alle 82 |

Die **4 `R_X86_64_64`-Relocations** referenzieren in `sdk_pack0` (in `LOAD[4]` bei `0x1be00`, `0x1be10`, `0x1be30`, `0x1c2f8`) die C++-ABI-Symbole `_ZTVN10__cxxabiv117__class_type_infoE` (`+16`), `_ZTVN10__cxxabiv120__si_class_type_infoE` (`+16`, 2×) und `__gxx_personality_v0` (`+0`); in `sdk_pack1` liegen alle 37 `DT_RELA`-Ziele in `LOAD[6]` (`RW-`).

---

## 3. `.dynsym`-Klassifikation (`32/37/39 → 130`)

`sdk_pack0` und `sdk_pack1` besitzen exakt dieselbe 130-Einträge-`.dynsym`-Struktur (inkl. **identischer** Reihenfolge und **identischer** 13 `DEF`-Symbole).

| Merkmal | `demo` | `sdk` | `sdk_all` | `sdk_pack0` & `sdk_pack1` |
| --- | ---: | ---: | ---: | ---: |
| Gesamt (`NULL` / `UND` / `DEF`) | 32 (1 / 21 / 10) | 37 (1 / 23 / 13) | 39 (1 / 25 / 13) | **130** (1 / **116** / **13**) |
| Binding (`LOCAL` / `GLOBAL` / `WEAK`) | 1 / 27 / 4 | 1 / 32 / 4 | 1 / 34 / 4 | 1 / 119 / 10 |
| Typ (`NOTYPE` / `FUNC` / `OBJECT`) | 4 / 28 / 0 | 7 / 30 / 0 | 7 / 32 / 0 | 12 / 114 / **4** |
| Ziel-`LOAD` der `DEF`-Symbole | `LOAD[1]`: 10 | `LOAD[1]`: 10 (`fn01`–`fn10`), `LOAD[3]`: 2 (`_edata`, `__bss_start`), Ende `LOAD[3]` (`0x5148`): `_end` | wie `sdk` | identisch zu `sdk` |
| **Kategorie: `Eigene Exports` (`fn01`–`fn10`)** | 10 | 10 | 10 | 10 *(Adressen & Größen unverändert)* |
| **Kategorie: `VMProtect-SDK`** | 0 | 2 | 4 | **0** *(komplett entfernt)* |
| **Kategorie: `libc` (POSIX/C-Std)** | 14 | 14 | 14 | 69 *(mit Duplikaten!)* |
| **Kategorie: `libm` (`log2`)** | 1 | 1 | 1 | 1 |
| **Kategorie: `C++/ABI` (`libstdc++`/`cxxabi`)** | 1 (`__cxa_finalize`) | 1 | 1 | **20** *(u. a. `std::string` `_ZNSs*`, `_Znwm`/`_ZdlPv`, `__gxx_personality_v0`, TypeInfo-Vtables)* |
| **Kategorie: `GLIBC/Toolchain-Runtime`** | 5 | 5 | 5 | 8 *(+Duplikate)* |
| **Kategorie: `libdl`** | 0 | 0 | 0 | 2 (`dladdr` ×2) |
| **Kategorie: `libgcc Unwind`** | 0 | 0 | 0 | 2 (`_Unwind_Resume` ×2) |
| **Kategorie: `Sonstige _*/__*` (`DEF`+`UND`)** | 0 | 3 *(nur `DEF`)* | 3 *(nur `DEF`)* | 5 *(3 `DEF` + `_Jv_RegisterClasses`, `__pthread_key_create`)* |
| **Kategorie: `Sonstige` (weitere libc/extern)** | 0 | 0 | 0 | 12 (`setmntent`, `endmntent`, `getmntent`, `gettimeofday`, `system` ×2, `sleep`, `sched_getaffinity`, `sched_setaffinity`, `longjmp`, `localtime_r`, `rand`) |

**Zwei wichtige Detailbefunde in den 130 Einträgen:**
- **Starke Duplizierung in `UND`:** Die **116** `UND`-Einträge enthalten nur **81 eindeutige Symbolnamen** (**35 Duplikat-Slots**). Insgesamt 30 Symbole sind doppelt oder dreifach gelistet — dreifach: `fclose`, `fgets`, `fopen`, `strlen`, `sysconf`; doppelt u. a.: `dladdr`, `_Unwind_Resume`, `__cxa_finalize`, `__gmon_start__`, `_ITM_*`, `mmap`, `mprotect`, `munmap`, `prctl`, `open`, `read`, `close`, `kill`, `system`. VMProtect führt die eigenen Laufzeit-Symbole offenbar ohne Deduplizierung mit dem Original zusammen.
- **Die 4 neuen `OBJECT`-Symbole** sind ausschließlich C++-ABI-Symbole: `_ZTVN10__cxxabiv117__class_type_infoE`, `_ZTVN10__cxxabiv120__si_class_type_infoE`, `_ZNSs4_Rep11_S_terminalE` und `_ZNSs4_Rep20_S_empty_rep_storageE`.

---

## 4. Hardening-Flags & ELF-Schutzmerkmale

| Merkmal | `demo` / `sdk` / `sdk_all` | `sdk_pack0` (`Pack=0`) | `sdk_pack1` (`Pack=1`) | Bewertung |
| --- | --- | --- | --- | --- |
| `PT_GNU_STACK` | `RW-` (NX-Stack) | `RW-` (NX-Stack) | `RW-` (NX-Stack) | **erhalten** |
| `PT_GNU_RELRO` | vorhanden (`R--`, `0x218`/`0x238 B`, partielles RELRO) | **entfernt (`ABSENT`)** | **entfernt (`ABSENT`)** | **geht verloren** |
| `DF_BIND_NOW` / `DT_BIND_NOW` | nicht gesetzt | nicht gesetzt | nicht gesetzt | bereits ungeschützt nicht aktiv |
| `DF_1_PIE` (`DT_FLAGS_1`) | nicht gesetzt *(ET_DYN-`.so`)* | nicht gesetzt | nicht gesetzt | unverändert |
| `DT_TEXTREL` | nicht gesetzt | **gesetzt (`0x0`)** | nicht gesetzt | **Regression nur bei `Pack=0`** (12 Relocs in `LOAD[4]` `R-X`) |
| `PT_GNU_PROPERTY` (`readelf -n`) | gültig: `x86, XMM` (`0xc0010001=0x09`), `x86-64-baseline` (`0xc0010002=0x01`) *(kein IBT/SHSTK `0xc0000002`)* | **gültig** (`Off=0x3390`, identischer Note-Header) | Header vorhanden, **`Off=0x3390` zeigt in gepacktes `LOAD[5]`** (`namesz=0x6349f02b`, ungültig); `VA=0x3390` in `LOAD[2]` (`FileSiz=0`) | **bei `Pack=1` beschädigt** |
| `PT_GNU_EH_FRAME` | `108 B` (`ver=1`, `011b033b`) in `LOAD[2]` | **`3.036 B`** (`ver=1`, `011b033b`) in `LOAD[7]` | **`3.036 B`** (`ver=1`, `011b033b`) in `LOAD[7]` | **erhalten** (28,1× größer) |

*(Anmerkung: Weder CET/IBT/SHSTK noch Full-RELRO/`BIND_NOW` waren in der ungeschützten `.so` gesetzt; das einzige real aktive Hardening-Segment, das VMProtect **entfernt**, ist `PT_GNU_RELRO` — und bei `Pack=0` entsteht zusätzlich `DT_TEXTREL`.)*

---

## 5. Byte-Statistik, `zlib-9` & Chi-Quadrat pro `PT_LOAD` (`sdk` vs. `Pack=0` vs. `Pack=1`)

Referenz für gleichverteilte 256-Byte-Zufallsdaten (`df = 255`): Erwartung `χ² ≈ 255`, `p = 0,01`-Schwelle `≈ 310,5`, Null-% `≈ 0,39 %`.

| Build | Segment | Raw (B) | `zlib-9` (B) | Ratio | Entropie `H` | Null-% | Unique | `χ²` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `sdk` (gesamt `H = 5,1746`) | `LOAD[0]` (`R--`) | 3.176 | 1.152 | 0,363 | 3,3166 | 62,50 % | 173 | 316.727,0 |
| `sdk` | `LOAD[1]` (`R-X`) | 4.913 | 3.131 | 0,637 | 6,1608 | 14,35 % | 241 | 45.954,9 |
| `sdk` | `LOAD[2]` (`R--`) | 960 | 643 | 0,670 | 5,4358 | 29,69 % | 158 | 22.910,4 |
| `sdk` | `LOAD[3]` (`RW-`) | 728 | 209 | 0,287 | 1,6513 | 82,14 % | 65 | 125.232,4 |
| `sdk_pack0` (gesamt `H = 6,1383`) | `LOAD[0]` (`R--`) | 3.176 | 1.592 | 0,501 | **4,4435** | 45,56 % | 217 | 173.062,3 |
| `sdk_pack0` | `LOAD[1]` (`R-X`) | 4.913 | 3.176 | 0,646 | 6,1808 | 14,57 % | 244 | 45.856,3 |
| `sdk_pack0` | `LOAD[2]` (`R--`) | 960 | 646 | 0,673 | 5,4675 | 29,58 % | 163 | 22.744,5 |
| `sdk_pack0` | `LOAD[3]` (`RW-`) | 728 | 502 | **0,690** | **5,0832** | 29,26 % | 137 | 18.734,3 |
| `sdk_pack0` | `LOAD[4]` (`R-X`) | 1.470.102 | 861.058 | **0,586** | 6,1150 | 14,16 % | 256 | 15.817.728,8 |
| `sdk_pack0` | `LOAD[5]` (`R-X`) | 262.336 | 160.874 | **0,613** | 6,2592 | 14,23 % | 256 | 2.553.331,1 |
| `sdk_pack0` | `LOAD[6]` (`RW-`) | 4.568 | 3.199 | 0,700 | 6,2656 | 13,59 % | 256 | 52.990,5 |
| `sdk_pack0` | `LOAD[7]` (`RW-`) | 24.528 | 8.419 | 0,343 | 4,4649 | 48,21 % | 256 | 1.466.624,1 |
| `sdk_pack1` (gesamt `H = 7,7284`) | `LOAD[0]` (`R--`) | 904 | 321 | 0,355 | 2,6455 | 69,91 % | 91 | 112.807,6 |
| `sdk_pack1` | `LOAD[1]`–`LOAD[4]` | `0` | – | – | – | – | – | *(nur virtuell)* |
| `sdk_pack1` | `LOAD[5]` (`R-X`, ges.) | 908.400 | 811.789 | **0,894** | 7,7724 | 4,34 % | 256 | 713.532,3 |
| `sdk_pack1` | **`LOAD[5]` Plateau** (`0x191390..0x22d390`) | 638.976 | 639.177 | **1,000** | **7,9997** | **0,39 %** | 256 | **259,9** |
| `sdk_pack1` | `LOAD[6]` (`RW-`) | 4.732 | 3.229 | 0,682 | 6,1507 | 15,70 % | 256 | 61.301,1 |
| `sdk_pack1` | `LOAD[7]` (`RW-`) | 24.016 | 8.313 | 0,346 | 4,4869 | 47,62 % | 254 | 1.402.897,9 |

**Befund:** Wie beim PE-Pendant ([08_pe_strings_bytes_and_compressibility.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/08_pe_strings_bytes_and_compressibility.md)) sind `Pack=0`-Laufzeitsegmente (`LOAD[4]`/`LOAD[5]`, 45× 32-KB-Blöcke in `LOAD[4]` mit `H = 4,98–6,86`, Ø `6,04`) klar strukturiert und per `zlib-9` auf **59–61 %** komprimierbar. Erst `Pack=1` erzeugt in `LOAD[5]` das unkomprimierbare 624-KB-Gleichverteilungs-Plateau (`Ratio = 1,000`, `χ² = 259,9`). Auffällig ist zudem der deutliche Entropieanstieg in `sdk_pack0` für `LOAD[0]` (`3,32 → 4,44`) und `LOAD[3]` (`1,65 → 5,08`, Null-% `82,1 → 29,3 %`), während `LOAD[1]` (`6,16 → 6,18`) und `LOAD[2]` (`5,44 → 5,47`) nahezu konstant bleiben.
