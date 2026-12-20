# Statische Struktur-Analyse: PE- und ELF-Sections (`.vmp0`–`.vmp2`)

Rein statische Inspektion der erzeugten Demo-Artefakte in `/home/sule/.gemini/antigravity/scratch/vmp_c_demo/` mittels selbst geschriebenem Python-Stdlib-PE/ELF-Parser sowie Gegenprüfung mit `x86_64-w64-mingw32-objdump` (`-f`, `-h`, `-p`) und `readelf` (`-h`, `-l`, `-S`, `-d`). Es wurden **keine** Laufzeittests durchgeführt, **keine** VMProtect-eigenen Binaries untersucht/disassembliert und **keine** Projektdateien verändert.

> [!NOTE]
> Die `.vmp`-Konfigurationsdateien für `sdk_protected` liegen unter `dist_win/vmp_c_demo_sdk.dll.vmp` und `dist/libvmp_c_demo_sdk.so.vmp` vor (`Options="332544"`, `CompressionMode="1"`, `VMCodeSectionName=".vmp"`, `VMExecutorCount="1"`). Für `dist_win/vmp_c_demo_sdk_all_protected.dll` liegt keine `.vmp`-Datei im Ordner vor; das identische Pack-Muster (`RawSz=0` für `.text`–`.vmp0`, Entropie ~8,00 in `.vmp2`) ist direkt im PE-Header sichtbar.

---

## 1. Windows-PE-Header, Sections, Flags, Adresslücken & Entropie

### 1.1 Übersicht der PE32+-Header (alle 5 DLLs)

Alle 5 DLLs sind `PE32+` (`Machine = 0x8664`, `Characteristics = 0x2026`: `EXECUTABLE_IMAGE | LINE_NUMS_STRIPPED | LARGE_ADDRESS_AWARE | DLL`, `Subsystem = 3` / Windows CUI, `DllCharacteristics = 0x0160`: `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT`, `SectionAlignment = 0x1000`, `FileAlignment = 0x200`, `SizeOfHeaders = 0x600`, `BaseOfCode = 0x1000`, `ImageBase = 0x0000000180000000`).

| Datei | Dateigröße (B) | Gesamt-Entropie | Header-Entropie | `AddressOfEntryPoint` (RVA) | EP-Section | `SizeOfImage` | Sections | `SymPtr` / `NumSyms` | `CheckSum` |
| --- | ---: | ---: | ---: | --- | --- | --- | ---: | --- | --- |
| `vmp_c_demo.dll` | 135.741 (`0x2123d`) | 5,6019 | 2,2088 | `0x000011f0` | `.text+0x1f0` | `0x028000` (163.840 B) | 20 | `0x19800` / 1.422 | `0x00023306` |
| `vmp_c_demo_sdk.dll` | 137.291 (`0x2184b`) | 5,6004 | 2,2149 | `0x000011f0` | `.text+0x1f0` | `0x028000` (163.840 B) | 20 | `0x19a00` / 1.470 | `0x00023d9f` |
| `vmp_c_demo_sdk_all.dll` | 141.297 (`0x227f1`) | 5,5792 | 2,2157 | `0x000011f0` | `.text+0x1f0` | `0x028000` (163.840 B) | 20 | `0x1a800` / 1.488 | `0x0002cd8f` |
| `dist_win/vmp_c_demo_sdk_protected.dll` | 1.108.992 (`0x10ec00`) | 7,6189 | 1,8206 | `0x00268eaf` | `.vmp2+0xc8eaf` | `0x2b0000` (2.818.048 B) | 14 | `0x0` / 0 | `0x0011ad11` |
| `dist_win/vmp_c_demo_sdk_all_protected.dll` | 1.164.800 (`0x11c600`) | 7,7121 | 1,8307 | `0x00285c65` | `.vmp2+0xdac65` | `0x2c8000` (2.916.352 B) | 14 | `0x0` / 0 | `0x00129f12` |

**Beobachtungen:**
- Der Einstiegspunkt (`AddressOfEntryPoint`) wandert von `.text+0x1f0` (`0x1800011f0`) nach `.vmp2` (`0x180268eaf` bzw. `0x180285c65`).
- Die COFF-Symboltabelle und die zugehörige Stringtabelle am Dateiende (31.293 B / 32.331 B / 32.753 B Overlay hinter dem letzten Section-`RawEnd` in den ungeschützten DLLs) sowie alle 9 `.debug_*`-Sections werden entfernt (`SymPtr = 0`, `NumSyms = 0`, **kein** Overlay in den geschützten DLLs).
- Der `PE-CheckSum` wird neu berechnet; `TimeDateStamp` bleibt unverändert (`0x6b27459e` bzw. `0x6b274596`).
- `SizeOfCode` (`0x2600`), `SizeOfInitData` (`0x2200` bei `sdk` bzw. `0x2600` bei `sdk_all`; zum Vergleich `0x2000` bei `vmp_c_demo.dll`) und `SizeOfUninitData` (`0x400`) werden in den geschützten DLLs im Optional Header nicht angepasst.

### 1.2 Ungeschützte Windows-DLLs: Sections & Entropie

In den ungeschützten MinGW-DLLs sind lange Section-Namen als COFF-Stringtabellen-Offsets (`/4`, `/14`, …) abgelegt; in der Tabelle stehen beide Namen (aufgelöst gegen die COFF-Stringtabelle und per `objdump -h` bestätigt). `EntRaw` = Shannon-Entropie (Bits/Byte) über `SizeOfRawData`, `EntTrim` = über `min(VirtualSize, SizeOfRawData)`.

#### `vmp_c_demo.dll` (Basis ohne SDK)

| # | Name (COFF) | `VirtualAddress` | `VirtualSize` | `RawSize` | `PointerToRawData` | `Characteristics` & Flags | `EntRaw` | `EntTrim` |
| ---: | --- | --- | ---: | ---: | --- | --- | ---: | ---: |
| 0 | `.text` | `0x00001000` | `0x002440` (9.280) | `0x002600` (9.728) | `0x000600` | `0x60000020` `CNT_CODE, MEM_EXECUTE, MEM_READ` | 6,0183 | 6,1936 |
| 1 | `.data` | `0x00004000` | `0x000070` (112) | `0x000200` (512) | `0x002c00` | `0xc0000040` `CNT_INITIALIZED_DATA, MEM_READ, MEM_WRITE` | 0,3062 | 1,0316 |
| 2 | `.rdata` | `0x00005000` | `0x000758` (1.880) | `0x000800` (2.048) | `0x002e00` | `0x40000040` `CNT_INITIALIZED_DATA, MEM_READ` | 3,9289 | 4,1785 |
| 3 | `.eh_frame` (`/4`) | `0x00006000` | `0x000004` (4) | `0x000200` (512) | `0x003600` | `0xc0000040` `CNT_INITIALIZED_DATA, MEM_READ, MEM_WRITE` | 0,0000 | 0,0000 |
| 4 | `.pdata` | `0x00007000` | `0x00024c` (588) | `0x000400` (1.024) | `0x003800` | `0x40000040` `CNT_INITIALIZED_DATA, MEM_READ` | 2,5566 | 3,9527 |
| 5 | `.xdata` | `0x00008000` | `0x0001e4` (484) | `0x000200` (512) | `0x003c00` | `0x40000040` `CNT_INITIALIZED_DATA, MEM_READ` | 3,9742 | 4,0866 |
| 6 | `.bss` | `0x00009000` | `0x000210` (528) | `0x0` (0) | `0x0` | `0xc0000080` `CNT_UNINITIALIZED_DATA, MEM_READ, MEM_WRITE` | n/a | n/a |
| 7 | `.edata` | `0x0000a000` | `0x0001a2` (418) | `0x000200` (512) | `0x003e00` | `0x40000040` `CNT_INITIALIZED_DATA, MEM_READ` | 4,2954 | 4,8514 |
| 8 | `.idata` | `0x0000b000` | `0x0007e8` (2.024) | `0x000800` (2.048) | `0x004000` | `0x40000040` `CNT_INITIALIZED_DATA, MEM_READ` | 4,1688 | 4,2047 |
| 9 | `.tls` | `0x0000c000` | `0x000010` (16) | `0x000200` (512) | `0x004800` | `0xc0000040` `CNT_INITIALIZED_DATA, MEM_READ, MEM_WRITE` | 0,0000 | 0,0000 |
| 10 | `.reloc` | `0x0000d000` | `0x000040` (64) | `0x000200` (512) | `0x004a00` | `0x42000040` `CNT_INITIALIZED_DATA, MEM_DISCARDABLE, MEM_READ` | 0,8905 | 4,1104 |
| 11–19 | `.debug_*` (`/14`–`/123`) | `0x0000e000`–`0x00027000` | zus. 83.143 B | zus. 84.992 B | `0x004c00`–`0x019400` | `0x42000040` `CNT_INITIALIZED_DATA, MEM_DISCARDABLE, MEM_READ` | 1,47–5,89 | 1,69–5,92 |

Overlay: `0x19800..0x2123d` = 31.293 B (Entropie 3,7046) — exakt `1.422 * 18 = 25.596 B` COFF-Symtab + `5.697 B` COFF-Strtab.

#### `vmp_c_demo_sdk.dll` und `vmp_c_demo_sdk_all.dll` (Abweichungen gegenüber `vmp_c_demo.dll`)

Die Section-Reihenfolge, alle `VirtualAddress`-Werte (`0x1000`–`0x27000`) und sämtliche `Characteristics`-Flags sind bei allen drei ungeschützten DLLs identisch; nur `VirtualSize`, `RawSize`, `PointerToRawData` und Entropie wachsen leicht durch die SDK-Marker-Aufrufe:

| # | Name (COFF) | `sdk.dll` `VS` / `RawSz` / `RawPtr` | `sdk.dll` `EntRaw` | `sdk_all.dll` `VS` / `RawSz` / `RawPtr` | `sdk_all.dll` `EntRaw` |
| ---: | --- | --- | ---: | --- | ---: |
| 0 | `.text` | `0x24a0` (9.376) / `0x2600` (9.728) / `0x0600` | 6,0549 | `0x25a0` (9.632) / `0x2600` (9.728) / `0x0600` | 6,1572 |
| 1 | `.data` | `0x0070` (112) / `0x0200` (512) / `0x2c00` | 0,3225 | `0x0070` (112) / `0x0200` (512) / `0x2c00` | 0,3062 |
| 2 | `.rdata` | `0x0778` (1.912) / `0x0800` (2.048) / `0x2e00` | 3,9733 | `0x0858` (2.136) / `0x0a00` (2.560) / `0x2e00` | 3,8981 |
| 3 | `.eh_frame` (`/4`) | `0x0004` (4) / `0x0200` (512) / `0x3600` | 0,0000 | `0x0004` (4) / `0x0200` (512) / `0x3800` | 0,0000 |
| 4 | `.pdata` | `0x024c` (588) / `0x0400` (1.024) / `0x3800` | 2,5601 | `0x024c` (588) / `0x0400` (1.024) / `0x3a00` | 2,5790 |
| 5 | `.xdata` | `0x01ec` (492) / `0x0200` (512) / `0x3c00` | 4,0610 | `0x0208` (520) / `0x0400` (1.024) / `0x3e00` | 2,7613 |
| 6 | `.bss` | `0x0210` (528) / `0x0` (0) / `0x0` | n/a | `0x0210` (528) / `0x0` (0) / `0x0` | n/a |
| 7 | `.edata` | `0x01a6` (422) / `0x0200` (512) / `0x3e00` | 4,3177 | `0x01aa` (426) / `0x0200` (512) / `0x4200` | 4,3797 |
| 8 | `.idata` | `0x0874` (2.164) / `0x0a00` (2.560) / `0x4000` | 3,7365 | `0x08cc` (2.252) / `0x0a00` (2.560) / `0x4400` | 3,8707 |
| 9 | `.tls` | `0x0010` (16) / `0x0200` (512) / `0x4a00` | 0,0000 | `0x0010` (16) / `0x0200` (512) / `0x4e00` | 0,0000 |
| 10 | `.reloc` | `0x0040` (64) / `0x0200` (512) / `0x4c00` | 0,8831 | `0x0040` (64) / `0x0200` (512) / `0x5000` | 0,8852 |
| 11–19 | `.debug_*` (`/14`–`/123`) | zus. `VS` 83.608 B / `RawSz` 84.992 B | 1,49–5,90 | zus. `VS` 85.190 B / `RawSz` 87.552 B | 1,49–5,89 |

Overlays: `sdk.dll` = `0x19a00..0x2184b` (32.331 B: 26.460 B Symtab + 5.871 B Strtab, Entropie 3,7061); `sdk_all.dll` = `0x1a800..0x227f1` (32.753 B: 26.784 B Symtab + 5.969 B Strtab, Entropie 3,7238).

### 1.3 Geschützte Windows-DLLs: vollständige Section-Tabellen

#### `dist_win/vmp_c_demo_sdk_protected.dll`

| # | Name | `VirtualAddress` | `VirtualSize` | `RawSize` | `PointerToRawData` | `Characteristics` & Flags | `EntRaw` | `EntTrim` |
| ---: | --- | --- | ---: | ---: | --- | --- | ---: | ---: |
| 0 | `.text` | `0x00001000` | `0x0024a0` (9.376) | `0x0` (0) | `0x0` | `0x60000020` `CNT_CODE, MEM_EXECUTE, MEM_READ` | n/a | n/a |
| 1 | `.data` | `0x00004000` | `0x000070` (112) | `0x0` (0) | `0x0` | `0xc0000040` `CNT_INITIALIZED_DATA, MEM_READ, MEM_WRITE` | n/a | n/a |
| 2 | `.rdata` | `0x00005000` | `0x000778` (1.912) | `0x0` (0) | `0x0` | `0x40000040` `CNT_INITIALIZED_DATA, MEM_READ` | n/a | n/a |
| 3 | `.eh_fram` | `0x00006000` | `0x000004` (4) | `0x0` (0) | `0x0` | `0xc0000040` `CNT_INITIALIZED_DATA, MEM_READ, MEM_WRITE` | n/a | n/a |
| 4 | `.pdata` | `0x00007000` | `0x00024c` (588) | `0x0` (0) | `0x0` | `0x40000040` `CNT_INITIALIZED_DATA, MEM_READ` | n/a | n/a |
| 5 | `.xdata` | `0x00008000` | `0x0001ec` (492) | `0x0` (0) | `0x0` | `0x40000040` `CNT_INITIALIZED_DATA, MEM_READ` | n/a | n/a |
| 6 | `.bss` | `0x00009000` | `0x000210` (528) | `0x0` (0) | `0x0` | `0xc0000080` `CNT_UNINITIALIZED_DATA, MEM_READ, MEM_WRITE` | n/a | n/a |
| 7 | `.edata` | `0x0000a000` | `0x0001a6` (422) | `0x0` (0) | `0x0` | `0x40000040` `CNT_INITIALIZED_DATA, MEM_READ` | n/a | n/a |
| 8 | `.idata` | `0x0000b000` | `0x000874` (2.164) | `0x0` (0) | `0x0` | `0x40000040` `CNT_INITIALIZED_DATA, MEM_READ` | n/a | n/a |
| 9 | `.tls` | `0x0000c000` | `0x000010` (16) | `0x0` (0) | `0x0` | `0xc0000040` `CNT_INITIALIZED_DATA, MEM_READ, MEM_WRITE` | n/a | n/a |
| 10 | `.vmp0` | `0x0000d000` | `0x191987` (1.644.935) | `0x0` (0) | `0x0` | `0x60000020` `CNT_CODE, MEM_EXECUTE, MEM_READ` | n/a | n/a |
| 11 | `.vmp1` | `0x0019f000` | `0x0000d0` (208) | `0x000200` (512) | `0x000600` | `0xc0000040` `CNT_INITIALIZED_DATA, MEM_READ, MEM_WRITE` | 0,8569 | 1,8057 |
| 12 | `.vmp2` | `0x001a0000` | `0x10e148` (1.106.248) | `0x10e200` (1.106.432) | `0x000800` | `0x68000060` `CNT_CODE, CNT_INITIALIZED_DATA, MEM_NOT_PAGED, MEM_EXECUTE, MEM_READ` | **7,6250** | 7,6255 |
| 13 | `.reloc` | `0x002af000` | `0x000024` (36) | `0x000200` (512) | `0x10ea00` | `0x42000040` `CNT_INITIALIZED_DATA, MEM_DISCARDABLE, MEM_READ` | 0,4456 | 3,3735 |

#### `dist_win/vmp_c_demo_sdk_all_protected.dll`

| # | Name | `VirtualAddress` | `VirtualSize` | `RawSize` | `PointerToRawData` | `Characteristics` & Flags | `EntRaw` | `EntTrim` |
| ---: | --- | --- | ---: | ---: | --- | --- | ---: | ---: |
| 0–9 | `.text`–`.tls` | `0x00001000`–`0x0000c000` | identisch zu `sdk_all.dll` | `0x0` (0) | `0x0` | identisch zu `sdk_all.dll` (aber `.eh_fram` direkt benannt) | n/a | n/a |
| 10 | `.vmp0` | `0x0000d000` | `0x19c35c` (1.688.412) | `0x0` (0) | `0x0` | `0x60000020` `CNT_CODE, MEM_EXECUTE, MEM_READ` | n/a | n/a |
| 11 | `.vmp1` | `0x001aa000` | `0x0000d0` (208) | `0x000200` (512) | `0x000600` | `0xc0000040` `CNT_INITIALIZED_DATA, MEM_READ, MEM_WRITE` | 0,8645 | 1,8244 |
| 12 | `.vmp2` | `0x001ab000` | `0x11bb54` (1.162.068) | `0x11bc00` (1.162.240) | `0x000800` | `0x68000060` `CNT_CODE, CNT_INITIALIZED_DATA, MEM_NOT_PAGED, MEM_EXECUTE, MEM_READ` | **7,7175** | 7,7179 |
| 13 | `.reloc` | `0x002c7000` | `0x000024` (36) | `0x000200` (512) | `0x11c400` | `0x42000040` `CNT_INITIALIZED_DATA, MEM_DISCARDABLE, MEM_READ` | 0,4495 | 3,4291 |

**Auffälligkeiten bei Sections, Flags, Adresslücken & Entropie:**
- **`.eh_frame` → `.eh_fram`:** Nach Entfernen der COFF-Stringtabelle wird der Name `/4` direkt ins 8-Byte-Namensfeld geschrieben und auf 8 Zeichen abgeschnitten.
- **Disk-Daten (`RawSize > 0`):** Nur noch `.vmp1` (512 B), `.vmp2` (~1,11 MB bzw. ~1,16 MB) und `.reloc` (512 B) enthalten Bytes auf der Platte; `.text`–`.tls` und `.vmp0` (~1,64 MB bzw. ~1,69 MB) sind rein virtuelle Zielbereiche (`RawSize = 0`, `PointerToRawData = 0`). `x86_64-w64-mingw32-objdump -h` zeigt für `.text`–`.tls` und `.vmp0` deshalb `Size = 00000000` an (nur `.bss` als `CNT_UNINITIALIZED_DATA` zeigt `0x210`).
- **Flag `MEM_NOT_PAGED` auf `.vmp2`:** `.vmp2` trägt `0x68000060` (`CNT_CODE | CNT_INITIALIZED_DATA | MEM_NOT_PAGED | MEM_EXECUTE | MEM_READ`). `objdump` warnt explizit: `warning: ignoring section flag IMAGE_SCN_MEM_NOT_PAGED in section .vmp2`. `.vmp1` ist die einzige neue beschreibbare Section (`0xc0000040`: `READ | WRITE`, enthält IAT + 8-Byte-TLS-Slot).
- **Adresslücken zwischen `.vmp0`, `.vmp1`, `.vmp2`, `.reloc`:**
  - Auf **Seitenebene** (`SectionAlignment = 0x1000`) gibt es in den PE-DLLs **keine** ungemappten Lücken (`0x0` B): jede Section beginnt exakt auf dem seitenausgerichteten Ende der vorherigen.
  - Zwischen dem **unausgerichteten** `VirtualAddress + VirtualSize` und dem Beginn der nächsten Section entsteht lediglich Intra-Page-Alignment-Padding (`< 0x1000` B):
    - `sdk_protected.dll`: `.vmp0` (`0x00d000..0x19e987`) → `.vmp1` (`0x19f000`): **`0x679` B (1.657 B)**; `.vmp1` → `.vmp2`: `0xf30` (3.888 B); `.vmp2` → `.reloc`: `0xeb8` (3.768 B).
    - `sdk_all_protected.dll`: `.vmp0` (`0x00d000..0x1a935c`) → `.vmp1` (`0x1aa000`): **`0xca4` B (3.236 B)**; `.vmp1` → `.vmp2`: `0xf30` (3.888 B); `.vmp2` → `.reloc`: `0x4ac` (1.196 B).
  - Echte seitenübergreifende virtuelle Lücken (`> 0x1000` B) treten dagegen in der geschützten **Linux-ELF-`.so`** auf (s. Abschnitt 5).
- **Entropieprofil von `.vmp2` (64-KB-Blöcke, rein statistisch):**
  - `sdk_protected.dll`: `0x1a0000`: 7,49 → **`0x1b0000..0x240000`: jeweils 8,00** (10 Blöcke ≈ 640 KB gepackte/hoch-entropische Daten) → `0x250000..0x2a0000`: 5,86–6,41 (strukturierter Code/Metadaten).
  - `sdk_all_protected.dll`: `0x1ab000`: 6,83, `0x1bb000`: 6,35 → **`0x1cb000..0x26b000`: jeweils 8,00** (11 Blöcke ≈ 704 KB) → `0x27b000`: 7,15 → `0x28b000..0x2bb000`: 6,10–6,47.

---

## 2. PE DataDirectories: ungeschützt vs. geschützt

Die nicht genutzten Directories `Resource [2]`, `Security [4]`, `Debug [6]`, `Architecture [7]`, `GlobalPtr [8]`, `LoadConfig [10]`, `BoundImport [11]`, `DelayImport [13]`, `CLRRuntime [14]` und `Reserved [15]` sind in allen 5 DLLs `RVA=0 / Size=0`.

| Index & Name | `vmp_c_demo_sdk.dll` | `sdk_protected.dll` | `vmp_c_demo_sdk_all.dll` | `sdk_all_protected.dll` | Veränderung |
| --- | --- | --- | --- | --- | --- |
| `[0] Export` | `0x0000a000` / `0x1a6` (422 B) `.edata+0x0` | `0x00275cc8` / `0x1a6` (422 B) **`.vmp2+0xd5cc8`** | `0x0000a000` / `0x1aa` (426 B) `.edata+0x0` | `0x0028c568` / `0x1aa` (426 B) **`.vmp2+0xe1568`** | Gleiche Größe, nach `.vmp2` verschoben |
| `[1] Import` | `0x0000b000` / `0x874` (2.164 B) `.idata+0x0` | `0x001a52a0` / `0x0dc` (220 B) **`.vmp2+0x52a0`** | `0x0000b000` / `0x8cc` (2.252 B) `.idata+0x0` | `0x002b5a20` / `0x0dc` (220 B) **`.vmp2+0x10aa20`** | Stark geschrumpft (11 Deskr. inkl. Null-Ende × 20 B = 220 B), in `.vmp2` |
| `[2] Resource` | `0` / `0` | `0` / `0` | `0` / `0` | `0` / `0` | Nicht vorhanden |
| `[3] Exception` (`.pdata`) | `0x00007000` / `0x24c` (588 B, 49 Eintr.) `.pdata+0x0` | `0x002ab040` / `0x3108` (12.552 B, **1.046 Eintr.**) **`.vmp2+0x10b040`** | `0x00007000` / `0x24c` (588 B, 49 Eintr.) `.pdata+0x0` | `0x002c39e0` / `0x3174` (12.660 B, **1.055 Eintr.**) **`.vmp2+0x1189e0`** | 21,3× / 21,5× größer: enthält 49 `.text`- + 972/981 `.vmp0`- + 25 `.vmp2`-Einträge |
| `[5] BaseReloc` | `0x0000d000` / `0x040` (64 B, 24 Eintr.) `.reloc+0x0` | `0x002af000` / `0x024` (36 B, **10 Eintr.**) `.reloc+0x0` | `0x0000d000` / `0x040` (64 B, 24 Eintr.) `.reloc+0x0` | `0x002c7000` / `0x024` (36 B, **10 Eintr.**) `.reloc+0x0` | Neu aufgebaut: 2 Blöcke, 8× `DIR64` + 2× `ABSOLUTE`-Padding, nur noch auf `.vmp2`-Pages |
| `[6] Debug` | `0` / `0` | `0` / `0` | `0` / `0` | `0` / `0` | Keine PE-Debug-Directory (nur COFF-`.debug_*`-Sections, die entfernt wurden) |
| `[9] TLS` | `0x000051c0` / `0x028` (40 B) `.rdata+0x1c0` | `0x0025caa8` / `0x028` (40 B) **`.vmp2+0xbcaa8`** | `0x000052a0` / `0x028` (40 B) `.rdata+0x2a0` | `0x001b3958` / `0x028` (40 B) **`.vmp2+0x8958`** | Nach `.vmp2` verschoben; 3 statt 2 Callbacks (neuer erster Callback in `.vmp2`!) |
| `[12] IAT` | `0x0000b258` / `0x190` (400 B) `.idata+0x258` | `0x0019f000` / `0x0c8` (200 B) **`.vmp1+0x0`** | `0x0000b268` / `0x1a0` (416 B) `.idata+0x268` | `0x001aa000` / `0x0c8` (200 B) **`.vmp1+0x0`** | Halbiert (25 QWORD-Slots: 15 Thunks + 10 Null-Ender), in beschreibbarer `.vmp1` |

Details zu **TLS** und **BaseReloc** in den geschützten DLLs:
- **TLS-Callbacks:**
  - `sdk_protected.dll`: `Callback[0]` = `0x1801a88a2` (**`.vmp2+0x88a2`**), `Callback[1]` = `0x180002540` (`.text+0x1540`), `Callback[2]` = `0x180002520` (`.text+0x1520`). Der TLS-Datenbereich (`Start..End`) liegt am Ende von `.vmp1` (`0x18019f0c8..0x18019f0d0`, 8 B).
  - `sdk_all_protected.dll`: `Callback[0]` = `0x1802892af` (**`.vmp2+0xde2af`**), `Callback[1]` = `0x180002650` (`.text+0x1650`), `Callback[2]` = `0x180002630` (`.text+0x1630`). TLS-Daten: `0x1801aa0c8..0x1801aa0d0` (8 B in `.vmp1`).
  - `AddressOfIndex` verweist in beiden Fällen weiterhin in `.bss` (`0x18000914c`).
- **BaseReloc (Typ 10 = `DIR64`, Typ 0 = Padding):**
  - `sdk_protected.dll`: Page `0x1a4000` (`0x1a4e57`) sowie Page `0x25c000` (7 Einträge auf den TLS-Header `0x25caa8..0x25cac0` und das Callback-Array `0x25cad0..0x25cae0`).
  - `sdk_all_protected.dll`: Page `0x1ad000` (`0x1ad775`) sowie Page `0x1b3000` (7 Einträge auf `0x1b3958..0x1b3970` und `0x1b3980..0x1b3990`).
  - Die 24 ungeschützten Relocations (2 in `.data`, 22 in `.rdata`) entfallen aus dem sichtbaren `.reloc`-Verzeichnis.

---

## 3. Export-Tabelle (`fn01`–`fn10`)

In **beiden** geschützten DLLs wurde die Export-Directory zwar nach `.vmp2` verschoben, **sämtliche 10 Funktions-RVAs bleiben jedoch byte-genau unverändert** und zeigen weiterhin auf `.text` (nicht auf `.vmp0`/`.vmp2`). Da `.text` gepackt ist (`RawSize = 0`), existieren die Zieladressen statisch nur virtuell (`nur virtuell/keine Raw-Daten`).

| Ord | Name | `vmp_c_demo.dll` RVA | `sdk.dll` RVA | `sdk_protected.dll` RVA (Section) | `sdk_all.dll` RVA | `sdk_all_protected.dll` RVA (Section) |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | `fn01_fetch_and_store_hwid` | `0x0000182f` | `0x0000182f` | `0x0000182f` (`.text+0x82f`, nur virt.) | `0x0000182f` | `0x0000182f` (`.text+0x82f`, nur virt.) |
| 2 | `fn02_hash_hwid_param` | `0x00001972` | `0x00001972` | `0x00001972` (`.text+0x972`, nur virt.) | `0x00001979` | `0x00001979` (`.text+0x979`, nur virt.) |
| 3 | `fn03_fetch_disk_into_struct` | `0x00001a38` | `0x00001a38` | `0x00001a38` (`.text+0xa38`, nur virt.) | `0x00001a85` | `0x00001a85` (`.text+0xa85`, nur virt.) |
| 4 | `fn04_mix_disk_params` | `0x00001b4c` | `0x00001b4c` | `0x00001b4c` (`.text+0xb4c`, nur virt.) | `0x00001bad` | `0x00001bad` (`.text+0xbad`, nur virt.) |
| 5 | `fn05_derive_hwid_key_inplace` | `0x00001be3` | `0x00001be3` | `0x00001be3` (`.text+0xbe3`, nur virt.) | `0x00001c6c` | `0x00001c6c` (`.text+0xc6c`, nur virt.) |
| 6 | `fn06_fetch_system_score` | `0x00001c8a` | `0x00001c8a` | `0x00001c8a` (`.text+0xc8a`, nur virt.) | `0x00001d34` | `0x00001d34` (`.text+0xd34`, nur virt.) |
| 7 | `fn07_fold_hwid_and_disk` | `0x00001e01` | `0x00001e01` | `0x00001e01` (`.text+0xe01`, nur virt.) | `0x00001ecb` | `0x00001ecb` (`.text+0xecb`, nur virt.) |
| 8 | `fn08_fetch_and_scramble_hostinfo` | `0x00001f07` | `0x00001f37` | `0x00001f37` (`.text+0xf37`, nur virt.) | `0x00001ff7` | `0x00001ff7` (`.text+0xff7`, nur virt.) |
| 9 | `fn09_fetch_cpu_ram_fingerprint` | `0x0000212f` | `0x0000216f` | `0x0000216f` (`.text+0x116f`, nur virt.) | `0x00002236` | `0x00002236` (`.text+0x1236`, nur virt.) |
| 10 | `fn10_update_session_state` | `0x000021f5` | `0x00002235` | `0x00002235` (`.text+0x1235`, nur virt.) | `0x00002313` | `0x00002313` (`.text+0x1313`, nur virt.) |

Auch `DLLName` (`vmp_c_demo_sdk.dll` bzw. `vmp_c_demo_sdk_all.dll`), `Base=1`, `NumFuncs=10`, `NumNames=10` und `TimeDateStamp` bleiben unverändert.

---

## 4. Import-Tabelle: Unterschiede zwischen ungeschützt und geschützt

| DLL | `vmp_c_demo.dll` (8 Deskr., 39 Eintr.) | `sdk.dll` (9 Deskr., 41 Eintr.) | `sdk_all.dll` (9 Deskr., 43 Eintr.) | `sdk_protected.dll` & `sdk_all_protected.dll` (10 Deskr., 8 eindeut. DLLs, 15 Eintr.) |
| --- | ---: | ---: | ---: | --- |
| `VMProtectSDK64.dll` | – | 2 (`BeginVirtualization`, `End`) | 4 (`BeginMutation`, `BeginUltra`, `BeginVirtualization`, `End`) | **vollständig entfernt** |
| `ADVAPI32.dll` | 3 | 3 | 3 | `[0]` 1 Eintrag: `RegCloseKey` |
| `KERNEL32.dll` | 20 | 20 | 20 | **3 Deskriptoren** (gleiche `NameRVA`):<br>`[1]` 1 Eintr.: `DeleteCriticalSection`<br>`[8]` 1 Eintr.: `GetSystemTimeAsFileTime`<br>`[9]` 6 Eintr.: `GetModuleHandleA`, `LoadLibraryA`, `GetProcAddress`, `HeapAlloc`, `HeapFree`, `ExitProcess` |
| `api-ms-win-crt-heap-l1-1-0.dll` | 2 | 2 | 2 | `[2]` 1 Eintrag: `calloc` |
| `api-ms-win-crt-math-l1-1-0.dll` | 1 | 1 | 1 | `[3]` 1 Eintrag: `log2` |
| `api-ms-win-crt-private-l1-1-0.dll` | 1 | 1 | 1 | `[4]` 1 Eintrag: `memcpy` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | 7 | 7 | 7 | `[5]` 1 Eintrag: `_execute_onexit_table` |
| `api-ms-win-crt-stdio-l1-1-0.dll` | 3 | 3 | 3 | `[6]` 1 Eintrag: `__acrt_iob_func` |
| `api-ms-win-crt-string-l1-1-0.dll` | 2 | 2 | 2 | `[7]` 1 Eintrag: `strlen` |

**Wesentliche Beobachtungen:**
- `VMProtectSDK64.dll` entfällt komplett; in beiden geschützten Windows-DLLs kommt der Byte-String `VMProtect` nirgends mehr vor.
- Alle 8 übrigen Original-DLLs bleiben mit **jeweils genau 1 Funktion** (immer der ersten alphabetischen/ursprünglichen Referenz, alle `hint=0`) erhalten.
- **`KERNEL32.dll` erscheint dreimal** (`[1]`, `[8]`, `[9]`), wobei alle drei Deskriptoren auf denselben String in `.vmp2` verweisen (`NameRVA = 0x002633e8` bzw. `0x002a127c`). Die Einträge `GetSystemTimeAsFileTime`, `HeapAlloc`, `HeapFree` und `ExitProcess` waren in den ungeschützten DLLs **nicht** importiert und sind neu hinzugekommen.
- In beiden geschützten DLLs liegen die `ImportDescriptor`-Einträge und `ILT` (`OFT`) in `.vmp2`, die zugehörige `IAT` (`FT`) dagegen in `.vmp1+0x0..0xc8`.

---

## 5. Kompakter Vergleich mit Linux-ELF (`.so`)

### 5.1 Eckdaten der 4 ELF64-Shared-Objects

| Datei | Größe (B) | Entropie | `e_entry` | `DT_INIT` / `DT_FINI` | `PHNum` | `SHNum` | `DT_NEEDED` |
| --- | ---: | ---: | --- | --- | ---: | ---: | --- |
| `libvmp_c_demo.so` | 47.448 (`0xb958`) | 5,1212 | `0x0` | `0x1000` / `0x22a4` | 11 | 36 | `libm.so.6`, `libc.so.6` |
| `libvmp_c_demo_sdk.so` | 48.112 (`0xbbf0`) | 5,1746 | `0x0` | `0x1000` / `0x2324` | 11 | 36 | `libVMProtectSDK64.so`, `libm.so.6`, `libc.so.6` |
| `libvmp_c_demo_sdk_all.so` | 50.120 (`0xc3c8`) | 5,3222 | `0x0` | `0x1000` / `0x2488` | 11 | 36 | `libVMProtectSDK64.so`, `libm.so.6`, `libc.so.6` |
| `dist/libvmp_c_demo_sdk_protected.so` | 938.352 (`0xe5170`) | **7,7284** | **`0x1872f3`** (`LOAD[5]+0x19f63`) | **`0x171061` / `0x23fb41`** (`LOAD[5]`) | 12 | **4** | `libm.so.6`, `libc.so.6`, `libdl.so.2`, `libstdc++.so.6`, `libgcc_s.so.1` |

- `libVMProtectSDK64.so`, `VMProtectBegin*` und `VMProtectEnd` sind in `dist/libvmp_c_demo_sdk_protected.so` vollständig entfernt (weder in `.dynstr` noch im restlichen Dateikörper). Der String `VMProtectDemo` kommt nur noch im übernommenen `DT_RUNPATH` (`/home/sule/Downloads/VMProtectDemo/Lib/Linux`) vor.
- Alle 10 exportierten Funktionen `fn01`–`fn10` in `DYNSYM` behalten in `dist/libvmp_c_demo_sdk_protected.so` exakt dieselben Adressen und Größen wie in `libvmp_c_demo_sdk.so` (z. B. `fn01 = 0x14fd`, 487 B; `fn07 = 0x1d04`, 327 B; `fn10 = 0x21a2`, 384 B) und liegen damit in `LOAD[1]` (`FileSiz = 0`). `DYNSYM` wuchs von 37 auf 130 Einträge; `DT_INIT_ARRAY = 0x4dc8` (8 B) zeigt in `LOAD[3]` (`FileSiz = 0`).

### 5.2 Program Header (`PT_LOAD`-Segmente): `libvmp_c_demo_sdk.so` vs. `protected.so`

**Ungeschützt (`libvmp_c_demo_sdk.so`, 4 `PT_LOAD`, Summe `FileSiz` = 9.777 B, `MemSiz` = 9.945 B):**

| Segment | Flags | `Offset` | `VirtAddr` | `FileSiz` | `MemSiz` | `Mem-File` | Entropie | Lücke zum vorher. `LOAD` |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `LOAD[0]` | `R--` | `0x000000` | `0x000000` | `0x000c68` (3.176) | `0x000c68` (3.176) | 0 | 3,3166 | – |
| `LOAD[1]` | `R-X` | `0x001000` | `0x001000` | `0x001331` (4.913) | `0x001331` (4.913) | 0 | 6,1608 | `0x398` (920 B) |
| `LOAD[2]` | `R--` | `0x003000` | `0x003000` | `0x0003c0` (960) | `0x0003c0` (960) | 0 | 5,4358 | `0xccf` (3.279 B) |
| `LOAD[3]` | `RW-` | `0x003dc8` | `0x004dc8` | `0x0002d8` (728) | `0x000380` (896) | `0xa8` (168 B) | 1,6513 | `0x1a08` (6.664 B) |

*(Weitere PHDRs ungeschützt: `PT_DYNAMIC`, 2× `PT_NOTE`, `PT_GNU_PROPERTY` at `0x3390` mit gültigem `"GNU\0"`-Note-Header, `PT_GNU_EH_FRAME`, `PT_GNU_STACK`, `PT_GNU_RELRO`.)*

**Geschützt (`dist/libvmp_c_demo_sdk_protected.so`, 8 `PT_LOAD`, Summe `FileSiz` = 938.052 B, `MemSiz` = 2.414.431 B):**

| Segment | Flags | `Offset` | `VirtAddr` | `FileSiz` | `MemSiz` | `Mem-File` | Entropie | Lücke zum vorher. `LOAD` |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `LOAD[0]` | `R--` | `0x000000` | `0x000000` | `0x000388` (904) | `0x000c68` (3.176) | `0x8e0` (2.272) | 2,6455 | – |
| `LOAD[1]` | `R-X` | `0x000390` | `0x001390` | **`0x0`** (0) | `0x000fa1` (4.001) | `0xfa1` (4.001) | n/a | `0x728` (1.832 B) |
| `LOAD[2]` | `R--` | `0x000390` | `0x003390` | **`0x0`** (0) | `0x000030` (48) | `0x30` (48) | n/a | **`0x105f` (4.191 B)** |
| `LOAD[3]` | `RW-` | `0x000390` | `0x004390` | **`0x0`** (0) | `0x000db8` (3.512) | `0xdb8` (3.512) | n/a | `0xfd0` (4.048 B) |
| `LOAD[4]` | `R-X` | `0x000390` | `0x006390` | **`0x0`** (0) | `0x1660b2` (1.466.546) | `0x1660b2` | n/a | **`0x1248` (4.680 B)** |
| `LOAD[5]` | `R-X` | `0x000390` | `0x16d390` | `0x0ddc70` (908.400) | `0x0ddc70` (908.400) | 0 | **7,7724** | `0xf4e` (3.918 B) |
| `LOAD[6]` | `RW-` | `0x0de000` | `0x24b000` | `0x00127c` (4.732) | `0x00127c` (4.732) | 0 | 6,1507 | `0x0` (0 B) |
| `LOAD[7]` | `RW-` | `0x0df280` | `0x24d280` | `0x005dd0` (24.016) | `0x005dd0` (24.016) | 0 | 4,4869 | **`0x1004` (4.100 B)** |

**Besonderheiten des geschützten ELF-Layouts:**
- Alle `LOAD`-Segmente halten `Offset ≡ VirtAddr (mod 0x1000)` mit `Align = 0x1000` ein.
- `LOAD[1]`–`LOAD[4]` (analog zu den gepackten PE-Sections + `.vmp0`) haben `FileSiz = 0` und teilen sich `Offset = 0x390` mit `LOAD[5]` (~908 KB, Entropie 7,7724 — Pendant zu `.vmp2`). `LOAD[4]` reserviert rein virtuell ~1,47 MB `R-X`-Speicher (Pendant zu `.vmp0`).
- `PT_GNU_RELRO` und beide `PT_NOTE`-Header entfallen; `PT_GNU_EH_FRAME` wandert nach `0x24e68c` (`LOAD[7]`, 3.036 B), `PT_DYNAMIC` nach `0x252e90` (`LOAD[7]`, 448 B). Der verbliebene `PT_GNU_PROPERTY`-Header behält `Off = 0x3390` und `VA = 0x3390`: **`Off = 0x3390`** zeigt damit in den **Datei**-Bereich von `LOAD[5]` (`0x390..0xde000`, entspr. `VA = 0x170390`; erste Bytes `2bf04963e840c0c5…`, Entropie 4,8950 statt `"GNU\0"`-Note-Header), während **`VA = 0x3390`** im ungedeckten Segment `LOAD[2]` (`0x3390..0x33c0`, `FileSiz = 0`) liegt.
- Die **300 B außerhalb der `PT_LOAD`-Segmente** entsprechen genau 8 B Null-Padding (`0x388..0x390`), 4 B Padding (`0xdf27c..0xdf280`), 28 B `.shstrtab` + 4 B Padding (`0xe5050..0xe5070`) und 256 B Section-Header-Tabelle (`4 * 64 B`).

### 5.3 Verbliebene Section Headers (`dist/libvmp_c_demo_sdk_protected.so`)

Statt 36 Sections (inkl. `.text`, `.rodata`, `.symtab`, `.strtab`, `.debug_*`) bleiben nur **4** minimale Section Headers übrig:

| # | Name | Typ | Flags | `Addr` | `Off` | `Size` | Entropie |
| ---: | --- | --- | --- | --- | --- | ---: | ---: |
| 0 | *(leer)* | `NULL` | – | `0x000000` | `0x000000` | 0 | n/a |
| 1 | `.dynstr` | `STRTAB` | `A` | `0x24defc` | `0x0dfefc` | `0x599` (1.433 B) | 5,0717 |
| 2 | `.dynamic` | `DYNAMIC` | `WA` | `0x252e90` | `0x0e4e90` | `0x1c0` (448 B) | 1,8995 |
| 3 | `.shstrtab` | `STRTAB` | – | `0x000000` | `0x0e5050` | `0x01c` (28 B) | 3,6550 |

---

## 6. Fazit (PE vs. ELF auf einen Blick)

| Merkmal | Windows PE (`sdk_protected.dll`) | Linux ELF (`libvmp_c_demo_sdk_protected.so`) |
| --- | --- | --- |
| Größenzuwachs | 137 KB → 1.109 KB (8,1×) | 48 KB → 938 KB (19,5×) |
| Gepackte Ursprungsbereiche | `.text`–`.tls` & `.vmp0` mit `RawSize = 0` | `LOAD[1]`–`LOAD[4]` mit `FileSiz = 0` |
| Container für gepackte Daten + Stub | `.vmp2` (~1,11 MB, Entropie 7,6250; Blöcke bis 8,00, `MEM_NOT_PAGED`) | `LOAD[5]` (~908 KB, Entropie 7,7724, `R-X`) |
| Einstieg / Initialisierung | `EP` → `.vmp2+0xc8eaf`, neuer `TLS Callback[0]` in `.vmp2` | `e_entry` → `LOAD[5]+0x19f63`, `DT_INIT`/`DT_FINI` → `LOAD[5]` |
| Export-Adressen (`fn01`–`fn10`) | unverändert in `.text` (nur virtuell) | unverändert in `LOAD[1]` (`FileSiz = 0`) |
| SDK-Bibliothek | `VMProtectSDK64.dll` entfernt; `KERNEL32.dll` 3× gelistet | `libVMProtectSDK64.so` entfernt; `DT_NEEDED` um `libdl`/`libstdc++`/`libgcc_s` erweitert |
| Debug-/Symbol-Reste | 9 `.debug_*` & COFF-Overlay entfernt (14 Sections bleiben) | 32 Sections entfernt (nur `.dynstr`, `.dynamic`, `.shstrtab` + `NULL`) |
