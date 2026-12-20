# Vergleich der VMProtect-CLI-Optionen auf Linux ELF (`libvmp_c_demo_sdk.so`)

## 1. Versuchsaufbau, Methodik und Ausgangs-Binary

- **Eingabedatei:** `/home/sule/.gemini/antigravity/scratch/vmp_c_demo/libvmp_c_demo_sdk.so`
  - Größe: **48.112 Bytes** | SHA-256: `6bcb3d614751302abcf502d8f8c9ff8ac93b994081849a707ffa4df373d27b79`
  - Format: ELF64 Shared Object (`ET_DYN`, `x86-64`, little-endian), Gesamt-Entropie: **5,17 Bit/Byte**
  - Entry Point & Init/Fini: `e_entry = 0x0`, `DT_INIT = 0x1000` (`LOAD[1]`), `DT_FINI = 0x2324` (`LOAD[1]`)
  - `PT_LOAD`-Segmente (**4**):
    - `LOAD[0]` (`R--`): `3.176 / 3.176 B` (Entropie `3,32`)
    - `LOAD[1]` (`R-X`): `4.913 / 4.913 B` (Entropie `6,16`)
    - `LOAD[2]` (`R--`): `960 / 960 B` (Entropie `5,44`)
    - `LOAD[3]` (`RW-`): `728 / 896 B` (Entropie `1,65`)
  - Section Headers: **36** (inkl. **8 DWARF-Sections** `.debug_aranges`, `.debug_info`, `.debug_abbrev`, `.debug_line`, `.debug_str`, `.debug_line_str`, `.debug_loclists`, `.debug_rnglists` = **26.304 B**, sowie `.symtab` `1.440 B`, `.strtab` `1.113 B`, `.comment` `27 B`)
  - `DT_NEEDED` (**3**): `libVMProtectSDK64.so`, `libm.so.6`, `libc.so.6` (`RUNPATH`: `/home/sule/Downloads/VMProtectDemo/Lib/Linux`)
  - `DT_SYMTAB`-Anzahl: **37** (übereinstimmend aus `(DT_STRTAB - DT_SYMTAB) / 24` und `DT_GNU_HASH`, sowie `readelf --dyn-syms`)
  - Dynamische Relocations: `DT_PLTRELSZ = 456 B` (19 Einträge), `DT_RELASZ = 168 B` (7 Einträge), `DT_VERNEEDNUM = 2`
- **Werkzeug:** `./protect.sh` mit `KEEP_CONFIG_FILES=0`, `COMPILATION_MODE=keep` und `/home/sule/Downloads/VMProtectDemo/vmprotect_con` (`VMProtect Ultimate v 3.12.0 (build 2903) Demo Version`).
- **Erkannter Marker in allen Läufen:** `Lade [V] 00001D4D VMProtectMarker "fn07_fold_hwid_and_disk"` → `virtualization`.
- **Analyseart:** Rein statisch (eigenes Python-ELF64-Skript ohne Drittpakete inkl. `PT_DYNAMIC`- und `DT_GNU_HASH`-Parsing sowie Gegenprüfung von `e_entry`, `e_phnum` und `e_shnum` mit `readelf -h`). Keine Ausführung der `.so`, keine Disassemblierung von VMProtect-eigenen Binaries.
- **Umfang:** **30 Schutzläufe** insgesamt:
  - **Basis (`262144`):** `Pack=0, ImportProt=0, MemProt=0, ResourceProt=0, StripDebugInfo=1`, Rest `0`, `VM_EXECUTOR_COUNT=1`, `VM_SECTION_NAME=.vmp` (3 Wiederholungen + 11 Einzelvariationen inkl. `VM_SECTION_NAME=.testvmp` + 1 Kombilauf `base_dbg1_kdbg1` = 15 Läufe).
  - **Default (`332544`):** `Pack=1, ImportProt=1, MemProt=1, ResourceProt=1, StripDebugInfo=1`, Rest `0`, `VM_EXECUTOR_COUNT=1`, `VM_SECTION_NAME=.vmp` (3 Wiederholungen + 11 Einzelvariationen inkl. `VM_SECTION_NAME=.testvmp` + 1 Kombilauf `def_dbg1_kdbg1` = 15 Läufe).
  - **Referenz:** Bereits vorhandenes `dist/libvmp_c_demo_sdk_protected.so` (`dist/libvmp_c_demo_sdk.so.vmp`: `Options="332544"`, `CheckKernelDebugger="false"`, `CompressionMode="1"`, `VMCodeSectionName=".vmp"`, `VMExecutorCount="1"`).
- **Verifikation:** Alle 30 Läufe endeten mit `returncode = 0`, `KEEP_CONFIG_FILES=0` hinterließ ausschließlich die jeweilige `.so`, alle `readelf -h`-Gegenprüfungen bestanden, und `DT_SYMTAB`-Zählungen per Adjacency (`STRTAB - SYMTAB`) und `DT_GNU_HASH` stimmten in allen 30 Läufen exakt überein (`130 / 130`).
- **Hinweis zu `protect.sh`-Nebeneffekten:** Identisch zu PE setzt `OPT_PACK=1` auch `CompressionMode="1"`, `OPT_CHECK_KERNEL_DEBUGGER=1` auch `CheckKernelDebugger="true"`, während `VM_EXECUTOR_COUNT` und `VM_SECTION_NAME` die Options-Bitmaske unverändert lassen.

---

## 2. Gemessene Randomisierung / Grundrauschen (ELF)

Alle Läufe identischer Konfiguration erzeugten bitverschiedene Dateien (3/3 eindeutige SHA-256 bei `base_r1..r3`, 4/4 eindeutige SHA-256 bei `def_r1..r3` inkl. `dist_ref`). `e_entry` innerhalb von `LOAD[5]` wird in jedem Lauf neu randomisiert.

- **Ungepackt (`Basis = 262144`, `OPT_PACK = 0`):**
  - `base_r1..r3`: Dateigröße `939.072 / 943.168 / 947.264 B` (Spanne **8.192 B = 2 × 4 KB**).
    - **Ursache der exakten 4.096-B-Stufen:** `LOAD[6]` wird stets auf die nächste 4-KB-Dateigrenze ausgerichtet (`0xdf000` / `0xe0000` / `0xe1000`), und `LOAD[6]` (`848 B`) + `LOAD[7]` (`24.528 B`) + Section-Header-Trailer haben bei `MemProt=0` konstante Größe (daher enden alle ungepackten Läufe ohne `MemProt` bei `size mod 4096 == 1088`).
  - `LOAD[4]` (`R-X`, Äquivalent zu PE `.vmp0`): `756.187 – 760.372 B` (Spanne **4.185 B**).
  - `LOAD[5]` (`R-X`, Äquivalent zu PE `.vmp2`): `140.672 – 144.672 B` (Spanne **4.000 B**).
  - Gesamt-Entropie: `5,60 – 5,70` (Spanne `0,10` Bit); `LOAD[5]`-Entropie: `5,91 – 6,10`.
- **Gepackt (`Default = 332544`, `OPT_PACK = 1`):**
  - `def_r1..r3`: Dateigröße `958.736 / 967.248 / 991.728 B` (Spanne **32.992 B ≈ 32,2 KB**; inkl. `dist_ref` `938.352 B` sogar **53.376 B ≈ 52,1 KB**).
  - Bei `def_kdbg1` sank die Dateigröße zufällig bis `926.240 B` (`-41.008 B` ggü. `def_r3`), bei `def_sec_testvmp` bis `938.416 B` (`-28.832 B`).
  - **Stabiler Indikator auch auf ELF:** `LOAD[4]` **MemSiz** schwankt bei `def_r1..r3` nur zwischen `1.467.329` und `1.470.942 B` (Spanne **3.613 B ≈ 3,5 KB**), während die komprimierte `LOAD[5]`-Dateigröße um **33–65 KB** streut! (Auch `LOAD[6]` schwankt bei `MemProt=1` leicht zwischen `4.480` und `4.960 B`.)

---

## 3. Vollständige Messwerte gegen Basis (`262144`)

Referenz für `Δ Datei`: **`base_r1` = `943.168 B`** (Median von `base_r1..r3`). Alle `LOAD`-Angaben als `FileSiz / MemSiz` in Bytes (`LOAD[2]` ist bei allen ungepackten Läufen `960 / 960 B`, `LOAD[3]` = `728 / 896 B`; bei `base_pack1` entsprechend `0 / 48 B` und `0 / 3.512 B`).

| Lauf | Maske | Datei (B) | Δ Datei | `LOAD[0]` (`R`) | `LOAD[1]` (`RX`) | `LOAD[4]` (`RX`) | `LOAD[5]` (`RX`) | `LOAD[6]` (`RW`) | `LOAD[7]` (`RW`) | `e_entry` (Seg.) | `NEEDED` / `SYMTAB` | Entr. Datei / `L5` | Log `Kompr.` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `base_r1` | `262144` | 943.168 | +0 | 3.176 / 3.176 | 4.913 / 4.913 | 756.845 / 756.845 | 144.112 / 144.112 | 848 / 848 | 24.528 / 24.528 | `0xdf07d` (LOAD[5]) | 5 / 130 | 5,60 / 5,91 | Nein |
| `base_r2` | `262144` | 947.264 | +4.096 | 3.176 / 3.176 | 4.913 / 4.913 | 760.372 / 760.372 | 144.672 / 144.672 | 848 / 848 | 24.528 / 24.528 | `0xd6744` (LOAD[5]) | 5 / 130 | 5,70 / 6,10 | Nein |
| `base_r3` | `262144` | 939.072 | -4.096 | 3.176 / 3.176 | 4.913 / 4.913 | 756.187 / 756.187 | 140.672 / 140.672 | 848 / 848 | 24.528 / 24.528 | `0xd917b` (LOAD[5]) | 5 / 130 | 5,69 / 6,03 | Nein |
| `base_pack1` | `262400` | 488.128 | **-455.040** | **904 / 3.176** | **0 / 4.001** | **0 / 757.517** | **461.936 / 461.936** | 976 / 976 | **24.016 / 24.016** | `0x11ba56` (LOAD[5]) | 5 / 130 | **7,58 / 7,67** | **Ja** |
| `base_import1` | `262656` | 939.072 | -4.096 | 3.176 / 3.176 | 4.913 / 4.913 | 755.289 / 755.289 | 141.568 / 141.568 | 848 / 848 | 24.528 / 24.528 | `0xce315` (LOAD[5]) | 5 / 130 | 5,89 / 6,13 | Nein |
| `base_mem1` | `266240` | 1.774.160 | **+830.992** | 3.176 / 3.176 | 4.913 / 4.913 | **1.468.088 / 1.468.088** | **260.256 / 260.256** | **4.436 / 4.436** | 24.528 / 24.528 | `0x187530` (LOAD[5]) | 5 / 130 | **6,20 / 6,31** | Nein |
| `base_res1` | `327680` | 943.168 | +0 | 3.176 / 3.176 | 4.913 / 4.913 | 757.851 / 757.851 | 143.104 / 143.104 | 848 / 848 | 24.528 / 24.528 | `0xccc1a` (LOAD[5]) | 5 / 130 | 5,75 / 6,06 | Nein |
| `base_dbg1` | `263168` | 1.135.680 | **+192.512** | 3.176 / 3.176 | 4.913 / 4.913 | **924.498 / 924.498** | **168.960 / 168.960** | 848 / 848 | 24.528 / 24.528 | `0x10a46d` (LOAD[5]) | 5 / 130 | 5,69 / 6,04 | Nein |
| `base_kdbg1` | `393216` | 943.168 | +0 | 3.176 / 3.176 | 4.913 / 4.913 | 756.710 / 756.710 | 144.240 / 144.240 | 848 / 848 | 24.528 / 24.528 | `0xd923c` (LOAD[5]) | 5 / 130 | 5,55 / 5,85 | Nein |
| `base_dbg1_kdbg1` | `394240` | 1.127.488 | **+184.320** | 3.176 / 3.176 | 4.913 / 4.913 | **920.811 / 920.811** | **164.464 / 164.464** | 848 / 848 | 24.528 / 24.528 | `0x104dea` (LOAD[5]) | 5 / 130 | 5,65 / 6,00 | Nein |
| `base_vm1` | `264192` | 947.264 | +4.096 | 3.176 / 3.176 | 4.913 / 4.913 | 758.978 / 758.978 | 146.064 / 146.064 | 848 / 848 | 24.528 / 24.528 | `0xd977f` (LOAD[5]) | 5 / 130 | 5,73 / 6,05 | Nein |
| `base_stripdbg0` | `0` | 943.168 | +0 | 3.176 / 3.176 | 4.913 / 4.913 | 756.865 / 756.865 | 144.080 / 144.080 | 848 / 848 | 24.528 / 24.528 | `0xdd722` (LOAD[5]) | 5 / 130 | 5,77 / 6,05 | Nein |
| `base_stripfix1` | `294912` | 943.168 | +0 | 3.176 / 3.176 | 4.913 / 4.913 | 757.066 / 757.066 | 143.888 / 143.888 | 848 / 848 | 24.528 / 24.528 | `0xe214f` (LOAD[5]) | 5 / 130 | 5,48 / 5,78 | Nein |
| `base_exec2` | `262144` | 947.264 | +4.096 | 3.176 / 3.176 | 4.913 / 4.913 | 758.775 / 758.775 | 146.272 / 146.272 | 848 / 848 | 24.528 / 24.528 | `0xe016a` (LOAD[5]) | 5 / 130 | 5,84 / 6,13 | Nein |
| `base_sec_testvmp` | `262144` | 943.168 | +0 | 3.176 / 3.176 | 4.913 / 4.913 | 757.192 / 757.192 | 143.760 / 143.760 | 848 / 848 | 24.528 / 24.528 | `0xcbeaf` (LOAD[5]) | 5 / 130 | 5,51 / 5,84 | Nein |

---

## 4. Vollständige Messwerte gegen Default (`332544`)

Referenz für `Δ Datei`: **`def_r3` = `967.248 B`** (Median von `def_r1..r3` = `958.736 / 967.248 / 991.728 B`). Bei allen gepackten Läufen sind `LOAD[2] = 0 / 48 B` und `LOAD[3] = 0 / 3.512 B`; bei `def_pack0` entsprechend `960 / 960 B` und `728 / 896 B`.

| Lauf | Maske | Datei (B) | Δ Datei | `LOAD[0]` (`R`) | `LOAD[1]` (`RX`) | `LOAD[4]` (`RX`) | `LOAD[5]` (`RX`) | `LOAD[6]` (`RW`) | `LOAD[7]` (`RW`) | `e_entry` (Seg.) | `NEEDED` / `SYMTAB` | Entr. Datei / `L5` | Log `Kompr.` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `dist_ref` | `332544` | 938.352 | -28.896 | 904 / 3.176 | 0 / 4.001 | 0 / 1.466.546 | 908.400 / 908.400 | 4.732 / 4.732 | 24.016 / 24.016 | `0x1872f3` (LOAD[5]) | 5 / 130 | 7,73 / 7,77 | *(ref)* |
| `def_r1` | `332544` | 958.736 | -8.512 | 904 / 3.176 | 0 / 4.001 | 0 / 1.468.093 | 928.880 / 928.880 | 4.636 / 4.636 | 24.016 / 24.016 | `0x24cb0a` (LOAD[5]) | 5 / 130 | 7,76 / 7,81 | Ja |
| `def_r2` | `332544` | 991.728 | +24.480 | 904 / 3.176 | 0 / 4.001 | 0 / 1.470.942 | 961.648 / 961.648 | 4.852 / 4.852 | 24.016 / 24.016 | `0x172de0` (LOAD[5]) | 5 / 130 | 7,78 / 7,83 | Ja |
| `def_r3` | `332544` | 967.248 | +0 | 904 / 3.176 | 0 / 4.001 | 0 / 1.467.329 | 937.072 / 937.072 | 4.960 / 4.960 | 24.016 / 24.016 | `0x23e998` (LOAD[5]) | 5 / 130 | 7,78 / 7,83 | Ja |
| `def_pack0` | `332288` | 1.774.368 | **+807.120** | **3.176 / 3.176** | **4.913 / 4.913** | **1.466.854 / 1.466.854** | **261.488 / 261.488** | 4.652 / 4.652 | **24.528 / 24.528** | `0x199502` (LOAD[5]) | 5 / 130 | **6,12 / 6,22** | **Nein** |
| `def_import0` | `332032` | 950.624 | -16.624 | 904 / 3.176 | 0 / 4.001 | 0 / 1.471.437 | 920.688 / 920.688 | 4.708 / 4.708 | 24.016 / 24.016 | `0x236fcd` (LOAD[5]) | 5 / 130 | 7,74 / 7,79 | Ja |
| `def_mem0` | `328448` | 508.608 | **-458.640** | 904 / 3.176 | 0 / 4.001 | 0 / **755.644** | **482.416 / 482.416** | **976 / 976** | 24.016 / 24.016 | `0x126579` (LOAD[5]) | 5 / 130 | **7,66 / 7,75** | Ja |
| `def_res0` | `267008` | 983.536 | +16.288 | 904 / 3.176 | 0 / 4.001 | 0 / 1.469.366 | 953.456 / 953.456 | 4.852 / 4.852 | 24.016 / 24.016 | `0x1836f9` (LOAD[5]) | 5 / 130 | 7,77 / 7,81 | Ja |
| `def_dbg1` | `333568` | 1.159.280 | **+192.032** | 904 / 3.176 | 0 / 4.001 | 0 / **1.865.035** | **1.129.584 / 1.129.584** | 4.480 / 4.480 | 24.016 / 24.016 | `0x1d2735` (LOAD[5]) | 5 / 130 | 7,78 / 7,81 | Ja |
| `def_kdbg1` | `463616` | 926.240 | -41.008 | 904 / 3.176 | 0 / 4.001 | 0 / 1.468.617 | 896.112 / 896.112 | 4.900 / 4.900 | 24.016 / 24.016 | `0x17739b` (LOAD[5]) | 5 / 130 | 7,73 / 7,77 | Ja |
| `def_dbg1_kdbg1` | `464640` | 1.196.512 | **+229.264** | 904 / 3.176 | 0 / 4.001 | 0 / **1.866.751** | **1.166.448 / 1.166.448** | 4.840 / 4.840 | 24.016 / 24.016 | `0x202ffb` (LOAD[5]) | 5 / 130 | 7,78 / 7,81 | Ja |
| `def_vm1` | `334592` | 954.880 | -12.368 | 904 / 3.176 | 0 / 4.001 | 0 / 1.468.566 | 924.784 / 924.784 | 4.876 / 4.876 | 24.016 / 24.016 | `0x1a5b02` (LOAD[5]) | 5 / 130 | 7,75 / 7,80 | Ja |
| `def_stripdbg0` | `70400` | 959.040 | -8.208 | 904 / 3.176 | 0 / 4.001 | 0 / 1.468.843 | 928.880 / 928.880 | 4.936 / 4.936 | 24.016 / 24.016 | `0x242d78` (LOAD[5]) | 5 / 130 | 7,77 / 7,81 | Ja |
| `def_stripfix1` | `365312` | 983.584 | +16.336 | 904 / 3.176 | 0 / 4.001 | 0 / 1.467.586 | 953.456 / 953.456 | 4.912 / 4.912 | 24.016 / 24.016 | `0x253b0d` (LOAD[5]) | 5 / 130 | 7,78 / 7,83 | Ja |
| `def_exec2` | `332544` | 950.816 | -16.432 | 904 / 3.176 | 0 / 4.001 | 0 / 1.469.943 | 920.688 / 920.688 | 4.900 / 4.900 | 24.016 / 24.016 | `0x17764f` (LOAD[5]) | 5 / 130 | 7,75 / 7,80 | Ja |
| `def_sec_testvmp` | `332544` | 938.416 | -28.832 | 904 / 3.176 | 0 / 4.001 | 0 / 1.465.761 | 908.400 / 908.400 | 4.792 / 4.792 | 24.016 / 24.016 | `0x230e82` (LOAD[5]) | 5 / 130 | 7,75 / 7,79 | Ja |

---

## 5. Invarianten und dynamische Tabellen über alle 30 ELF-Läufe

- **Section Headers:** exakt **4** (`""`, `.dynstr`, `.dynamic`, `.shstrtab`) in allen 30 Läufen — selbst bei `OPT_STRIP_DEBUG_INFO=0` und `VM_SECTION_NAME=.testvmp` (der String `.testvmp` kommt in den erzeugten Binaries **nirgends** vor).
- **Program Headers:** exakt **8 `PT_LOAD`** (identische Typfolge wie `dist_ref`).
- **Entry Point, `DT_INIT`, `DT_FINI`:** In der ungeschützten `.so` ist `e_entry = 0x0`, `DT_INIT = 0x1000` (`LOAD[1]`), `DT_FINI = 0x2324` (`LOAD[1]`). In **allen 30** geschützten `.so`s wird `e_entry` auf eine randomisierte Adresse in `LOAD[5]` gesetzt, und sowohl `DT_INIT` als auch `DT_FINI` zeigen nach `LOAD[5]`.
- **Exportierte Funktionen (`fn01`–`fn10`):** Alle 10 `DT_SYMTAB`-Adressen bleiben in sämtlichen Läufen unverändert (`fn01 = 0x14fd` bis `fn10 = 0x21a2`).
- **`DT_NEEDED` & `RUNPATH`:** Unverändert **5** Bibliotheken (`libm.so.6`, `libc.so.6`, `libdl.so.2`, `libstdc++.so.6`, `libgcc_s.so.1`); `libVMProtectSDK64.so` wird stets entfernt, `RUNPATH` bleibt erhalten.
- **`DT_SYMTAB`:** Exakt **130** Einträge in allen 30 Läufen; stichprobenhaft verglichen waren Namen, `st_info` und `st_shndx` zwischen `base_r1`, `base_import1`, `def_r1` und `def_import0` zu **100 % identisch**.
- **Dynamische Relocations (`DT_RELASZ` / `DT_PLTRELSZ`):**
  - `OPT_PACK = 0`: `DT_PLTRELSZ = 1.968 B` (82 Einträge), `DT_RELASZ = 1.368 B` (57 Einträge), `DT_VERNEEDNUM = 5`, `LOAD[7] = 24.528 B`.
  - `OPT_PACK = 1`: `DT_PLTRELSZ = 1.968 B` (82 Einträge), **`DT_RELASZ = 888 B`** (37 Einträge, **−20 Relocations / −480 B**), `DT_VERNEEDNUM = 5`, **`LOAD[7] = 24.016 B`** (−512 B).
- **CLI-Logs:** In keinem der 30 Läufe traten Warnungen, Fehler oder `stderr`-Ausgaben auf. Einzige strukturelle Differenz ist die Zeile **`Komprimierung... 100%`**, die exakt bei `OPT_PACK = 1` erscheint.

---

## 6. Detailbefunde auf ELF (inkl. Entropie- und Wechselwirkungs-Signale)

1. **`OPT_PACK` (`256`, plus `CompressionMode=1`) — massiv wirksam:**
   - Reduziert `base_r1 → base_pack1` von `943.168 B` auf `488.128 B` (**−455 KB, −48 %**); umgekehrt steigt `def_r3 → def_pack0` von `967.248 B` auf `1.774.368 B` (**+807 KB, +83 %**).
   - Nullt `FileSiz` von `LOAD[1..4]`, kürzt `LOAD[0]` (`3.176 → 904 B`), verkürzt `DT_RELASZ` (`1.368 → 888 B` bzw. `LOAD[7]` `24.528 → 24.016 B`) und legt den komprimierten Payload in `LOAD[5]` ab (Entropie `5,91–6,10 → 7,67` ohne `MemProt`, `6,22 → 7,77–7,83` mit `MemProt`).
   - `LOAD[0]`-Entropie fällt durch das Abschneiden von `4,11–4,49` auf `2,52–2,70`.

2. **`OPT_MEMORY_PROTECTION` (`4096`) — massiv wirksam:**
   - Ungepackt (`base_mem1`): **`+831 KB` (+88 %)** (`LOAD[4]` `+711 KB`, `LOAD[5]` `+116 KB`, **`LOAD[6]` `848 → 4.436 B`**, Entropie `LOAD[6]` **`2,60 → 6,25`**!).
   - Gepackt (`def_mem0`): **`−459 KB` (−47 %)** (`LOAD[4]` MemSiz `−712 KB`, `LOAD[5]` `−455 KB`, `LOAD[6]` `4.960 → 976 B`, Entropie `LOAD[6]` **`6,20 → 2,32`**!).
   - Interessant: `def_pack0` (`1.774.368 B`) ist nur **`+208 B`** größer als `base_mem1` (`1.774.160 B`) — ein zusätzliches Indiz dafür, dass `OPT_IMPORT_PROTECTION` und `OPT_RESOURCE_PROTECTION` auf ELF keinen relevanten Overhead erzeugen.

3. **`OPT_CHECK_DEBUGGER` (`1024`) — signifikant wirksam:**
   - Ohne `MemProt` (`base_dbg1`): **`+193 KB` (+20 %)** (`LOAD[4]` `+168 KB`, `LOAD[5]` `+25 KB`).
   - Mit `MemProt + Pack` (`def_dbg1`): Dateigröße **`+192 KB` (+20 %)**, `LOAD[4]` MemSiz **`+398 KB`** (`1.467 KB → 1.865 KB`) — genau wie auf PE mehr als doppelt so starker `LOAD[4]`-Zuwachs in Kombination mit `MemoryProtection`!

4. **`OPT_IMPORT_PROTECTION` (`512`) — auf ELF wirkungslos (zentraler Unterschied zu PE!):**
   - `base_import1` (`939.072 B`, `LOAD[4] = 755.289 B`, `LOAD[6] = 848 B`) und `def_import0` (`950.624 B`, `LOAD[4]` MemSiz `= 1.471.437 B`, `LOAD[6] = 4.708 B`) liegen vollständig innerhalb des Grundrauschens.
   - `DT_NEEDED` (5), `DT_SYMTAB` (130 Einträge, identische Namen/`st_info`/`st_shndx`), `DT_PLTRELSZ` (`1.968 B`), `DT_RELASZ` (`1.368 / 888 B`) und Log-Ausgaben ändern sich **nicht**.

5. **`OPT_RESOURCE_PROTECTION` (`65536`), `OPT_STRIP_DEBUG_INFO` (`262144`), `OPT_STRIP_FIXUPS` (`32768`), `VM_SECTION_NAME=.testvmp`:**
   - Alle vier zeigen statisch **keinen** Effekt auf ELF: ELF besitzt keine PE-Ressourcen (`.rsrc`); alle 8 DWARF-`.debug_*`-Sections (26.304 B), `.symtab` (1.440 B), `.strtab` (1.113 B) und `.comment` werden auch bei `OPT_STRIP_DEBUG_INFO = 0` restlos entfernt; `DT_RELASZ`/`DT_PLTRELSZ` bleiben trotz `OPT_STRIP_FIXUPS = 1` unverändert; `VM_SECTION_NAME=.testvmp` wird mangels VMProtect-Section-Headers nicht in die Ausgabedatei übernommen (kein String `.testvmp` im Binary).

6. **`OPT_CHECK_KERNEL_DEBUGGER` (`131072`), `OPT_CHECK_VIRTUAL_MACHINE` (`2048`), `VM_EXECUTOR_COUNT` (`2`):**
   - Alle drei bleiben in beiden Profilen (auch `CheckKernelDebugger` in Kombination mit `CheckDebugger=1`) innerhalb der beobachteten Randomisierungsstreuung (`base`: `±4 KB` Dateigröße / `±2–4 KB` `LOAD[4]`; `def`: `LOAD[4]` MemSiz `−1,6 bis +2,6 KB` bzw. `+1,7 KB` bei `def_dbg1_kdbg1` ggü. `def_dbg1`). Keine Import-, Header- oder Log-Änderung.

---

## 7. Kompakte Wirksamkeitsmatrix: Windows PE vs. Linux ELF

PE-Spalte zusammengefasst aus [01_options_diff.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/01_options_diff.md) (`vmp_c_demo_sdk.dll`, 38 Läufe); ELF-Spalte aus diesem Bericht (`libvmp_c_demo_sdk.so`, 30 Läufe).

| Option / Parameter | Windows PE (`vmp_c_demo_sdk.dll`) | Linux ELF (`libvmp_c_demo_sdk.so`) | Vergleich |
|---|---|---|---|
| **Ausgangsdatei → Schutz (Default `332544`)** | `137 KB → 1,11–1,16 MB` (`14` Sections, `.vmp0/.vmp1/.vmp2`) | `48 KB → 0,94–0,99 MB` (`4` Section Headers, `8 PT_LOAD`) | Beide massiv vergrößert |
| **Randomisierung (Basis / Default)** | `~1,5 KB` *(Ausreißer `~10 KB`)* / `~33–93 KB` | `8 KB` *(4-KB-Raster)* / `~33–65 KB` | Ähnlich (`LOAD[4]`/`.vmp0` Virtual stabil!) |
| **`OPT_PACK` (`256`)** | **Stark** (`−554 KB` / `+922 KB`, Raw=0, Export→`.vmp2`, `.reloc` `668→36 B`) | **Stark** (`−455 KB` / `+807 KB`, `L1..L4` FileSiz=0, `DT_RELASZ` `1.368→888 B`) | **Analog stark** |
| **`OPT_IMPORT_PROTECTION` (`512`)** | **Stark** (`+14 KB` `.vmp0`, `.vmp1` `1.536→512 B`, `9/144 ↔ 10/15`) | **Kein Effekt** (`DT_NEEDED=5`, `DT_SYMTAB=130` identisch, `0 KB`) | **Hauptunterschied PE vs. ELF!** |
| **`OPT_MEMORY_PROTECTION` (`4096`)** | **Stark** (`+851 KB` / `−481 KB`, `.vmp0/.vmp2` H `~5,8→6,47`) | **Stark** (`+831 KB` / `−459 KB`, `LOAD[6]` `848→4.436 B`, H `2,6→6,25`) | **Analog stark** |
| **`OPT_CHECK_DEBUGGER` (`1024`)** | **Stark** (`+161 KB` / `+379 KB` `.vmp0` Virtual mit `MemProt`) | **Stark** (`+193 KB` / `+398 KB` `LOAD[4]` MemSiz mit `MemProt`) | **Analog stark (inkl. `MemProt`-Kopplung)** |
| **`OPT_RESOURCE_PROTECTION` (`65536`)** | Kein Effekt (Input ohne `.rsrc`) | Kein Effekt (ELF ohne `.rsrc`-Konzept) | Beide ohne Effekt |
| **`OPT_CHECK_KERNEL_DEBUGGER` (`131072`)** | Kein eindeutiger Effekt (auch mit `dbg1`) | Kein eindeutiger Effekt (auch mit `dbg1`) | Beide unauffällig |
| **`OPT_CHECK_VIRTUAL_MACHINE` (`2048`)** | Kein signifikanter Größeneffekt | Kein signifikanter Größeneffekt | Beide unauffällig |
| **`OPT_STRIP_DEBUG_INFO` (`262144`)** | Kein Effekt (9 `.debug_*` + COFF-Syms immer weg) | Kein Effekt (8 `.debug_*` + `.symtab/.strtab` immer weg) | Beide strippen Debug-Sections immer |
| **`OPT_STRIP_FIXUPS` (`32768`)** | Kein Effekt (`.reloc` bleibt bei DLL erhalten) | Kein Effekt (`DT_RELASZ`/`DT_PLTRELSZ` bleiben erhalten) | Beide erhalten Relocations |
| **`VM_EXECUTOR_COUNT=2`** | Nicht eindeutig (`r2 +9,7 KB`, nur 1 Marker) | Kein signifikanter Effekt (nur 1 Marker) | Beide ohne klaren Effekt bei 1 Marker |
| **`VM_SECTION_NAME=.testvmp`** | *(in Bericht `01` nicht getestet)* | **Kein Effekt** (`4` Standard-Sections, kein `.testvmp`-String) | Auf ELF ohne sichtbare Wirkung |
| **Entry Point / Exporte** | EP → `.vmp2`, Exports unverändert in `.text` | `e_entry=0x0` → `LOAD[5]`, `DT_INIT/FINI` → `LOAD[5]`, `fn01..fn10` unverändert | Analoges Hook-Muster |
| **CLI-Logs (`Komprimierung... 100%`)** | Exakt bei `OPT_PACK=1`, 0 Warnungen/Fehler | Exakt bei `OPT_PACK=1`, 0 Warnungen/Fehler | Identisches CLI-Verhalten |
