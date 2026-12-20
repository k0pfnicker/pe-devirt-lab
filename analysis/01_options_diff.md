# Vergleich der VMProtect-CLI-Optionen (`vmp_c_demo_sdk.dll`)

## 1. Versuchsaufbau, Methodik und Rahmenbedingungen

- **Eingabedatei:** `/home/sule/.gemini/antigravity/scratch/vmp_c_demo/vmp_c_demo_sdk.dll`
  - Größe: **137.291 Bytes** | SHA-256: `bbada22fa25eedf2af0c9e515408315fbdd01ae21fce3b098a88b6a67ea2d674`
  - Architektur: PE32+ (`x86-64`), `ImageBase = 0x180000000`, `DllCharacteristics = 0x0160` (inkl. `DYNAMIC_BASE = 0x0040`), `AddressOfEntryPoint = 0x000011f0` (`.text`)
  - Sections: **20** (u. a. `.text` 9.728 / 9.376 B, `.edata` 512 / 422 B, `.idata` 2.560 / 2.164 B, `.reloc` 512 / 64 B sowie **9 DWARF-Sections** `.debug_aranges`, `.debug_info`, `.debug_abbrev`, `.debug_line`, `.debug_frame`, `.debug_str`, `.debug_line_str`, `.debug_loclists`, `.debug_rnglists`)
  - Symboltabelle / Overlay: **1.470 COFF-Symbole** (`PointerToSymbolTable = 0x19a00`, String-Table 5.871 B, insgesamt 32.331 B nach dem letzten Raw-Section-Ende)
  - DataDirectories (ungeschützt): `Export` `0xa000 / 422 B`, `Import` `0xb000 / 2.164 B`, `Exception` `0x7000 / 588 B`, `BaseReloc` `0xd000 / 64 B`, `TLS` `0x51c0 / 40 B`, `IAT` `0xb258 / 400 B`; `Resource = 0`, `Debug = 0`
  - Importe: **9 DLL-Deskriptoren / 41 Funktionen** (inkl. `VMProtectSDK64.dll` mit `VMProtectBeginVirtualization`, `VMProtectEnd`)
  - Exports: **10 Funktionen** (`fn01`–`fn10`), alle in `.text`
- **Werkzeug:** `./protect.sh` mit `KEEP_CONFIG_FILES=0`, `COMPILATION_MODE=keep`, `VM_SECTION_NAME=.vmp` und `/home/sule/Downloads/VMProtectDemo/vmprotect_con` (`VMProtect Ultimate v 3.12.0 (build 2903) Demo Version`).
- **Erkannter Marker in allen Läufen:** `Lade [V] 180001E40 VMProtectMarker "fn07_fold_hwid_and_disk"` → `virtualization`.
- **Analyseart:** Rein statisch (eigenes Python-PE32+-Skript ohne Drittpakete sowie Gegenprüfung von `AddressOfEntryPoint`, Sections, Import-DLLs und Relocations mit `x86_64-w64-mingw32-objdump -h/-p`). Keine Laufzeittests, keine Ausführung erzeugter DLLs, keine Disassemblierung von VMProtect-eigenen Binaries.
- **Umfang:** **38 Schutzläufe** insgesamt:
  - **Basis (`262144`):** `Pack=0, ImportProt=0, MemProt=0, ResourceProt=0, StripDebugInfo=1`, übrige Optionen `0`, `VM_EXECUTOR_COUNT=1` (3 Wiederholungen + 10 Einzelvariationen + 8 `_r2`-Wiederholungen [`pack1`, `res1`, `dbg1`, `kdbg1`, `vm1`, `stripdbg0`, `stripfix1`, `exec2`] + 2 Kombiläufe `CheckDebugger=1 + CheckKernelDebugger=1` = 23 Läufe).
  - **Default (`332544`):** `Pack=1, ImportProt=1, MemProt=1, ResourceProt=1, StripDebugInfo=1`, übrige Optionen `0`, `VM_EXECUTOR_COUNT=1` (3 Wiederholungen + 10 Einzelvariationen + 1 Wiederholung `def_kdbg1_r2` + 1 Kombilauf `def_dbg1_kdbg1` = 15 Läufe).
  - **Referenz:** Bereits vorhandenes `dist_win/vmp_c_demo_sdk_protected.dll` (laut `dist_win/vmp_c_demo_sdk.dll.vmp`: `Options="332544"`, `CheckKernelDebugger="false"`, `CompressionMode="1"`, `VMExecutorCount="1"`).
- **Hinweis zu `protect.sh`-Nebeneffekten:**
  - `OPT_PACK=1` setzt neben Bit `256` auch `CompressionMode="1"` in der `.vmp`-Projektdatei (bei `0` entsprechend `"0"`).
  - `OPT_CHECK_KERNEL_DEBUGGER=1` setzt neben Bit `131072` auch `CheckKernelDebugger="true"` (bei `0` entsprechend `"false"`).
  - `VM_EXECUTOR_COUNT` verändert **nicht** die Options-Bitmaske, sondern nur das XML-Attribut `VMExecutorCount`.
- **Aufräum-Verifikation:** Bei allen 38 Läufen war `returncode = 0`, `KEEP_CONFIG_FILES=0` hinterließ ausschließlich die jeweilige Ausgabe-DLL (keine `.vmp`/`.vms`), und alle Python-Parser-Werte zu `AddressOfEntryPoint` sowie Import-DLL-Listen stimmten mit `x86_64-w64-mingw32-objdump -p` überein.

---

## 2. Kurzüberblick: Signifikante Effekte vs. Randomisierungsrauschen

| Option | Bit | Basis (`262144`) | Default (`332544`) | Bewertung |
|---|---:|---|---|---|
| `OPT_PACK` | `256` | Gesamt `-554 KB` (-46 %), Raw von `.text`..`.tls`/`.vmp0` = `0`, `.vmp2` Entropie `~5,8 → 7,5`, `Export` nach `.vmp2`, `.reloc` `668 → 36 B`, Log `Komprimierung... 100%` | `0`: Gesamt `+922 KB` (+80 %), alle Raw-Sections wieder vorhanden, `.vmp2` Entropie `~7,7 → 6,5`, `Export` wieder `0xa000`, `.reloc` `36 → 668 B`, keine `Komprimierung...`-Zeile | **Eindeutig signifikant (massiv)** |
| `OPT_IMPORT_PROTECTION` | `512` | Gesamt `+14 KB`, `.vmp0` `+14,3 KB`, `.vmp1` `1.536/1.224 → 512/200 B`, `IAT` `1.224 → 200 B`, `Import` `200 → 220 B`, Importe **`9/144 → 10/15`** | `0`: exakt spiegelbildlich (`.vmp0` Virtual `-13,5 KB`, `.vmp1` `512/208 → 1.536/1.232 B`, Importe **`10/15 → 9/144`**) | **Eindeutig signifikant** |
| `OPT_MEMORY_PROTECTION` | `4096` | Gesamt **`+851 KB` (+71 %)**, `.vmp0` `+705 KB`, `.vmp2` `+147 KB`, Entropie `.vmp0/.vmp2` `~5,8 → 6,47` | `0`: Gesamt **`-481 KB` (-42 %)**, `.vmp0` Virtual `-706 KB`, `.vmp2` Raw `-481 KB`, Entropie `.vmp2` `~7,7 → 7,54` | **Eindeutig signifikant (massiv)** |
| `OPT_CHECK_DEBUGGER` | `1024` | Gesamt **`+161 KB` (+13 %)**, `.vmp0` `+151 KB`, `.vmp2` `+11 KB`, Importe unverändert (`9/144`) | Gesamt **`+198 KB`** (+17 % ggü. Median), `.vmp0` Virtual **`+379 KB`**, Importe unverändert (`10/15`) | **Eindeutig signifikant** |
| `OPT_RESOURCE_PROTECTION` | `65536` | `+1,5 / +4,1 KB` (`.vmp0` `+1,0 / +2,2 KB`), `Resource DD` bleibt `0` | `-4,1 KB` (`.vmp0` Virtual `+2,0 KB`), `Resource DD` bleibt `0` | **Kein signifikanter Effekt** (Input hat keine `.rsrc`) |
| `OPT_CHECK_KERNEL_DEBUGGER` | `131072` | Allein: `+1,0 / +3,1 KB`; mit `CheckDebugger=1`: `+9,2 / -1,0 KB` ggü. `base_dbg1` | Allein: `-22 / +71 KB` (`.vmp0` Virtual `+0,5 / +2,5 KB`); mit `CheckDebugger=1`: `.vmp0` Virtual `-4,2 KB` ggü. `def_dbg1` | **Kein eindeutiger Größeneffekt** (nur Rauschen) |
| `OPT_CHECK_VIRTUAL_MACHINE` | `2048` | `-1,0 / -2,6 KB` (`.vmp0` `-0,2 / -0,6 KB`), keine Import-/Header-Änderung | `-5,1 KB` (`.vmp0` Virtual `-0,5 KB`), keine Import-/Header-Änderung | **Kein signifikanter Größeneffekt** (nur Rauschen) |
| `OPT_STRIP_DEBUG_INFO` | `262144` | `0`: `+0,5 / -1,5 KB`; alle 9 `.debug_*`-Sections und 1.470 COFF-Symbole werden **trotz `0`** entfernt | `0`: `-43 KB` (`.vmp0` Virtual `-1,0 KB`); ebenfalls 14 Sections, `syms = 0`, `Debug DD = 0` | **Kein Effekt auf diesem Input** (kein PE-Debug-Dir) |
| `OPT_STRIP_FIXUPS` | `32768` | `-2,6 / +0 KB`, `.reloc` unverändert `1.024 / 668 B` (`309` objdump-Zeilen), keine Warnung | `+16 KB` (`.vmp0` Virtual `+0,2 KB`), `.reloc` unverändert `512 / 36 B` (`15` objdump-Zeilen), keine Warnung | **Kein Effekt** (Relocs bleiben bei DLL erhalten) |
| `VM_EXECUTOR_COUNT` | *(XML)* | `2`: `-0,5 KB` (r1) bzw. **`+9,7 KB`** (r2, `.vmp0` `+5,1 KB`, `.vmp2` `+4,4 KB`) | `2`: `-7,7 KB` (`.vmp0` Virtual `+2,7 KB`) | **Nicht eindeutig signifikant** (1 Marker; Rauschen/Ausreißer) |

---

## 3. Gemessene Randomisierung / Grundrauschen

Alle geschützten Ausgabedateien waren bitverschieden (3/3 eindeutige SHA-256 bei `base_r1..r3`, 4/4 eindeutige SHA-256 bei `def_r1..r3` inkl. `dist_win`-Referenz). `AddressOfEntryPoint` und DataDirectory-RVAs innerhalb von `.vmp2` werden in jedem Lauf neu randomisiert.

- **Ungepackt (`Basis = 262144`, `OPT_PACK = 0`):**
  - `base_r1..r3`: Gesamtgröße `1.200.128 – 1.201.664 B` (Spanne **1.536 B ≈ 1,5 KB**), `.vmp0` Virtual `924.515 – 925.381 B` (Spanne **866 B**), `.vmp2` Virtual `253.000 – 253.736 B` (Spanne **736 B**), `.vmp0/.vmp2`-Entropie `5,65 – 6,00` (Streubreite ~`0,35` Bit!).
  - **Wichtige Beobachtung zu Ausreißern:** In einzelnen Läufen identischer Optionen traten ungepackt auch Sprünge von **`~10 KB`** auf (`base_dbg1_kdbg1` vs. `base_dbg1_kdbg1_r2`: `1.371.648` vs. `1.361.408 B`, Spanne **10.240 B**; `base_exec2` vs. `base_exec2_r2`: `1.200.640` vs. `1.210.880 B`, Spanne **10.240 B** — jeweils ca. `+5 KB` in `.vmp0` und `+4,5–5 KB` in `.vmp2`). Deshalb sind ungepackte Einzelabweichungen `< 2 KB` eindeutig Rauschen und selbst `~2–10 KB` ohne klare Wiederholbarkeit nicht sicher als Optionseffekt zu werten.
- **Gepackt (`Default = 332544`, `OPT_PACK = 1`):**
  - `def_r1..r3`: Gesamtgröße `1.121.792 – 1.155.584 B` (Spanne **33.792 B ≈ 33 KB**; mit `dist_win`-Referenz `1.108.992 B` sogar **46.592 B ≈ 45,5 KB**!).
  - Noch stärker bei `def_kdbg1` (r1 vs. r2): `1.125.376` vs. `1.218.048 B` (Spanne **92.672 B ≈ 90,5 KB**!), obwohl die *unkomprimierte* `.vmp0`-VirtualSize nur um `1.916 B` differierte (`1.644.275` vs. `1.646.191 B`).
  - **Fazit für die Auswertung:** Bei aktivem `OPT_PACK=1` schwankt die *komprimierte* `.vmp2`-Dateigröße stark (bis ~90 KB), während **`.vmp0` VirtualSize** sehr stabil bleibt (`def_r1..r3`: `1.643.537 – 1.644.272 B`, Spanne nur **735 B**!) und deshalb der zuverlässigere Indikator für reale Code-/Datenänderungen ist.

---

## 4. Vollständige Messwerte gegen Basis (`262144`)

Referenz für `Δ Datei`: **`base_r1` = `1.201.152 B`** (zugleich Median von `base_r1..r3` mit `1.200.128 / 1.201.152 / 1.201.664 B`; `.vmp0` Virtual-Median = `924.740 B`). Alle Section-Angaben als `Raw / Virtual` in Bytes; Entropie als Shannon-Entropie (Bit/Byte) für `.vmp0 / .vmp2`.

| Lauf | Maske | Datei (B) | Δ Datei | `.text` | `.edata` | `.idata` | `.reloc` | `.vmp0` | `.vmp1` | `.vmp2` | EntryPoint (Sec.) | Imp. (DLL / Fns) | Entr. `.vmp0/.vmp2` | Log `Kompr.` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `UNPROTECTED` | `—` | 137.291 | — | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 512 / 64 | — | — | — | `0x000011f0` (`.text`) | 9 / 41 | — / — | — |
| `base_r1` | `262144` | 1.201.152 | +0 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 925.184 / 924.740 | 1.536 / 1.224 | 253.952 / 253.736 | `0x001223cd` (`.vmp2`) | 9 / 144 | 5,99 / 6,00 | Nein |
| `base_r2` | `262144` | 1.200.128 | -1.024 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 924.672 / 924.515 | 1.536 / 1.224 | 253.440 / 253.000 | `0x000f8015` (`.vmp2`) | 9 / 144 | 5,83 / 5,81 | Nein |
| `base_r3` | `262144` | 1.201.664 | +512 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 925.696 / 925.381 | 1.536 / 1.224 | 253.952 / 253.640 | `0x001031f8` (`.vmp2`) | 9 / 144 | 5,65 / 5,68 | Nein |
| `base_pack1` | `262400` | 646.656 | **-554.496** | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 925.479 | 1.536 / 1.232 | 643.072 / 642.696 | `0x00110578` (`.vmp2`) | 9 / 144 | — / 7,50 | **Ja** |
| `base_pack1_r2` | `262400` | 647.168 | **-553.984** | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 921.923 | 1.536 / 1.232 | 643.584 / 643.400 | `0x0018428d` (`.vmp2`) | 9 / 144 | — / 7,56 | **Ja** |
| `base_import1` | `262656` | 1.214.976 | **+13.824** | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 939.520 / 939.036 | **512 / 200** | 254.464 / 254.344 | `0x0011a858` (`.vmp2`) | **10 / 15** | 5,92 / 5,95 | Nein |
| `base_mem1` | `266240` | 2.052.608 | **+851.456** | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 1.629.696 / 1.629.325 | 1.536 / 1.224 | 400.896 / 400.792 | `0x001c8c6e` (`.vmp2`) | 9 / 144 | **6,47 / 6,46** | Nein |
| `base_res1` | `327680` | 1.202.688 | +1.536 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 926.208 / 925.769 | 1.536 / 1.224 | 254.464 / 254.376 | `0x00119cb5` (`.vmp2`) | 9 / 144 | 5,79 / 5,85 | Nein |
| `base_res1_r2` | `327680` | 1.205.248 | +4.096 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 927.232 / 926.972 | 1.536 / 1.224 | 256.000 / 255.576 | `0x001120f9` (`.vmp2`) | 9 / 144 | 5,83 / 5,87 | Nein |
| `base_dbg1` | `263168` | 1.362.432 | **+161.280** | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 1.075.712 / 1.075.380 | 1.536 / 1.224 | 264.704 / 264.264 | `0x0014753f` (`.vmp2`) | 9 / 144 | 5,87 / 5,94 | Nein |
| `base_dbg1_r2` | `263168` | 1.362.432 | **+161.280** | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 1.075.712 / 1.075.688 | 1.536 / 1.224 | 264.704 / 264.680 | `0x001384a5` (`.vmp2`) | 9 / 144 | 5,74 / 5,82 | Nein |
| `base_kdbg1` | `393216` | 1.202.176 | +1.024 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 925.696 / 925.296 | 1.536 / 1.224 | 254.464 / 254.120 | `0x0011fd68` (`.vmp2`) | 9 / 144 | 5,80 / 5,82 | Nein |
| `base_kdbg1_r2` | `393216` | 1.204.224 | +3.072 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 927.232 / 926.852 | 1.536 / 1.224 | 254.976 / 254.744 | `0x000f9d08` (`.vmp2`) | 9 / 144 | 5,80 / 5,83 | Nein |
| `base_dbg1_kdbg1` | `394240` | 1.371.648 | **+170.496** | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 1.080.320 / 1.079.949 | 1.536 / 1.224 | 269.312 / 268.808 | `0x0011f8de` (`.vmp2`) | 9 / 144 | 5,86 / 5,96 | Nein |
| `base_dbg1_kdbg1_r2` | `394240` | 1.361.408 | **+160.256** | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 676* | 1.075.200 / 1.075.085 | 1.536 / 1.224 | 264.192 / 264.168 | `0x00120e28` (`.vmp2`) | 9 / 144 | 5,76 / 5,82 | Nein |
| `base_vm1` | `264192` | 1.200.128 | -1.024 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 924.672 / 924.551 | 1.536 / 1.224 | 253.440 / 253.080 | `0x0011d840` (`.vmp2`) | 9 / 144 | 5,94 / 5,96 | Nein |
| `base_vm1_r2` | `264192` | 1.198.592 | -2.560 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 924.160 / 924.134 | 1.536 / 1.224 | 252.416 / 252.280 | `0x00118735` (`.vmp2`) | 9 / 144 | 5,49 / 5,50 | Nein |
| `base_stripdbg0` | `0` | 1.201.664 | +512 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 925.696 / 925.196 | 1.536 / 1.224 | 253.952 / 253.528 | `0x0012acb0` (`.vmp2`) | 9 / 144 | 5,75 / 5,79 | Nein |
| `base_stripdbg0_r2` | `0` | 1.199.616 | -1.536 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 924.672 / 924.504 | 1.536 / 1.224 | 252.928 / 252.632 | `0x00104318` (`.vmp2`) | 9 / 144 | 5,64 / 5,64 | Nein |
| `base_stripfix1` | `294912` | 1.198.592 | -2.560 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 924.160 / 923.725 | 1.536 / 1.224 | 252.416 / 252.152 | `0x000f4ebf` (`.vmp2`) | 9 / 144 | 5,95 / 5,95 | Nein |
| `base_stripfix1_r2` | `294912` | 1.201.152 | +0 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 925.184 / 924.746 | 1.536 / 1.224 | 253.952 / 253.528 | `0x0010a2f9` (`.vmp2`) | 9 / 144 | 5,86 / 5,87 | Nein |
| `base_exec2` | `262144` | 1.200.640 | -512 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 925.184 / 924.812 | 1.536 / 1.224 | 253.440 / 253.128 | `0x00113556` (`.vmp2`) | 9 / 144 | 5,86 / 5,90 | Nein |
| `base_exec2_r2` | `262144` | 1.210.880 | +9.728 | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 930.304 / 929.840 | 1.536 / 1.224 | 258.560 / 258.168 | `0x00129141` (`.vmp2`) | 9 / 144 | 5,74 / 5,82 | Nein |

\*`.reloc` VirtualSize `676` statt `668` (+8 B) entsteht zufällig dadurch, dass das TLS-Directory in `base_dbg1_kdbg1_r2` bei RVA `0x122ff0` eine 4-KB-Seitengrenze überschreitet (`0x122ff0/0x122ff8` in Seite `0x122000`, `0x123000..0x123028` in Seite `0x123000`), wodurch ein zusätzlicher Relocation-Chunk-Header (8 B) benötigt wird.

---

## 5. Vollständige Messwerte gegen Default (`332544`)

Referenz für `Δ Datei`: **`def_r2` = `1.147.392 B`** (Median von `def_r1..r3` = `1.121.792 / 1.147.392 / 1.155.584 B`; `.vmp0` Virtual-Median = `1.643.731 B`).

| Lauf | Maske | Datei (B) | Δ Datei | `.text` | `.edata` | `.idata` | `.reloc` | `.vmp0` | `.vmp1` | `.vmp2` | EntryPoint (Sec.) | Imp. (DLL / Fns) | Entr. `.vmp0/.vmp2` | Log `Kompr.` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `dist_win_ref` | `332544` | 1.108.992 | -38.400 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 1.644.935 | 512 / 208 | 1.106.432 / 1.106.248 | `0x00268eaf` (`.vmp2`) | 10 / 15 | — / 7,62 | *(ref)* |
| `def_r1` | `332544` | 1.121.792 | -25.600 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 1.643.537 | 512 / 208 | 1.119.232 / 1.119.176 | `0x00299054` (`.vmp2`) | 10 / 15 | — / 7,68 | Ja |
| `def_r2` | `332544` | 1.147.392 | +0 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 1.643.731 | 512 / 208 | 1.144.832 / 1.144.776 | `0x002738fa` (`.vmp2`) | 10 / 15 | — / 7,75 | Ja |
| `def_r3` | `332544` | 1.155.584 | +8.192 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 1.644.272 | 512 / 208 | 1.153.024 / 1.152.856 | `0x001c4461` (`.vmp2`) | 10 / 15 | — / 7,76 | Ja |
| `def_pack0` | `332288` | 2.069.504 | **+922.112** | 9.728 / 9.376 | 512 / 422 | 2.560 / 2.164 | 1.024 / 668 | 1.646.592 / 1.646.226 | 512 / 200 | 401.920 / 401.736 | `0x001bd0a8` (`.vmp2`) | 10 / 15 | **6,50 / 6,47** | **Nein** |
| `def_import0` | `332032` | 1.140.224 | -7.168 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / **1.630.203** | **1.536 / 1.232** | 1.136.640 / 1.136.536 | `0x001b916d` (`.vmp2`) | **9 / 144** | — / 7,71 | Ja |
| `def_mem0` | `328448` | 666.112 | **-481.280** | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / **938.112** | 512 / 208 | 663.552 / 663.288 | `0x00185a27` (`.vmp2`) | 10 / 15 | — / **7,54** | Ja |
| `def_res0` | `267008` | 1.143.296 | -4.096 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 1.645.684 | 512 / 208 | 1.140.736 / 1.140.712 | `0x001e493e` (`.vmp2`) | 10 / 15 | — / 7,73 | Ja |
| `def_dbg1` | `333568` | 1.345.536 | **+198.144** | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / **2.022.490** | 512 / 208 | 1.342.976 / 1.342.776 | `0x0021a3fa` (`.vmp2`) | 10 / 15 | — / 7,76 | Ja |
| `def_kdbg1` | `463616` | 1.125.376 | -22.016 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 44* | 0 / 1.644.275 | 512 / 208 | 1.122.816 / 1.122.424 | `0x0025f2ef` (`.vmp2`) | 10 / 15 | — / 7,71 | Ja |
| `def_kdbg1_r2` | `463616` | 1.218.048 | +70.656 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 1.646.191 | 512 / 208 | 1.215.488 / 1.215.064 | `0x001b02b2` (`.vmp2`) | 10 / 15 | — / 7,80 | Ja |
| `def_dbg1_kdbg1` | `464640` | 1.390.592 | **+243.200** | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / **2.018.294** | 512 / 208 | 1.388.032 / 1.388.008 | `0x00233e1a` (`.vmp2`) | 10 / 15 | — / 7,82 | Ja |
| `def_vm1` | `334592` | 1.142.272 | -5.120 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 1.643.188 | 512 / 208 | 1.139.712 / 1.139.432 | `0x001f7cf1` (`.vmp2`) | 10 / 15 | — / 7,76 | Ja |
| `def_stripdbg0` | `70400` | 1.104.384 | -43.008 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 1.642.760 | 512 / 208 | 1.101.824 / 1.101.384 | `0x00283485` (`.vmp2`) | 10 / 15 | — / 7,69 | Ja |
| `def_stripfix1` | `365312` | 1.163.776 | +16.384 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 1.643.920 | 512 / 208 | 1.161.216 / 1.161.160 | `0x001c99e8` (`.vmp2`) | 10 / 15 | — / 7,77 | Ja |
| `def_exec2` | `332544` | 1.139.712 | -7.680 | 0 / 9.376 | 0 / 422 | 0 / 2.164 | 512 / 36 | 0 / 1.646.455 | 512 / 208 | 1.137.152 / 1.136.808 | `0x002ab1f1` (`.vmp2`) | 10 / 15 | — / 7,68 | Ja |

\*`.reloc` VirtualSize `44` statt `36` (+8 B) entsteht in `def_kdbg1` ebenfalls zufällig durch eine 4-KB-Seitengrenze im TLS-Directory (`RVA = 0x2a1ff8`, Länge `40 B` → `0x2a1ff8` bis `0x2a201f`, mit Relocations bis `0x2a2030`).

---

## 6. Konstanten über alle 38 Schutzläufe

Unabhängig von allen getesteten Optionen gelten folgende Invarianten:
- **Section-Liste & Flags:** exakt **14 Sections** (`.eh_frame` wird auf `.eh_fram` gekürzt; alle 9 `.debug_*`-Sections und COFF-Symbole/Overlay entfallen; `.vmp0` `0x60000020`, `.vmp1` `0xc0000040`, `.vmp2` `0x68000060` inkl. `MEM_NOT_PAGED`, `.reloc` `0x42000040`).
- **`DllCharacteristics`:** unverändert `0x0160` (ASLR/`DYNAMIC_BASE` bleibt gesetzt).
- **`AddressOfEntryPoint`:** liegt **immer** in `.vmp2`, mit in jedem Lauf unterschiedlicher RVA.
- **Exports:** Alle 10 Export-RVAs (`fn01`–`fn10`) bleiben unverändert und zeigen weiter in `.text` (`Export`-DataDirectory bleibt `422 B`, wandert aber bei `OPT_PACK=1` von `0xa000`/`.edata` nach `.vmp2`).
- **Exception- und TLS-DataDirectory:** `Exception` wächst in **allen** 38 Läufen von `588 B` auf exakt **`12.552 B`**; `TLS` bleibt exakt `40 B`; `Resource` und `Debug` bleiben `0`.
- **CLI-Logs:** In keinem der 38 Läufe traten `[Warnung]`-, `[Fehler]`- oder `stderr`-Meldungen auf. Die einzige strukturelle Log-Änderung ist die Zeile **`Komprimierung... 100%`**, die exakt dann erscheint, wenn `OPT_PACK=1` gesetzt ist (bei `OPT_PACK=0` folgt direkt `Speichern... 100%` → `Startcode speichern... 100%`).

---

## 7. Import-Tabellen im Detail (`OPT_IMPORT_PROTECTION`)

Über alle 38 Läufe hinweg existieren exakt **zwei** Import-Profile (keine andere Option — auch nicht `CheckDebugger`, `CheckKernelDebugger`, `CheckVirtualMachine`, `MemoryProtection` oder `Pack` — verändert die Import-Tabelle!). `VMProtectSDK64.dll` wird in **allen** geschützten Varianten entfernt.

| Import-DLL | Ungeschützt | `OPT_IMPORT_PROTECTION = 0` *(9 Deskriptoren / 144 Einträge)* | `OPT_IMPORT_PROTECTION = 1` *(10 Deskriptoren / 15 Einträge)* |
|---|---:|---:|---:|
| `VMProtectSDK64.dll` | 2 | **entfernt** | **entfernt** |
| `ADVAPI32.dll` | 3 | 3 | 1 (`RegCloseKey`) |
| `KERNEL32.dll` *(Original-Deskriptor)* | 20 | 20 | 1 (`DeleteCriticalSection`) |
| `api-ms-win-crt-heap-l1-1-0.dll` | 2 | 2 | 1 (`calloc`) |
| `api-ms-win-crt-math-l1-1-0.dll` | 1 | 1 | 1 (`log2`) |
| `api-ms-win-crt-private-l1-1-0.dll` | 1 | 1 | 1 (`memcpy`) |
| `api-ms-win-crt-runtime-l1-1-0.dll` | 7 | 7 | 1 (`_execute_onexit_table`) |
| `api-ms-win-crt-stdio-l1-1-0.dll` | 3 | 3 | 1 (`__acrt_iob_func`) |
| `api-ms-win-crt-string-l1-1-0.dll` | 2 | 2 | 1 (`strlen`) |
| `KERNEL32.dll` *(VMProtect-Eintrag 2)* | — | **105** (`GetSystemTimeAsFileTime`, `CreateEventA`, `VirtualProtect`, `VirtualAlloc`, `WriteProcessMemory`, `OpenThread`, ...) | 1 (`GetSystemTimeAsFileTime`) |
| `KERNEL32.dll` *(VMProtect-Eintrag 3)* | — | — | **6** (`GetModuleHandleA`, `LoadLibraryA`, `GetProcAddress`, `HeapAlloc`, `HeapFree`, `ExitProcess`) |
| **Summe** | **9 / 41** | **9 / 144** | **10 / 15** |
| `Import` / `IAT` DataDirectory | `2.164 / 400 B` | `200 / 1.224 B` | `220 / 200 B` |
| `.vmp1` Raw / Virtual (Entropie) | — | `1.536 / 1.224–1.232 B` (`~2,57–2,65`) | `512 / 200–208 B` (`~0,84–0,87`) |

---

## 8. Detailbefunde und Wechselwirkungen je Option

1. **`OPT_PACK` (`256`, plus `CompressionMode=1`):**
   - Einzige Option, die die Raw-Größe der Original-Sections (`.text`, `.data`, `.rdata`, `.eh_fram`, `.pdata`, `.xdata`, `.edata`, `.idata`, `.tls`) sowie von `.vmp0` auf `0` setzt und alles komprimiert in `.vmp2` ablegt.
   - Verschiebt das `Export`-DataDirectory von `0xa000` (`.edata`) nach `.vmp2` und reduziert `.reloc` von `1.024 / 668 B` auf `512 / 36 B` (Ausnahme: `44 B` bei TLS-Seitengrenze).
   - Steigert die `.vmp2`-Entropie deutlich (`5,68–6,00 → 7,50–7,56` ohne `MemProt`; `6,47 → 7,68–7,82` mit `MemProt`).
   - Im ungepackten Vergleich (`base_mem1` vs. `def_pack0`) sieht man, warum `def_r1..r3` (`~1,12–1,16 MB`) trotz `Pack=1` fast doppelt so groß bleiben wie `base_pack1` (`~647 KB`): `MemoryProtection` fügt ~`851 KB` mit relativ hoher Entropie (`~6,47 Bit/Byte`) hinzu, die sich deutlich schlechter komprimieren lassen als die übrigen Sections.

2. **`OPT_IMPORT_PROTECTION` (`512`):**
   - Reduziert die statisch sichtbaren Importe von 144 auf 15 Einträge (Alibi-Import je DLL + 6 Loader-APIs in `KERNEL32.dll`), erhöht jedoch `.vmp0` VirtualSize reproduzierbar um **`~14 KB`** (ungepackt `924,7 → 939,0 KB`, gepackt `1.630,2 → 1.643,7 KB`).
   - Verkleinert `.vmp1` von `1.536 B` (`IAT = 1.224 B`) auf `512 B` (`IAT = 200 B`); deren Entropie fällt wegen der Null-Polsterung von `~2,59` auf `~0,85`.

3. **`OPT_MEMORY_PROTECTION` (`4096`):**
   - Größter Einzelfaktor beim Platzbedarf: ungepackt **`+851 KB`** (`+705 KB` `.vmp0`, `+147 KB` `.vmp2`), gepackt **`+481 KB`** (`def_mem0` `666 KB` vs. `def_r2` `1.147 KB`).
   - Die Effekte von `MemoryProtection` und `ImportProtection` addieren sich ungepackt nahezu exakt: `base` (`1.201 KB`) + `MemProt` (`+851 KB`) + `ImportProt` (`+14 KB`) ≈ `2.066 KB` vs. gemessenem `def_pack0` = **`2.069.504 B`**.

4. **`OPT_CHECK_DEBUGGER` (`1024`):**
   - Eindeutige, reproduzierbare Vergrößerung ohne Änderung an Import-Tabelle oder DataDirectories:
     - Ohne `MemProt` (`base_dbg1`, `base_dbg1_r2`): exakt **`1.362.432 B` (+161 KB)**; `.vmp0` `+151 KB`, `.vmp2` `+11 KB`.
     - Mit `MemProt` und `Pack` (`def_dbg1`, `def_dbg1_kdbg1`): `.vmp0` VirtualSize steigt um **`+375 bis +379 KB`** (`1.644 KB → 2.018–2.022 KB`), also mehr als doppelt so stark wie ohne `MemProt` (Hinweis darauf, dass die zusätzlichen Anti-Debug-Bereiche mit `MemoryProtection` interagieren).

5. **`OPT_RESOURCE_PROTECTION` (`65536`):**
   - `vmp_c_demo_sdk.dll` enthält kein `.rsrc`-Directory (`0x0/0`). Deshalb zeigt das Flag erwartungsgemäß keinen signifikanten Effekt; ein echter Unterschied wäre nur an einer PE-Datei mit eingebetteten Ressourcen (z. B. VersionInfo/Manifest/Icons) zu prüfen.

6. **`OPT_CHECK_KERNEL_DEBUGGER` (`131072` + `CheckKernelDebugger="true"`):**
   - Weder allein (`base_kdbg1`, `def_kdbg1`) noch in Kombination mit `OPT_CHECK_DEBUGGER=1` (`base_dbg1_kdbg1`, `def_dbg1_kdbg1`) zeigt sich ein reproduzierbarer Größen-, Import- oder Log-Effekt jenseits des gemessenen Randomisierungsrauschens. (Statisch schließt das winzige zusätzliche Checks innerhalb von `.vmp0/.vmp2` nicht aus — die hier analysierten Header/Größen/Importe bleiben jedoch unauffällig.)

7. **`OPT_CHECK_VIRTUAL_MACHINE` (`2048`):**
   - Kein messbarer Größen-, Import-, DataDirectory- oder Log-Unterschied in beiden Profilen (`base_vm1` r1/r2 sogar leicht *unter* `base_r1..r3`: `-1,0 / -2,6 KB`; `def_vm1`: `.vmp0` Virtual `-0,5 KB`). Kleine eingebettete Anti-VM-Prüfroutinen fallen ggf. im KB-Rauschen nicht auf.

8. **`OPT_STRIP_DEBUG_INFO` (`262144`):**
   - Selbst bei **`OPT_STRIP_DEBUG_INFO=0`** (`base_stripdbg0` mit Bitmaske **`0`**, `def_stripdbg0` mit Bitmaske **`70400`**) werden sämtliche 9 MinGW-DWARF-Sections sowie alle 1.470 COFF-Symbole und der 32.331-Byte-Trailer entfernt (`14` Sections, `syms = 0`, `trailing_bytes = 0`).
   - Konsistent mit dem leeren PE-Debug-DataDirectory (`0x0/0`) der Eingabe-DLL: es liegen keine CodeView-/PDB-Debug-Directory-Einträge vor, auf die das Flag wirken könnte.

9. **`OPT_STRIP_FIXUPS` (`32768`):**
   - Trotz gesetztem Flag bleibt `.reloc` in beiden Profilen vollständig erhalten (`base_stripfix1`: `1.024 / 668 B`, `309` Zeilen in `objdump -p`; `def_stripfix1`: `512 / 36 B`, `15` Zeilen), und `DllCharacteristics` behält `DYNAMIC_BASE` (`0x0160`). Es erfolgt keine Warnung im CLI-Log — VMProtect verwirft die Fixups bei dieser relozierbaren DLL nicht.

10. **`VM_EXECUTOR_COUNT` (`1` vs. `2`):**
    - Verändert nur das XML-Attribut `VMExecutorCount` (Options-Bitmaske bleibt unverändert).
    - Bei `vmp_c_demo_sdk.dll` existiert nur **1** geschützter Marker (`fn07`). Im ersten Basis-Lauf (`base_exec2`) lag die Größe `512 B` unter `base_r1`, im zweiten (`base_exec2_r2`) **`+9,7 KB`** darüber (`.vmp0` `+5,1 KB`, `.vmp2` `+4,4 KB`); im Default-Lauf (`def_exec2`) lag `.vmp0` Virtual `+2,7 KB` über dem Median. Da ein gleichartiger `+10 KB`-Ausreißer auch bei `base_dbg1_kdbg1` r1 auftrat, ist dieser Unterschied mit nur 2 Läufen und 1 Marker nicht als eindeutiger Effekt von `VMExecutorCount=2` belegt.
