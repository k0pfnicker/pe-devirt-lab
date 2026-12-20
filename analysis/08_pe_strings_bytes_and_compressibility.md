# String-Überleben, Byte-Diff, Komprimierbarkeit & `.pdata`-Abgleich (Welle 3)

Rein statische Analyse unserer eigenen Artefakte in `/home/sule/.gemini/antigravity/scratch/vmp_c_demo/` (`vmp_c_demo_sdk.dll`, `vmp_c_demo_sdk_all.dll`, `dist_win/vmp_c_demo_sdk_protected.dll`, `dist_win/vmp_c_demo_sdk_all_protected.dll`, `libvmp_c_demo_sdk.so`, `dist/libvmp_c_demo_sdk_protected.so`) sowie zweier temporär in `_work_w3_sections/` direkt per `vmprotect_con` (ohne `protect.sh`) erzeugter `Pack=0`-Referenzläufe (`Options="332288"`, `CompressionMode="0"`, `VMExecutorCount="1"`, `VMCodeSectionName=".vmp"`):
- `sdk_pack0.dll` (`vmp_c_demo_sdk.dll`, 1 Marker `[V] fn07`): **2.073.600 B** (`.vmp0` 1.648.128 B, `.vmp1` 512 B, `.vmp2` 404.480 B)
- `sdk_all_pack0.dll` (`vmp_c_demo_sdk_all.dll`, 10 Marker `5M/4V/1U`): **2.112.000 B** (`.vmp0` 1.688.576 B, `.vmp1` 512 B, `.vmp2` 401.408 B)

Keine Laufzeittests, **kein** Disassembly von VMProtect-Code (`.vmp0`/`.vmp2`/Handler), keine Änderungen an Projektdateien, `dist/`, `dist_win/` oder Berichten `01`–`06`.

---

## 1. String-Überleben (ASCII & UTF-16LE)

In **keiner** der getesteten PE- oder ELF-Dateien traten UTF-16LE-Treffer auf; sämtliche Treffer sind ASCII. Notation: `A<n>(Regionen)` bzw. `–` (nicht gefunden).

### 1.1 Windows-Strings aus `sys_ops.c` (PE)

| String (`sys_ops.c`) | `sdk.dll` (orig) | `sdk_pack0` (`Pack=0`) | `sdk_prot` (`Pack=1`) | `sdk_all.dll` (orig) | `sdk_all_pack0` (`Pack=0`) | `sdk_all_prot` (`Pack=1`) |
| --- | --- | --- | :---: | --- | --- | :---: |
| `SOFTWARE\Microsoft\Cryptography` | `A1(.rdata)` | `A1(.rdata)` | – | `A1(.rdata)` | `A1(.rdata)` | – |
| `MachineGuid` | `A1(.rdata)` | `A1(.rdata)` | – | `A1(.rdata)` | `A1(.rdata)` | – |
| `fallback-win-0000` *(s. Hinweis)* | – | – | – | – | – | – |
| `C:\` | `A1(.rdata)` | `A1(.rdata)` | – | `A1(.rdata)` | `A1(.rdata)` | – |
| `unknown` *(s. Hinweis)* | `A2(.text)` | `A3(.text,.vmp0)` | – | `A2(.text)` | `A3(.vmp0)` | – |
| `Windows` | `A2(.rdata,.text)` | `A2(.rdata,.text)` | – | `A2(.rdata,.text)` | `A2(.rdata,.vmp0)` | – |
| `x86_64` *(nur DWARF-Pfad/Triplet)* | `A57(.debug_*)` | – | – | `A57(.debug_*)` | – | – |
| `arm64` *(vom Compiler zerteilt)* | – | – | – | – | – | – |
| `SOFTWARE\Microsoft\Windows NT\CurrentVersion` | `A1(.rdata)` | `A1(.rdata)` | – | `A1(.rdata)` | `A1(.rdata)` | – |
| `CurrentBuild` | `A1(.rdata)` | `A1(.rdata)` | – | `A1(.rdata)` | `A1(.rdata)` | – |
| `HARDWARE\DESCRIPTION\System\CentralProcessor\0` | `A1(.rdata)` | `A1(.rdata)` | – | `A1(.rdata)` | `A1(.rdata)` | – |
| `ProcessorNameString` | `A1(.rdata)` | `A1(.rdata)` | – | `A1(.rdata)` | `A1(.rdata)` | – |
| `%s\|%s\|%s` | `A1(.rdata)` | `A1(.rdata)` | – | `A1(.rdata)` | `A1(.rdata)` | – |
| `0123456789ABCDEF` | `A1(.rdata)` | `A1(.rdata)` | – | `A1(.rdata)` | `A1(.rdata)` | – |

**Hinweise:**
- `fallback-win-0000` (ebenso `arm64`) steht schon in der ungeschützten DLL nicht als zusammenhängender String in `.rdata`, sondern als zerteilte Inline-Immediate-Bytes in `.text` (der Teilstring `fallback` ist in `sdk.dll` auffindbar).
- **`Pack=0` verschlüsselt keine User-Strings in `.rdata`:** Alle 9 `.rdata`-Literale überleben unverändert. In `sdk_all_pack0` (alle `fn01`–`fn10` markiert) wandern die Inline-Literale `unknown` (2×) und `Windows` (1×) mit dem geschützten Code von `.text` nach `.vmp0`; ein **zusätzliches** `unknown` erscheint in beiden `Pack=0`-Läufen an fester Position im VMProtect-Stub (`sdk_pack0`: `0x312c6`, `sdk_all_pack0`: `0x316c6`, also je `.vmp0+0x2c6c6`).
- **`Pack=1` eliminiert 100 % der `sys_ops.c`-Literale im Klartext.**

### 1.2 Funktions-/Marker-Namen & SDK-Strings (PE)

| String | `sdk.dll` | `sdk_pack0` | `sdk_prot` | `sdk_all.dll` | `sdk_all_pack0` | `sdk_all_prot` |
| --- | --- | --- | --- | --- | --- | --- |
| `fn01`–`fn06`, `fn08`–`fn10` | `A3(.debug_info,.edata,COFF_STRTAB)` | `A1(.edata)` | `A1(.vmp2)` | `A4(+.rdata)` | `A1(.edata)` | `A1(.vmp2)` |
| `fn07_fold_hwid_and_disk` | `A4(.debug_info,.edata,.rdata,COFF_STRTAB)` | `A1(.edata)` | `A1(.vmp2)` | `A4(+.rdata)` | `A1(.edata)` | `A1(.vmp2)` |
| `VMProtectSDK64.dll` | `A1(.idata)` | – | – | `A1(.idata)` | – | – |
| `VMProtectBeginVirtualization` | `A4(.debug_info,.idata,COFF_STRTAB)` | – | – | `A4(...)` | – | – |
| `VMProtectBeginMutation` | – | – | – | `A4(...)` | – | – |
| `VMProtectBeginUltra` | – | – | – | `A4(...)` | – | – |
| `VMProtectEnd` | `A4(.debug_info,.idata,COFF_STRTAB)` | – | – | `A4(...)` | – | – |
| `VMProtectDemo` | `A1(.debug_line_str)` | – | – | `A1(.debug_line_str)` | – | – |

*(In `Pack=0` und `Pack=1` sind **alle** Marker-Strings in `.rdata` überschrieben bzw. gepackt und **alle** `VMProtect*`-Strings entfernt; `fn01`–`fn10` überleben je genau 1× ausschließlich als Exportnamen in `.edata` bzw. `.vmp2`.)*

### 1.3 Linux-Strings, `fn01`–`fn10` & SDK-Strings (ELF `.so`)

| String | `libvmp_c_demo_sdk.so` (orig) | `dist/libvmp_c_demo_sdk_protected.so` (`Pack=1`) |
| --- | --- | --- |
| `/etc/machine-id`, `/var/lib/dbus/machine-id`, `/sys/block` (2×), `/sys/block/%s/size`, `/proc/cpuinfo`, `model name`, `%s\|%s\|%s`, `0123456789ABCDEF` | jeweils in `.rodata` | **– (alle entfernt/gepackt)** |
| `fallback-host-0000` | – *(Teilstring `fallback` im Code)* | – |
| `fn01_...`–`fn10_...` *(außer `fn07`: orig `A4` inkl. `.rodata`)* | `A3(.debug_str,.dynstr,.strtab)` | **`A1(.dynstr)`** *(Export-Symbol)* |
| `libVMProtectSDK64.so`, `VMProtectBeginVirtualization`, `VMProtectEnd` | `A1(.dynstr)` bzw. `A3(...)` | **– (alle entfernt)** |
| `Linux` | `A1(.dynstr)` | `A1(.dynstr)` *(nur im `DT_RUNPATH` `.../Lib/Linux`!)* |
| `VMProtectDemo` | `A2(.debug_line_str,.dynstr)` | `A1(.dynstr)` *(nur im `DT_RUNPATH`!)* |

---

## 2. Reiner Byte-Diff von `fn01`–`fn10` in `.text` (ungeschützt vs. `Pack=0`, ohne Disassembly)

Basis der Spannen sind die exakt übereinstimmenden `.pdata`-Grenzen (`Begin..End`). Bei `Options="332288"` ist `ImportProtection=1` aktiv.

### 2.1 `vmp_c_demo_sdk.dll` vs. `sdk_pack0.dll` (1 Marker: `fn07`)

| Fn | Spanne (Länge) | Geändert | Anteil | Unver. Prefix / Suffix | Änderungsfenster (`span`) | Zusammenhängende Läufe (Lücke ≤ 3 B verschmolzen) |
| --- | --- | ---: | ---: | --- | --- | --- |
| `fn01` | `0x182f..0x1972` (323 B) | 5 B | 1,5 % | 238 / 79 B | `+0xee..+0xf4` (6 B) | `+0xee..+0xf4 (6)` |
| `fn02` | `0x1972..0x1a38` (198 B) | **0 B** | 0,0 % | unverändert | – | – |
| `fn03` | `0x1a38..0x1b4c` (276 B) | 10 B | 3,6 % | 66 / 111 B | `+0x42..+0xa5` (99 B) | `+0x42..+0x47 (5)`, `+0x9f..+0xa5 (6)` |
| `fn04` | `0x1b4c..0x1be3` (151 B) | **0 B** | 0,0 % | unverändert | – | – |
| `fn05` | `0x1be3..0x1c8a` (167 B) | **0 B** | 0,0 % | unverändert | – | – |
| `fn06` | `0x1c8a..0x1e01` (375 B) | **0 B** | 0,0 % | unverändert | – | – |
| **`fn07`** *(V)* | `0x1e01..0x1f37` (310 B) | **217 B** | **70,0 %** | 63 / 7 B | **`+0x3f..+0x12f` (240 B)** | `+0x3f..+0x114 (213)`, `+0x125..+0x12f (10)` |
| `fn08` | `0x1f37..0x216f` (568 B) | 10 B | 1,8 % | 177 / 354 B | `+0xb1..+0xd6` (37 B) | `+0xb1..+0xb6 (5)`, `+0xd0..+0xd6 (6)` |
| `fn09` | `0x216f..0x2235` (198 B) | **0 B** | 0,0 % | unverändert | – | – |
| `fn10` | `0x2235..0x23d8` (419 B) | **0 B** | 0,0 % | unverändert | – | – |

- **`.text` außerhalb `fn01`–`fn10`:** 325 / 6.391 Bytes geändert in **90 kurzen Läufen** (typ. 4–7 B, u. a. `0x1372`, `0x1387`, `0x138d`, `0x143f`, `0x14b1`). In Kombination mit `ImportProtection=1` ist das Muster (5–6 B pro Stelle in `fn01`, `fn03`, `fn08` und im CRT-/Helper-Bereich; `0 B` in den reinen Rechenfunktionen `fn02`, `fn04`, `fn05`, `fn10` sowie in `fn06`/`fn09`, deren Helfer außerhalb liegen) konsistent mit gepatchten API-Aufrufstellen.
- **Weitere Sections (`Pack=0` vs. orig):** `.data` `0 B`, `.xdata` `0 B`, `.edata` `0 B`, `.tls` `0 B`; **`.rdata` `24 B`** (`0x110..0x128`, exakt der Marker-String `fn07_fold_hwid_and_disk\0`, komplett mit 24 Nicht-Null-Bytes überschrieben).

### 2.2 `vmp_c_demo_sdk_all.dll` vs. `sdk_all_pack0.dll` (10 Marker: `5M / 4V / 1U`)

| Fn (Modus) | Spanne (Länge) | Geändert | Anteil | Unver. Prefix / Suffix | Änderungsfenster (`span`) | Zusammenhängende Läufe (Lücke ≤ 3 B verschmolzen) |
| --- | --- | ---: | ---: | --- | --- | --- |
| `fn01` *(M)* | `0x182f..0x1979` (330 B) | 296 B | 89,7 % | 15 / 0 B | `+0x0f..+0x14a` (315 B) | `+0x0f..+0xda (203)`, `+0xe3..+0x14a (103)` |
| `fn02` *(V)* | `0x1979..0x1a85` (268 B) | 193 B | 72,0 % | 43 / 23 B | `+0x2b..+0xf5` (202 B) | `+0x2b..+0x62 (55)`, `+0x66..+0xf5 (143)` |
| `fn03` *(M)* | `0x1a85..0x1bad` (296 B) | 255 B | 86,1 % | 30 / 0 B | `+0x1e..+0x128` (266 B) | `+0x1e..+0x10f (241)`, `+0x117..+0x128 (17)` |
| `fn04` *(M)* | `0x1bad..0x1c6c` (191 B) | 145 B | 75,9 % | 29 / 12 B | `+0x1d..+0xb3` (150 B) | `+0x1d..+0xb3 (150)` |
| `fn05` *(V)* | `0x1c6c..0x1d34` (200 B) | 132 B | 66,0 % | 51 / 15 B | `+0x33..+0xb9` (134 B) | `+0x33..+0xb9 (134)` |
| `fn06` *(M)* | `0x1d34..0x1ecb` (407 B) | 351 B | 86,2 % | 25 / 0 B | `+0x19..+0x197` (382 B) | `+0x19..+0x13c (291)`, `+0x14f..+0x197 (72)` |
| `fn07` *(V)* | `0x1ecb..0x1ff7` (300 B) | 211 B | 70,3 % | 63 / 7 B | `+0x3f..+0x125` (230 B) | `+0x3f..+0x10b (204)`, `+0x11b..+0x125 (10)` |
| `fn08` *(M)* | `0x1ff7..0x2236` (575 B) | 504 B | 87,7 % | 50 / 0 B | `+0x32..+0x23f` (525 B) | `+0x32..+0x20b (473)`, `+0x218..+0x23f (39)` |
| `fn09` *(V)* | `0x2236..0x2313` (221 B) | 155 B | 70,1 % | 24 / 40 B | `+0x18..+0xb5` (157 B) | `+0x18..+0xb5 (157)` |
| `fn10` *(U)* | `0x2313..0x24d7` (452 B) | 394 B | 87,2 % | 34 / 7 B | `+0x22..+0x1bd` (411 B) | `+0x22..+0x1a1 (383)`, `+0x1ac..+0x1bd (17)` |

- Bei **allen 10 Funktionen** bleibt ein unveränderter Funktions-Prefix von **15–63 Bytes** (Prolog / Parameter-Checks vor dem Marker) stehen; der Marker-Körper selbst ist zu **66–90 %** überschrieben.
- `.text` außerhalb `fn01`–`fn10`: **336 / 6.392 B** in **90 kurzen Läufen**. `.data`/`.xdata`/`.edata`/`.tls`: je **0 B** geändert. **`.rdata`:** **259 B** im Bereich `0xdf..0x229` geändert (`238` Nicht-Null-Bytes + `21` Null-Bytes; über alle 10 Marker-Strings).

---

## 3. Komprimierbarkeit (`zlib` Level 9) & Byte-Statistik

Referenzwert für eine gleichverteilte 256-Byte-Zufallsfolge (`df = 255`): Erwartungswert `χ² ≈ 255`, Signifikanzschwelle `p = 0,01` bei `χ² ≈ 310,5`, Null-Byte-Anteil `1/256 ≈ 0,39 %`.

| Artefakt | Bereich | Raw (B) | `zlib-9` (B) | Ratio | Entropie `H` | Null-% | Unique | `χ²` (vs. uniform) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `vmp_c_demo_sdk.dll` | `.text` | 9.728 | 5.659 | 0,582 | 6,0549 | 20,23 % | 252 | 123.460,3 |
| `vmp_c_demo_sdk.dll` | `.rdata` | 2.048 | 591 | 0,289 | 3,9733 | 46,83 % | 89 | 117.163,2 |
| `sdk_pack0.dll` | `.text` | 9.728 | 5.881 | 0,605 | 6,1088 | 19,58 % | 254 | 116.769,2 |
| `sdk_pack0.dll` | `.rdata` | 2.048 | 611 | 0,298 | 4,0279 | 46,78 % | 106 | 116.823,0 |
| `sdk_pack0.dll` | `.vmp0` | 1.648.128 | 972.627 | **0,590** | 6,3222 | 11,50 % | 256 | 13.530.266,6 |
| `sdk_pack0.dll` | `.vmp1` | 512 | 79 | 0,154 | 0,8593 | 91,21 % | 34 | 108.571,0 |
| `sdk_pack0.dll` | `.vmp2` | 404.480 | 248.521 | **0,614** | 6,3145 | 10,27 % | 256 | 3.232.303,7 |
| `sdk_protected.dll` (`Pack=1`) | `.text`/`.rdata`/`.vmp0` | `0` | – | – | – | – | – | *(nur virtuell)* |
| `sdk_protected.dll` (`Pack=1`) | `.vmp1` | 512 | 79 | 0,154 | 0,8569 | 91,21 % | 34 | 108.573,0 |
| `sdk_protected.dll` (`Pack=1`) | `.vmp2` (ges.) | 1.106.432 | 941.695 | **0,851** | 7,6250 | 4,35 % | 256 | 1.490.229,8 |
| `sdk_protected.dll` (`Pack=1`) | **`.vmp2` Plateau** (`0x1aa000..0x252000`) | 688.128 | 688.344 | **1,000** | **7,9997** | **0,39 %** | 256 | **252,0** |
| `sdk_protected.dll` (`Pack=1`) | `.vmp2` Tail (`0x26e000..Ende`) | 262.656 | 151.469 | 0,577 | 5,9798 | 11,28 % | 256 | 2.872.775,4 |
| `sdk_all_pack0.dll` | `.text` | 9.728 | 6.346 | 0,652 | 6,3958 | 16,24 % | 255 | 83.987,9 |
| `sdk_all_pack0.dll` | `.rdata` | 2.560 | 868 | 0,339 | 4,1413 | 48,79 % | 162 | 157.404,8 |
| `sdk_all_pack0.dll` | `.vmp0` | 1.688.576 | 993.343 | **0,588** | 6,4109 | 10,41 % | 256 | 10.330.389,4 |
| `sdk_all_pack0.dll` | `.vmp1` | 512 | 79 | 0,154 | 0,8552 | 91,21 % | 34 | 108.575,0 |
| `sdk_all_pack0.dll` | `.vmp2` | 401.408 | 244.159 | **0,608** | 6,3820 | 9,47 % | 256 | 2.394.063,5 |
| `sdk_all_protected.dll` (`Pack=1`) | `.vmp1` | 512 | 79 | 0,154 | 0,8645 | 91,21 % | 36 | 108.572,0 |
| `sdk_all_protected.dll` (`Pack=1`) | `.vmp2` (ges.) | 1.162.240 | 1.006.195 | **0,866** | 7,7175 | 3,49 % | 256 | 887.276,2 |
| `sdk_all_protected.dll` (`Pack=1`) | **`.vmp2` Plateau** (`0x1cb000..0x280000`) | 741.376 | 741.612 | **1,000** | **7,9998** | **0,40 %** | 256 | **248,2** |
| `libvmp_c_demo_sdk.so` | `LOAD[0]` (`R--`) | 3.176 | 1.152 | 0,363 | 3,3166 | 62,50 % | 173 | 316.727,0 |
| `libvmp_c_demo_sdk.so` | `LOAD[1]` (`R-X`) | 4.913 | 3.131 | 0,637 | 6,1608 | 14,35 % | 241 | 45.954,9 |
| `libvmp_c_demo_sdk.so` | `LOAD[2]` (`R--`) | 960 | 643 | 0,670 | 5,4358 | 29,69 % | 158 | 22.910,4 |
| `libvmp_c_demo_sdk.so` | `LOAD[3]` (`RW-`) | 728 | 209 | 0,287 | 1,6513 | 82,14 % | 65 | 125.232,4 |
| `libvmp_c_demo_sdk_protected.so` | `LOAD[5]` (ges.) | 908.400 | 811.789 | **0,894** | 7,7724 | 4,34 % | 256 | 713.532,3 |
| `libvmp_c_demo_sdk_protected.so` | **`LOAD[5]` Plateau** (`0x191390..0x22d390`) | 638.976 | 639.177 | **1,000** | **7,9997** | **0,39 %** | 256 | **259,9** |
| `libvmp_c_demo_sdk_protected.so` | `LOAD[6]` (`RW-`) | 4.732 | 3.229 | 0,682 | 6,1507 | 15,70 % | 256 | 61.301,1 |
| `libvmp_c_demo_sdk_protected.so` | `LOAD[7]` (`RW-`) | 24.016 | 8.313 | 0,346 | 4,4869 | 47,62 % | 254 | 1.402.897,9 |

**Kernaussage:** Ungepacktes `.vmp0`/`.vmp2` (`Pack=0`) komprimiert mit `zlib-9` auf **59–61 %** (wie normaler Maschinencode: `.text` 58–65 %). Die drei `Pack=1`-Hoch-Entropie-Plateaus sind dagegen mit `zlib-9` **völlig unkomprimierbar** (`Ratio = 1,000`, +201..236 B Header-Overhead) und statistisch von einer idealen Gleichverteilung **nicht unterscheidbar** (`χ² = 248,2 / 252,0 / 259,9` nahe Erwartungswert `255`).

---

## 4. `.pdata`-Abgleich: Erklärung der 1 bzw. 9 `.vmp0`→`.text`-`UnwindInfo`-Einträge

In [05_pe_details_and_entropy_profile.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/05_pe_details_and_entropy_profile.md) (Abschnitt 2.2) zeigte sich, dass in `sdk_protected.dll` **1** `.vmp0`-Eintrag und in `sdk_all_protected.dll` **9** `.vmp0`-Einträge mit ihrem `UnwindInfo`-Zeiger nach `.text` zeigen. Der Vergleich mit den beiden neuen `Pack=0`-Läufen (`.text` dort direkt lesbar!) klärt die Ursache eindeutig:

| Build | `.pdata`-Einträge | `.vmp0` mit `UI` in `.text` | Betroffene Funktionen (`UI`-RVA, Position in `fnXX`, in `p0_diff`-Fenster?) |
| --- | ---: | ---: | --- |
| `sdk_pack0` (`Pack=0`) | 1.046 | **2** | `fn07` (`0x1e6c`, `+0x6b`, **ja**) · `fn07` (`0x1ee4`, `+0xe3`, **ja**) |
| `sdk_protected` (`Pack=1`) | 1.046 | **1** | `fn07` (`0x1e80`, `+0x7f`, **ja**) |
| `sdk_all_pack0` (`Pack=0`) | 1.055 | **7** | `fn02` (`0x19ac`, `0x1a38`, **ja**) · `fn04` (`0x1c0c`, `0x1c1c`, `0x1c40`, **ja**) · `fn05` (`0x1d08`, **ja**) · `fn10` (`0x2414`, **ja**) |
| `sdk_all_protected` (`Pack=1`) | 1.055 | **9** | `fn01` (`0x1914`, `0x1948`, **ja**) · `fn03` (`0x1ad0`, `0x1aec`, `0x1b18`, **ja**) · `fn04` (`0x1c20`, **ja**) · `fn05` (`0x1cb8`, **ja**) · `fn08` (`0x21a8`, **ja**) · `fn09` (`0x227c`, **ja**) |

**Direkter Nachweis anhand der Roh-Bytes in `Pack=0` (ohne Disassembly):**
- In `sdk_pack0` enthalten beide Ziel-RVAs (`0x1e6c`, `0x1ee4`) **gültige x64-`UNWIND_INFO`-Header**: `21000000` (`ver=1, fl=4 [CHAININFO], prolog=0, ncodes=0`) bzw. `010f0700 0fe20bf0 09e007d0 05c00370` (`ver=1, fl=0, prolog=15, ncodes=7`).
- In `sdk_all_pack0` enthalten **alle 7** Ziel-RVAs gültige x64-`UNWIND_INFO`-Header (`ver=1`, `fl ∈ {0, 2, 4}`), u. a. `0x1c1c`: `01080300 086204c0 02500000` (die Folge-Bytes ab `0x1c20` sind daher `086204c0 02500000`, also derselbe 4-Byte-Versatz zur Nachbar-RVA `0x1c20`, an der `sdk_all_protected` einen eigenen `UNWIND_INFO`-Start platzierte).
- **Alle 19 von 19** Einträgen über alle vier Binaries liegen strikt **innerhalb des überschriebenen Marker-Körpers** (`in_diff_win = True`).

**Zuordnung `fn01`–`fn10` in `sdk_all` (Original-`.xdata` vs. Treffer):**

| Fn (Modus) | Orig.-Länge | Orig.-`.xdata` (`ver/fl/prolog/ncodes`) | `p0`-Diff-Spanne | Treffer `sdk_all_pack0` | Treffer `sdk_all_prot` |
| --- | ---: | --- | ---: | ---: | ---: |
| `fn01` *(M)* | 330 B | `1 / 0 / 8 / 3` | 315 B (`+0x0f..+0x14a`) | 0 | **2** |
| `fn02` *(V)* | 268 B | `1 / 0 / 12 / 5` | 202 B (`+0x2b..+0xf5`) | **2** | 0 |
| `fn03` *(M)* | 296 B | `1 / 0 / 11 / 4` | 266 B (`+0x1e..+0x128`) | 0 | **3** |
| `fn04` *(M)* | 191 B | `1 / 0 / 13 / 6` | 150 B (`+0x1d..+0xb3`) | **3** | **1** |
| `fn05` *(V)* | 200 B | `1 / 0 / 17 / 8` | 134 B (`+0x33..+0xb9`) | **1** | **1** |
| `fn06` *(M)* | 407 B | `1 / 0 / 18 / 7` | 382 B (`+0x19..+0x197`) | 0 | 0 |
| `fn07` *(V)* | 300 B | `1 / 0 / 15 / 7` | 230 B (`+0x3f..+0x125`) | 0 | 0 |
| `fn08` *(M)* | 575 B | `1 / 0 / 18 / 6` | 525 B (`+0x32..+0x23f`) | 0 | **1** |
| `fn09` *(V)* | 221 B | `1 / 0 / 15 / 7` | 157 B (`+0x18..+0xb5`) | 0 | **1** |
| `fn10` *(U)* | 452 B | `1 / 0 / 13 / 6` | 411 B (`+0x22..+0x1bd`) | **1** | 0 |

**Fazit zu Abschnitt 4:** VMProtect legt neu generierte `UNWIND_INFO`-Strukturen für `.vmp0`-Einträge teilweise in den **frei gewordenen Byte-Lücken überschriebener Marker-Körper in `.text`** ab. Dass `fn02`, `fn06`, `fn07` und `fn10` in `sdk_all_protected.dll` `0` Treffer hatten, liegt **nicht** an einer Sonderbehandlung nach Schutzmodus, Funktionsgröße oder Original-`.xdata`: Im direkten Vergleichslauf `sdk_all_pack0` erhielten gerade `fn02` (2×) und `fn10` (1×) Treffer, während `fn01`, `fn03`, `fn08` und `fn09` leer ausgingen. Die Auswahl schwankt schlicht pro Build durch freie Slot-Platzierung in den gepatchten `.text`-Bereichen.
