# Reproduzierbarkeit, String-Schutz, Marker-Skalierung und `strip`-Vorbehandlung (`vmprotect_con`)

## 1. Versuchsaufbau und Methodik

- **Direkter CLI-Aufruf:** `/home/sule/Downloads/VMProtectDemo/vmprotect_con` (`VMProtect Ultimate v 3.12.0 (build 2903) Demo Version`) mit eigenen `.vmp`/`.vms` unter `analysis/_work_w4_options/` (`protect.sh` wurde nicht verändert oder genutzt).
- **Eingabedateien:**
  - `vmp_c_demo_sdk.dll` (1 Marker `fn07`, `137.291 B`, `20` Sections, `1.470` COFF-Symbole, `.pdata = 49`)
  - `vmp_c_demo_sdk_all.dll` (10 Marker `fn01`–`fn10`, `141.297 B`, `20` Sections, `1.488` COFF-Symbole, `.pdata = 49`)
  - Temp-Kopie `sdk_decrypt.dll` (in `_work_w4_options/src/` kompiliert mit `-std=c11 -Wall -Wextra -Werror -O1 -g -fno-omit-frame-pointer` und `VMProtectDecryptStringA` + `VMProtectFreeString` auf `MachineGuid`, `fallback-win-0000`, `ProcessorNameString`: `138.739 B`, `20` Sections, `1.488` COFF-Symbole, `.pdata = 49`, **0 Warnungen**)
  - Temp-Kopien von `vmp_c_demo_sdk.dll`:
    - `sdk_strip_debug.dll` (`x86_64-w64-mingw32-strip --strip-debug`): **`45.109 B`** (−67 %), `11` Sections (9 `.debug_*` entfernt), `1.116` COFF-Symbole, `.pdata = 49`
    - `sdk_strip_s.dll` (`x86_64-w64-mingw32-strip -s`): **`19.470 B`** (−86 %), `11` Sections, **`0` COFF-Symbole**, `.pdata = 49`
- **Umfang:** **36 Schutzläufe** (`10` Reproduzierbarkeit + `6` String-Schutz + `16` Marker-Skalierung + `4` `strip`). Rein statisch (Python-PE32+-Parser ohne Drittpakete inkl. `ImageHlp`-CheckSum), keine Laufzeittests, kein VMProtect-Disassembly.

---

## 2. Reproduzierbarkeit und Randomisierung (5× `Pack=0` und 5× `Pack=1`)

Beide Serien erzeugten auf identischer `vmp_c_demo_sdk.dll` **5/5 eindeutige SHA-256-Hashes**; alle 10 Dateien hatten eine **gültige PE-`CheckSum`** (`ok = True`) und zufällige `AddressOfEntryPoint`-RVAs in `.vmp2`.

### 2.1 Einzelläufe

| Lauf | Pack (Maske) | Gesamt (B) | SHA-256 (Präfix) | `.vmp0` Raw / Virtual | `.vmp1` Raw / Virtual | `.vmp2` Raw / Virtual | EntryPoint | CheckSum (OK) |
|---|---|---:|---|---|---|---|---|---|
| `rep_p0_1` | 0 (`332288`) | 2.066.432 | `3eeb76344666` | 1.644.544 / 1.644.279 | 512 / 200 | 400.896 / 400.648 | `0x001cf1a6` | `0x002017b9` (Ja) |
| `rep_p0_2` | 0 (`332288`) | 2.070.016 | `18899434d8c3` | 1.646.592 / 1.646.352 | 512 / 200 | 402.432 / 402.344 | `0x001ac918` | `0x002032b9` (Ja) |
| `rep_p0_3` | 0 (`332288`) | 2.075.648 | `4839dbf76ded` | 1.649.152 / 1.648.719 | 512 / 200 | 405.504 / 405.032 | `0x00200570` | `0x0020712c` (Ja) |
| `rep_p0_4` | 0 (`332288`) | 2.064.896 | `84784b25b1ce` | 1.643.520 / 1.643.481 | 512 / 200 | 400.384 / 400.024 | `0x001cd59c` | `0x002081ce` (Ja) |
| `rep_p0_5` | 0 (`332288`) | 2.067.456 | `70afc2e8571a` | 1.645.056 / 1.644.887 | 512 / 200 | 401.408 / 401.080 | `0x001b87d9` | `0x00200a30` (Ja) |
| `rep_p1_1` | 1 (`332544`) | 1.093.632 | `6b9daa09643f` | 0 / 1.641.912 | 512 / 208 | 1.091.072 / 1.090.776 | `0x002792f0` | `0x00118dd3` (Ja) |
| `rep_p1_2` | 1 (`332544`) | 1.125.888 | `9a437dabbe3f` | 0 / 1.643.847 | 512 / 208 | 1.123.328 / 1.123.144 | `0x001db15f` | `0x00122328` (Ja) |
| `rep_p1_3` | 1 (`332544`) | 1.147.904 | `209c058f4f0a` | 0 / 1.645.235 | 512 / 208 | 1.145.344 / 1.145.016 | `0x0028838c` | `0x001261e0` (Ja) |
| `rep_p1_4` | 1 (`332544`) | 1.129.984 | `b06814437c08` | 0 / 1.647.033 | 512 / 208 | 1.127.424 / 1.127.400 | `0x00295ae4` | `0x001181b8` (Ja) |
| `rep_p1_5` | 1 (`332544`) | 1.135.616 | `a0f8b1b8e139` | 0 / 1.643.074 | 512 / 208 | 1.133.056 / 1.132.712 | `0x00271c0a` | `0x0011c4f6` (Ja) |

**Spannen (5 Läufe):**
- `Pack=0`: Gesamt **`10.752 B`** (`2.064.896 – 2.075.648 B`), `.vmp0` Virtual **`5.238 B`**, `.vmp2` Raw **`5.120 B`**.
- `Pack=1`: Gesamt **`54.272 B`** (`1.093.632 – 1.147.904 B`), `.vmp0` Virtual **`5.121 B`**, `.vmp2` Raw **`54.272 B`**.

### 2.2 Paarweise Ähnlichkeit über alle `C(5,2) = 10` Paare pro Modus

Methodik: Abgleich ab Raw-Offset `0` der jeweiligen Section. `4-KB-Blöcke %` = Anteil identischer voller 4.096-B-Blöcke (`min_len // 4096`); `Bytes % (min)` = identische Bytes geteilt durch `min(lenA, lenB)`; `Bytes % (max)` = identische Bytes geteilt durch `max(lenA, lenB)`.

| Modus | Section | Raw-Größe (B) | Volle 4-KB-Blöcke | Identische 4-KB-Blöcke (Min / Ø / Max) | Identische Bytes / `min` (Min / Ø / Max) | Identische Bytes / `max` (Min / Ø / Max) |
|---|---|---:|---:|---:|---:|---:|
| **`Pack=0`** | `.text` | 9.728 | 2 | **0,00 % / 0,00 % / 0,00 %** | 94,41 % / **94,59 %** / 94,77 % | 94,41 % / **94,59 %** / 94,77 % |
| **`Pack=0`** | `.rdata` | 2.048 | 0 *(< 4 KB)* | — | 98,83 % / **98,83 %** / 98,88 % | 98,83 % / **98,83 %** / 98,88 % |
| **`Pack=0`** | `.vmp0` | 1.643.520 – 1.649.152 | 401 – 402 | **3,98 % / 3,99 % / 3,99 %** | 10,02 % / **10,10 %** / 10,19 % | 10,00 % / **10,08 %** / 10,19 % |
| **`Pack=0`** | `.vmp1` | 512 | 0 *(< 4 KB)* | — | 91,21 % / **91,70 %** / 91,99 % | 91,21 % / **91,70 %** / 91,99 % |
| **`Pack=0`** | `.vmp2` | 400.384 – 405.504 | 97 – 98 | **0,00 % / 0,00 % / 0,00 %** | 2,00 % / **2,39 %** / 2,95 % | 1,98 % / **2,38 %** / 2,95 % |
| **`Pack=1`** | `.text`, `.rdata`, `.vmp0` | 0 *(10/10 Paare)* | 0 | — | — | — |
| **`Pack=1`** | `.vmp1` | 512 | 0 *(< 4 KB)* | — | 91,41 % / **91,58 %** / 91,99 % | 91,41 % / **91,58 %** / 91,99 % |
| **`Pack=1`** | `.vmp2` | 1.091.072 – 1.145.344 | 266 – 276 | **0,00 % / 0,00 % / 0,00 %** | 0,63 % / **0,77 %** / 0,92 % | 0,62 % / **0,75 %** / 0,92 % |

**Einordnung:**
- `.rdata` (`98,83 %` identisch) unterscheidet sich fast nur im überschriebenen 24-B-Marker-String (`24 / 2.048 = 1,17 %`); `.text` (`94,59 %`) weicht in beiden 4-KB-Blöcken leicht ab (gepatchter Marker-/Import-Stub-Code), `.vmp1` (`91,58–91,70 %`) besteht großenteils aus Null-Padding mit variablen IAT-/TLS-Einträgen.
- `.vmp0` besitzt bei `Pack=0` noch `~4 %` (~16 von 401–402) identische 4-KB-Blöcke und `~10,1 %` identische Bytes; `.vmp2` dagegen **0 %** identische 4-KB-Blöcke (`2,39 %` Byte-Deckung bei `Pack=0`, nur `0,77 %` bei `Pack=1` — nahe am Gleichverteilungs-Zufallswert `1/256 ≈ 0,39 %`).

---

## 3. String-Schutz bei `Pack=0` (XML vs. `VMProtectDecryptStringA`)

Vorabbefund zur Eingabe-DLL `vmp_c_demo_sdk.dll` (`-O1`):
- `MachineGuid` und `ProcessorNameString` liegen je `1×` als ASCII in `.rdata` (0× UTF-16LE).
- **`fallback-win-0000`** ist in `vmp_c_demo_sdk.dll` **nicht** zusammenhängend enthalten (`rdata=0, file=0`; `b"fallback"` kommt `1×` vor, `b"win-0000"` und `b"0000"` jeweils `0×`). Erst in `sdk_decrypt.dll` (durch `"%s", VMProtectDecryptStringA("fallback-win-0000")`) liegt es als vollständiges Literal in `.rdata` (`1×`).

| Lauf | Konfiguration (`Pack=0`, `332288`) | Gesamt (B) | `.text` V | `.vmp0` V | `MG` (`.rdata`/Datei) | `FB` (`.rdata`/Datei) | `CPU` (`.rdata`/Datei) | `REG` (`.rdata`/Datei) | `fn07`-Name (`.rdata`/Datei) | CLI-Log / Warnung |
|---|---|---:|---:|---:|---|---|---|---|---|---|
| `rep_p0_1` | Referenz (ohne String-Regeln) | 2.066.432 | 9.376 | 1.644.279 | `1 / 1` | `0 / 0` | `1 / 1` | `1 / 1` | `0 / 1`* | 0 Warnungen |
| `str_mg_opt0` | XML `string "MachineGuid"`, `Options="0"` | 2.064.896 | 9.376 | 1.643.726 | **`1 / 1`** | `0 / 0` | `1 / 1` | `1 / 1` | `0 / 1`* | `Lade [V] ???????? string "MachineGuid"` + `[Warnung] Funktion "string "MachineGuid"" wurde nicht` |
| `str_fb_opt0` | XML `string "fallback-win-0000"`, `Options="0"` | 2.067.456 | 9.376 | 1.644.848 | `1 / 1` | `0 / 0` | `1 / 1` | `1 / 1` | `0 / 1`* | `Lade [V] ???????? string "fallback-win-0000"` + Warnung |
| `str_cpu_opt0` | XML `string "ProcessorNameString"`, `Options="0"` | 2.070.016 | 9.376 | 1.645.983 | `1 / 1` | `0 / 0` | **`1 / 1`** | `1 / 1` | `0 / 1`* | `Lade [V] ???????? string "ProcessorNameString"` + Warnung |
| `str_all3_opt0` | Alle 3 XML-Einträge, `Options="0"` | 2.062.336 | 9.376 | 1.642.438 | **`1 / 1`** | `0 / 0` | **`1 / 1`** | `1 / 1` | `0 / 1`* | 3× `????????` + 3× Warnung |
| `str_mg_opt1` | XML `string "MachineGuid"`, `Options="1"` | 2.065.920 | 9.376 | 1.644.074 | **`1 / 1`** | `0 / 0` | `1 / 1` | `1 / 1` | `0 / 1`* | 1× `????????` + 1× Warnung |
| **`str_sdk_decrypt`** | **`sdk_decrypt.dll` (`VMProtectDecryptStringA` auf 3 Strings, ohne XML-`<Procedures>`)** | **2.071.040** | **9.504** *(+128 B)* | **1.646.992** | **`0 / 0`** | **`0 / 0`** | **`0 / 0`** | `1 / 1` | `0 / 1`* | **0 Warnungen!** 4 Objekte erkannt: `180005095`, `1800050DF`, `180005110`, `180001EC0` |

*Legende: `MG` = `MachineGuid`, `FB` = `fallback-win-0000`, `CPU` = `ProcessorNameString`, `REG` = `SOFTWARE\Microsoft\Cryptography` (Kontrollstring, ungeschützt). `VMProtectSDK64.dll` ist in allen 7 Ausgaben `0×` enthalten; `*` = der Exportname `fn07_fold_hwid_and_disk` verbleibt in `.edata` (`rdata=0, file=1`). UTF-16LE-Treffer waren überall `0`.*

**Fazit:** Normale C-Strings lassen sich über die XML-`<Procedure MapAddress='string "..."'/>`-Syntax **nicht** schützen, solange sie im Binary nicht über das SDK (`VMProtectDecryptStringA`/`W`) markiert sind — `vmprotect_con` meldet `????????` und die Strings bleiben im Klartext in `.rdata`. Mit **`VMProtectDecryptStringA` + `VMProtectFreeString`** dagegen verschwinden alle drei Strings **auch bei `Pack=0`** restlos (`0 / 0` in `.rdata` und der gesamten DLL), bei nur `+128 B` in `.text` und unverändertem `.vmp0`/`.vmp2`-Rahmen (innerhalb der `rep_p0`-Spanne).

---

## 4. Skalierung von `CheckDebugger`, `CheckVirtualMachine` und `MemoryProtection` (1 vs. 10 Marker, `Pack=0`)

Basis jeweils `Options="262144"` (`StripDebugInfo=1` allein), je **2 Läufe** auf `vmp_c_demo_sdk.dll` (**1 Marker**) und `vmp_c_demo_sdk_all.dll` (**10 Marker**).

| Ziel | Option (Maske) | Gesamt Läufe (B) | Δ Gesamt Ø | `.vmp0` Virtual Läufe (B) | Δ `.vmp0` V Ø | `.vmp2` Raw Läufe (B) | Δ `.vmp2` R Ø |
|---|---|---:|---:|---:|---:|---:|---:|
| **1 Marker** (`sdk.dll`) | `none` (`262144`) | `1.205.760 / 1.210.880` | +0 | `927.236 / 929.956` | +0 | `256.000 / 258.560` | +0 |
| **1 Marker** (`sdk.dll`) | `CheckDebugger` (`263168`) | `1.357.824 / 1.362.944` | **+152.064** | `1.072.933 / 1.075.732` | **+145.736** | `262.656 / 264.704` | +6.400 |
| **1 Marker** (`sdk.dll`) | `CheckVM` (`264192`) | `1.195.008 / 1.198.592` | -11.520 | `921.880 / 923.930` | -5.691 | `250.880 / 252.416` | -5.632 |
| **1 Marker** (`sdk.dll`) | `MemoryProt` (`266240`) | `2.050.048 / 2.050.048` | **+841.728** | `1.628.454 / 1.627.769` | **+699.516** | `399.360 / 399.872` | +142.336 |
| **10 Marker** (`sdk_all.dll`) | `none` (`262144`) | `1.229.824 / 1.223.168` | +0 | `950.347 / 946.676` | +0 | `256.000 / 253.440` | +0 |
| **10 Marker** (`sdk_all.dll`) | `CheckDebugger` (`263168`) | `1.390.080 / 1.388.544` | **+162.816** | `1.101.493 / 1.101.916` | **+153.193** | `265.216 / 263.168` | +9.472 |
| **10 Marker** (`sdk_all.dll`) | `CheckVM` (`264192`) | `1.226.752 / 1.220.608` | -2.816 | `947.931 / 945.884` | -1.604 | `255.488 / 251.392` | -1.280 |
| **10 Marker** (`sdk_all.dll`) | `MemoryProt` (`266240`) | `2.091.008 / 2.089.472` | **+863.744** | `1.668.123 / 1.668.148` | **+719.624** | `399.360 / 397.824` | +143.872 |

**Skalierungsfazit (10 Marker vs. 1 Marker):**
- **`CheckDebugger`:** **+152,1 KB** (1 Marker) vs. **+162,8 KB** (10 Marker) → nur **`+10.752 B` (+7 %)** Zusatz-Overhead für 9 weitere Marker (`.vmp0` V `+7.457 B`). Im Wesentlichen ein **einmaliger Fix-Overhead**.
- **`MemoryProtection`:** **+841,7 KB** (1 Marker) vs. **+863,7 KB** (10 Marker) → nur **`+22.016 B` (+2,6 %)** Zusatz-Overhead (`.vmp0` V `+20.108 B`, `.vmp2` R `+1.536 B`). Da `10m none` bereits `+19.916 B` mehr `.vmp0` Virtual als `1m none` hat, skaliert der `MemoryProtection`-Overhead primär **global** (~700 KB `.vmp0` + ~142 KB `.vmp2`) zuzüglich eines Anteils proportional zum zusätzlichen geschützten `.vmp0`-Code.
- **`CheckVirtualMachine`:** Selbst bei 10 Markern **kein** positiver Größenzuwachs (1m `−11,5 KB`, 10m `−2,8 KB`; beachten, dass `scl_1m_none_r2` selbst ein leicht hoher Lauf war).

---

## 5. Input-Vorbehandlung mit `strip` (`Pack=0`, `332288`)

| Input / Lauf | Input (B) | Input Sec. / Syms | Gesamt Out (B) | `.vmp0` Raw / Virtual | `.vmp1` Raw / Virtual | `.vmp2` Raw / Virtual | `.pdata` | CheckSum | Marker erkannt | Warn / Err |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|
| `rep_p0_1..5` *(unstripped Ref.)* | 137.291 | 20 / 1.470 | 2.064.896 – 2.075.648 | 1.643.520..1.649.152 / 1.643.481..1.648.719 | 512 / 200 | 400.384..405.504 / 400.024..405.032 | 1.046 | OK | `180001E40` `"fn07_fold_hwid_and_disk"` | 0 / 0 |
| `strip_dbg_r1` (`--strip-debug`) | 45.109 | 11 / 1.116 | 2.070.528 | 1.646.592 / 1.646.525 | 512 / 200 | 403.456 / 403.160 | 1.046 | OK | `180001E40` `"fn07_fold_hwid_and_disk"` | 0 / 0 |
| `strip_dbg_r2` (`--strip-debug`) | 45.109 | 11 / 1.116 | 2.065.408 | 1.644.032 / 1.643.600 | 512 / 200 | 400.896 / 400.488 | 1.046 | OK | `180001E40` `"fn07_fold_hwid_and_disk"` | 0 / 0 |
| `strip_s_r1` (`strip -s`) | 19.470 | 11 / **0** | 2.070.016 | 1.646.592 / 1.646.531 | 512 / 200 | 402.944 / 402.584 | 1.046 | OK | `180001E40` `"fn07_fold_hwid_and_disk"` | 0 / 0 |
| `strip_s_r2` (`strip -s`) | 19.470 | 11 / **0** | 2.067.456 | 1.645.056 / 1.644.803 | 512 / 200 | 401.920 / 401.512 | 1.046 | OK | `180001E40` `"fn07_fold_hwid_and_disk"` | 0 / 0 |

**Befund:** Weder `strip --strip-debug` (−67 % Dateigröße) noch das vollständige Entfernen aller COFF-Symbole mit `strip -s` (−86 %, `syms = 0`) beeinträchtigen die SDK-Marker-Erkennung (`VMProtectBeginVirtualization` inkl. exaktem Namen `"fn07_fold_hwid_and_disk"` an `0x180001E40`, `count = 1`, `type = 0`, 0 Warnungen, 0 Fehler). Alle Größen, `.vmp0`/`.vmp1`/`.vmp2`, `.pdata = 1.046` und `CheckSum`-Prüfungen stimmen exakt mit den ungestrippten `rep_p0_1..5`-Referenzläufen überein.
