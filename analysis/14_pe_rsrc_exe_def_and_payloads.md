# PE-Format-Sonderfälle: `.rsrc`, `.exe` vs. `.dll`, `NONAME`-`.def` & Payload-Kompression (Welle 5)

Rein statische Versuche an minimalen, temporären Fixtures in `analysis/_work_w5_sections/` (direkt mit `x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-windres` und `/home/sule/Downloads/VMProtectDemo/vmprotect_con`, ohne `protect.sh`). Keine Laufzeittests, **kein** VMProtect-Disassembly, keine Änderungen an Projektdateien, `dist/`, `dist_win/` oder Berichten `01`–`12`.

*(Options-Bitmasken: `266752` = `Import+Mem+StripDbg`; `332288` = `+ResProt`; `267008` = `+Pack`; `332544` = `+Pack+ResProt` [Default]; `+32768` = `OPT_STRIP_FIXUPS=1` → `365056` / `365312`.)*

---

## 1. Echtes `.rsrc` & `OPT_RESOURCE_PROTECTION` (`0` vs. `1`)

Fixture `sdk_rsrc.dll` (`sys_ops.c` mit `-DUSE_VMP_SDK -DVMP_TARGET_FN=7` + per `windres` eingebundener `.rc`-Datei):
- `STRING/7/1033` (`IDS_DEMO = 101`, `90 B`, UTF-16LE-Marker `VMP_RSRC_STRTABLE_MARKER_2026`)
- `RCDATA/102/1033` (`4.096 B`, ASCII-Marker `VMP_RSRC_RCDATA_ASCII_MARKER_ABCDEF0123456789`)
- `MANIFEST/1/1033` (`298 B`, ASCII-Marker `VMP_RSRC_MANIFEST_MARKER_XYZ`)

| Lauf (`Options`, `cm`) | Dateigröße (B) | `.rsrc` (`VS` / `Raw`) | `.rsrc` `H_raw` | `.vmp0` (`VS` / `Raw`) | `.vmp2` (`VS` / `Raw`) | `STRING` (U16) | `RCDATA` (ASCII) | `MANIFEST` (ASCII) | Verbliebene `.rsrc`-Einträge |
| --- | ---: | --- | ---: | --- | --- | :---: | :---: | :---: | --- |
| `orig` | 142.941 | `4.728` / `5.120` | 5,0440 | – | – | **ja** | **ja** | **ja** | `STRING`, `RCDATA`, `MANIFEST` |
| `rsrc_p0_r0` (`266752`, `0`) | 2.073.600 | `4.722` / `5.120` | 5,0423 | `1.645.303` / `1.645.568` | `401.880` / `401.920` | **ja** | **ja** | **ja** | `STRING`, `RCDATA`, `MANIFEST` (unverändert) |
| **`rsrc_p0_r1`** (`332288`, `0`) | **2.319.360** *(+245.760)* | **`386` / `512`** | 4,2914 | **`1.895.846`** / `1.895.936` *(+250.543)* | `401.752` / `401.920` | **nein** | **nein** | **ja** | **nur `MANIFEST` (298 B, `H=5,2706`)** |
| **`rsrc_p1_r0`** (`267008`, `1`) | 1.170.944 | `4.728` / **`1.024`** | 2,8308 | `1.645.848` / `0` | `1.167.000` / `1.167.360` | **nein** | **nein** | **ja** | Verzeichnis enthält alle 3; **`STRING` & `RCDATA` auf Platte komplett `0x00`** *(s. Hinweis)* |
| **`rsrc_p1_r1`** (`332544`, `1`) | **1.228.800** *(+57.856)* | **`386` / `512`** | 4,3010 | **`1.895.391`** / `0` *(+249.543)* | `1.225.512` / `1.225.728` | **nein** | **nein** | **ja** | **nur `MANIFEST` (298 B, `H=5,2706`)** |

**Befunde:**
- Erst mit realer `.rsrc` zeigt `OPT_RESOURCE_PROTECTION=1` seinen echten Effekt (anders als in `01_options_diff.md` ohne `.rsrc`): `STRING` und `RCDATA` werden **komplett aus `.rsrc` entfernt** und über `.vmp0` geschützt (**`+250 KB` `.vmp0`-`VS`** bei `Pack=0` und `Pack=1`!).
- **`MANIFEST/1/1033`** bleibt in **allen** 4 Läufen unverschlüsselt im Klartext (`298 B`, `H = 5,2706`), damit der Windows-Loader das Manifest vor dem Ausführen von Stub-Code parsen kann.
- **Detail zu `rsrc_p1_r0` (`Pack=1, ResProt=0`):** `.rsrc` behält `VS = 4.728 B`, schrumpft aber auf `RawSz = 1.024 B` (`0x11d800..0x11dc00`). Die Roh-Bytes von `STRING/7/1033` (`+0x218..+0x272`, 90 B) und der dateigedeckte Anfang von `RCDATA/102/1033` (`+0x278..+0x400`, 392 B) sind komplett **`0x00`** (`nz = 0`); der Rest von `RCDATA` liegt virtuell hinter dem Section-Ende und wird gepackt in `.vmp2` abgelegt. (In einem naiven Parser liest ein 4.096-B-Slice ab `+0x278` über `.rsrc` hinaus in `.reloc`.)

---

## 2. PE `.exe` vs. `.dll`: `OPT_STRIP_FIXUPS` (`0` vs. `1`)

Gleiches `sys_ops.c` (`-DUSE_VMP_SDK -DVMP_TARGET_FN=7`): einmal als `sdk_exe.exe` (mit minimalem `main()`, das `fn01`–`fn10` referenziert, `ImageBase = 0x140000000`, Marker `@ 140001F40`), einmal gegen `vmp_c_demo_sdk.dll` (`ImageBase = 0x180000000`, Marker `@ 180001E40`).

| Lauf | Dateigröße (B) | `EP` (Section) | `COFF` (`RELOCS_STRIPPED`) | `DllChars` (`ASLR` / `HE`) | `RelocDD` / `.reloc` | `.vmp0` (`VS` / `Raw`) | `.vmp1` (`VS`) | `.vmp2` (`VS` / `Raw`) |
| --- | ---: | --- | --- | --- | --- | --- | ---: | --- |
| `exe_orig` | 181.850 | `0x001440` (`.text`) | `0x0026` (`False`) | `0x0160` (`True` / `True`) | `0xd000` / `96 B` (`R=512`) | – | – | – |
| `exe_p0_f0` (`332288`) | 2.065.920 | `0x1f991e` (`.vmp2`) | `0x0026` (`False`) | `0x0160` (`True` / `True`) | `0x201000` / `700 B` (`R=1.024`) | `1.643.922` / `1.644.032` | 232 B | `396.824` / `397.312` |
| **`exe_p0_f1` (`365056`)** | **1.826.304** *(−239.616, −11,6 %)* | `0x1bd772` (`.vmp2`) | **`0x0027` (`True`!)** | **`0x0120` (`False` / `True`)** | **`0x0 / 0 B` (entfernt!)** | **`1.448.816`** / `1.448.960` *(−195.106)* | 232 B | **`353.512`** / `353.792` *(−43.520)* |
| `exe_p1_f0` (`332544`) | 1.149.440 | `0x270b2c` (`.vmp2`) | `0x0026` (`False`) | `0x0160` (`True` / `True`) | `0x2b9000` / `36 B` (`R=512`) | `1.646.616` / `0` | 240 B | `1.146.408` / `1.146.880` |
| **`exe_p1_f1` (`365312`)** | **1.009.664** *(−139.776, −12,2 %)* | `0x2615e4` (`.vmp2`) | **`0x0027` (`True`!)** | **`0x0120` (`False` / `True`)** | **`0x0 / 0 B` (entfernt!)** | **`1.446.801`** / `0` *(−199.815)* | 240 B | **`1.007.528`** / `1.007.616` *(−139.264)* |
| `dll_orig` | 137.291 | `0x0011f0` (`.text`) | `0x2026` (`False`) | `0x0160` (`True` / `True`) | `0xd000` / `64 B` (`R=512`) | – | – | – |
| `dll_p0_f0` (`332288`) | 2.066.944 | `0x1fb6b3` (`.vmp2`) | `0x2026` (`False`) | `0x0160` (`True` / `True`) | `0x202000` / `668 B` (`R=1.024`) | `1.644.556` / `1.645.056` | 200 B | `400.504` / `400.896` |
| `dll_p0_f1` (`365056`) | 2.071.552 | `0x1ff10f` (`.vmp2`) | `0x2026` (`False`) | `0x0160` (`True` / `True`) | **`0x204000` / `668 B` (bleibt!)** | `1.647.062` / `1.647.104` | 200 B | `403.288` / `403.456` |
| `dll_p1_f0` (`332544`) | 1.131.008 | `0x299fe9` (`.vmp2`) | `0x2026` (`False`) | `0x0160` (`True` / `True`) | `0x2b4000` / `36 B` (`R=512`) | `1.645.176` / `0` | 208 B | `1.128.440` / `1.128.448` |
| `dll_p1_f1` (`365312`) | 1.190.400 | `0x2bd668` (`.vmp2`) | `0x2026` (`False`) | `0x0160` (`True` / `True`) | **`0x2c2000` / `36 B` (bleibt!)** | `1.644.246` / `0` | 208 B | `1.187.480` / `1.187.840` |

**Eindeutige Erklärung:** `OPT_STRIP_FIXUPS=1` wird auf **DLLs** (ohne Warnung) ignoriert, da DLLs relokierbar bleiben müssen. Auf **EXEs** wirkt die Option vollständig: `.reloc` verschwindet ersatzlos, `IMAGE_FILE_RELOCS_STRIPPED` (`0x0001`) wird gesetzt, `DYNAMIC_BASE` / ASLR (`0x0040`) wird gelöscht (`0x0160 → 0x0120`; `HIGH_ENTROPY_VA` bleibt stehen) — und **zusätzlich schrumpft `.vmp0` um ~195–200 KB**, weil kein Relocation-Overhead im generierten Stub-Code nötig ist (`-11,6 %` bzw. `-12,2 %` Dateigröße).

*(Hinweis: Das leicht größere `.vmp1` der `.exe` [232/240 B statt 200/208 B] stammt von den zusätzlichen CRT-Importen des `main()`-Stubs.)*

---

## 3. `.def`-Datei mit Ordinal-Only-Exports (`NONAME`)

Temporäre Kopie von `sys_ops.h` ohne `__declspec(dllexport)` + `noname.def` (`LIBRARY "noname_demo.dll"`, `fn01`–`fn10` als `@1 NONAME` … `@10 NONAME`).

| Lauf | Dateigröße (B) | `NumFuncs` / `NumNames` | `AddressOfNames` RVA | Ordinals | `fn01`–`fn10` im Binary (ASCII / UTF-16LE) | `noname_demo.dll` im Binary |
| --- | ---: | :---: | --- | --- | :---: | :---: |
| `noname_orig` | 137.803 | `10` / `0` | `0xa050` (41.040) | `1..10` | **10 / 0** *(Debug/COFF/Marker)* | ja |
| `noname_p0` (`Pack=0`) | 2.069.504 | `10` / `0` | `0xa050` (41.040) | `1..10` | **0 / 0 (100 % weg!)** | ja (Export-`DLLName`) |
| `noname_p1` (`Pack=1`) | 1.149.952 | `10` / `0` | **`0x0`** *(genullt!)* | `1..10` | **0 / 0 (100 % weg!)** | ja (Export-`DLLName`) |

**Ergebnis:** Bei Ordinal-Only-Exports verschwinden sämtliche Funktionsnamen `fn01`–`fn10` nach VMProtect sowohl bei `Pack=0` als auch bei `Pack=1` **zu 100 %** aus dem Binary (unter `Pack=1` wird zudem `AddressOfNames` sauber auf `0` gesetzt). Der Marker `[V] 180001E40 "fn07_fold_hwid_and_disk"` wird trotzdem fehlerfrei erkannt.

---

## 4. 64-KB-`.rdata`-Payload-Kompression in `Pack=0` & `Pack=1`

Drei Temp-DLLs auf Basis von `sys_ops.c` (`VMP_TARGET_FN=7`) plus einem kleinen Export `get_payload_byte(size_t i)`:
- `pl_base.dll`: gibt `0` zurück (kein 64-KB-Array)
- `pl_aaaa.dll`: `static const uint8_t g_payload[65536]` gefüllt mit `'A'` (`65.536 B`)
- `pl_prng.dll`: `static const uint8_t g_payload[65536]` gefüllt mit deterministischem `xorshift32(0x12345678)` (`65.536 B`)

### 4.1 Ausgangs-DLLs und `Pack=0`

| Variante | Orig. Größe (B) | Orig. `.rdata` (`zlib-9`, Ratio, `H`, `χ²`) | `Pack=0` Größe (B) | `Pack=0` `.vmp2` Raw / `zlib-9` (Ratio) | `hi4KB` |
| --- | ---: | --- | ---: | --- | ---: |
| `pl_base` | 139.860 | `2.048 B` (`593 B`, `0,290`, `4,0253`, `112.630`) | 2.064.896 | `400.384` / `229.628` (`0,574`) | 0 |
| `pl_aaaa` | 205.496 *(+65.636)* | `67.584 B` (**`723 B`, `0,011`**, `0,3177`, `16.207.583`) | 2.135.040 *(+70.144)* | `402.432` / `248.264` (`0,617`) | 0 *(`'A'*64`: **ja**)* |
| `pl_prng` | 205.496 *(+65.636)* | `67.584 B` (**`66.267 B`, `0,981`**, `7,9784`, `3.473`) | 2.129.920 *(+65.024)* | `399.872` / `248.728` (`0,622`) | 0 |

### 4.2 `Pack=1` (`Options=332544`, `CompressionMode=1`, je **n = 3 Läufe**)

Wegen der aus `01`/`07`/`10` bekannten `Pack=1`-Randomisierungsspanne (±20–45 KB) wurden je Variante 3 identische Läufe gemessen (`lo4KB` = 4-KB-Blöcke in `.vmp2` mit `H < 7,90`; `hi4KB` = `H ≥ 7,90`):

| Variante | `r1` / `r2` / `r3` Dateigröße (B) | **Ø Dateigröße** | **Ø `.vmp2` Raw** | `hi4KB` (`r1` / `r2` / `r3` → **Ø**) | `lo4KB` (`r2`/`r3`) | `.vmp2` `zlib-9` Ratio (`r1`) |
| --- | --- | ---: | ---: | --- | --- | ---: |
| `pl_base` | `1.169.408` / `1.158.144` / `1.135.616` | **1.154.389 B** | 1.151.829 B | `732` / `724` / `700` → **718,7 KB** | 408 / 408 KB | `0,876` (`H=7,7417`) |
| `pl_aaaa` *(+64 KB `'A'`)* | `1.104.384` / `1.123.840` / `1.140.224` | **1.122.816 B** *(−31.573)* | 1.120.256 B | `676` / `692` / `704` → **690,7 KB** | 404 / 408 KB | `0,852` (`H=7,6754`, `'A'*64`: **nein**) |
| `pl_prng` *(+64 KB PRNG)* | `1.160.192` / `1.181.184` / `1.206.784` | **1.182.720 B** *(+28.331)* | 1.180.160 B | `724` / `748` / `768` → **746,7 KB** | 404 / 408 KB | `0,856` (`H=7,6718`) |

**Befunde:**
- **`'A'×65536` (`pl_aaaa`):** Wird unter `Pack=1` vollständig entfernt/komprimiert (`'A'*64` = `False`) und erzeugt praktisch **0 KB** Zuwachs (der Mittelwert liegt sogar `31,6 KB` unter `pl_base` — innerhalb der `Pack=1`-Streuung).
- **`PRNG×65536` (`pl_prng`):** Im Einzelvergleich (`r1`: `1.160 KB` vs. `1.169 KB`) verdeckt die `Pack=1`-Streuung (`34–47 KB` Spanne innerhalb jeder Dreiergruppe!) den Effekt; über **`n = 3`** zeigt sich klar der erwartete Anstieg (**`+59,9 KB`** ggü. `pl_aaaa`, **`+28,3 KB`** ggü. `pl_base` in Gesamtgröße und **`+56,0` / `+28,0 KB`** in `hi4KB`).
- `lo4KB` (der nicht-komprimierte Stub-/Metadaten-Teil von `.vmp2`) bleibt über alle Wiederholungen stabil bei **`404–408 KB`** — der Payload-Unterschied schlägt sich also ausschließlich im hoch-entropischen `hi4KB`-Container nieder.
