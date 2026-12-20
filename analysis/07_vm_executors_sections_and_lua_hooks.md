# Erweiterte VMProtect-CLI-, XML- und Lua-Parameter (`VMExecutorCount`, `VMCodeSectionName`, `CompressionMode`, `-wm`/`-bd`/`-we`, `OnAfterSaveFile`)

## 1. Versuchsaufbau und Methodik

- **Direkter CLI-Aufruf:** `/home/sule/Downloads/VMProtectDemo/vmprotect_con` (`VMProtect Ultimate v 3.12.0 (build 2903) Demo Version`) wurde mit eigenen `.vmp`- und `.vms`-Dateien unter `analysis/_work_w3_options/` aufgerufen — **`protect.sh` wurde bewusst nicht genutzt**.
- **Eingabe-DLLs (unverändert):**
  - `vmp_c_demo_sdk.dll` (1 Marker `fn07`, `137.291 B`, `TimeDateStamp = 0x6b27459e` / `2026-12-20 03:03:58 UTC`, `CheckSum = 0x00023d9f` gültig, `.pdata = 49` Einträge)
  - `vmp_c_demo_sdk_all.dll` (10 Marker `fn01`–`fn10`, `141.297 B`, `TimeDateStamp = 0x6b274596` / `2026-12-20 03:03:50 UTC`, `CheckSum = 0x0002cd8f` gültig, `.pdata = 49` Einträge)
  - `vmp_c_demo.dll` (0 Marker, nur für `-we`-Warnungstest)
- **Standard-Bitmasken:** `Pack=0`: `Options="332288"` (`ImportProt + MemProt + ResProt + StripDebugInfo`); `Pack=1`: `Options="332544"` (+ `OPT_PACK = 256`).
- **Messwerkzeuge:** Eigenes Python-PE32+-Skript (ohne Drittpakete, inkl. Windows-PE-CheckSum-Nachrechnung nach dem `ImageHlp`-Algorithmus und `.pdata`-Segmentzuordnung) sowie `x86_64-w64-mingw32-objdump -h`. Rein statisch, keine Laufzeittests, kein VMProtect-Disassembly.
- **Umfang:** **42 Hauptläufe** (`16` `VMExecutorCount` + `6` `VMCodeSectionName` + `8` `CompressionMode` + `8` CLI-Flags + `4` `OnAfterSaveFile`-Hooks) + **7 Zusatzläufe** (`-we`-Warnungstest × 2, Watermark-XML/API × 3, Lua-Watermark × 2) + **1 Vorab-Probe** zur Hook-Reihenfolge = **50 Läufe**.

---

## 2. Kurzüberblick der Befunde

| Parameter / Feature | Getestet auf | Ergebnis | Bewertung |
|---|---|---|---|
| `VMExecutorCount` = `1, 2, 4, 10` | `sdk_all.dll` (10 Marker), `Pack=0/1` je 2× | Kein Anstieg mit Executor-Anzahl: `Pack=0` Spanne `5,6 KB` (`.vmp0` V `4,9 KB`), `Pack=1` Spanne `76,3 KB` (`.vmp0` V `4,7 KB`), `.vmp1` & `.pdata = 1.055` konstant | **Kein messbarer Skalierungseffekt** |
| `VMCodeSectionName` | `sdk.dll` (`Pack=0`) | `.abc`→`.abc0..2`, `.myvmp`→`.myvmp0..2`, `.customv` (8 B) & `.toolong12` (10 B)→**3× identisch 8 B gekappt**, `""`→**3× `0x00*8`** (bricht `objdump`-Spalten!) | **Wirksam; < 7 Zeichen nötig für Ziffern `0..2`** |
| `CompressionMode` = `0, 1, 2, 3` | `sdk.dll` (`Pack=1` / `Pack=0`) | Komprimierung hängt **allein** an `OPT_PACK` (`Bit 256`): `cm=0` mit `Pack=1` komprimiert, `cm=2` mit `Pack=0` nicht. `cm=0..3` alle `rc=0`, kein Größen-/Entropie-Trend | **Kein eigener messbarer Effekt** |
| `-wm <Name>` | `sdk.dll` (`Pack=0`) | Prüft globale Wasserzeichenliste **vor** `OnBeforeCompilation()`. `<WaterMarks>`/`<Watermarks>` in `.vmp` und Lua `watermarks():add()` werden für `-wm` **nicht** erkannt (`rc=1`). Ohne `-wm` klappt Lua `add()` + `setWatermarkName()` (`rc=0`) | **CLI `-wm` benötigt global registriertes Watermark** |
| `-bd 2026-01-01` | `sdk.dll` (`Pack=0`) | Akzeptiert (`rc=0`), COFF-`TimeDateStamp` bleibt **`0x6b27459e`** unverändert; ungültiges Datum → `rc=1` (`[Error] Invalid value for parameter "-bd"`) | **Kein Einfluss auf COFF-Timestamp** |
| `-we` (Warnings as Errors) | `sdk.dll` / `vmp_c_demo.dll` (0 Marker) | Sauberer Lauf: `rc=0`. Bei Warnung (`Functions for protection not selected`): ohne `-we` → **`rc=0` + DLL**, mit `-we` → **`rc=1`, keine DLL, `[Fehler]`** | **Funktioniert exakt wie dokumentiert** |
| `OnAfterSaveFile` + `setName()` | `sdk.dll` (`Pack=0/1`) | Benennt `.vmp0..2` bzw. **alle 14 Sections** sauber um (`objdump -h rc=0`), **PE-`CheckSum` bleibt gültig**; lange Namen werden auf 8 B gekappt; interner Name `.eh_frame` noch sichtbar | **Voll funktionsfähig inkl. CheckSum-Neuberechnung** |

---

## 3. `VMExecutorCount` = `1`, `2`, `4`, `10` auf `vmp_c_demo_sdk_all.dll` (10 Marker)

Gesamtspannen über alle 8 Läufe pro Pack-Modus:
- **`Pack=0` (`332288`):** Gesamt `2.108.928 – 2.114.560 B` (**Spanne `5.632 B`**), `.vmp0` Virtual `1.684.786 – 1.689.713 B` (**Spanne `4.927 B`**), `.vmp2` Raw `400.384 – 404.480 B` (**Spanne `4.096 B`**).
- **`Pack=1` (`332544`):** Gesamt `1.129.984 – 1.206.272 B` (**Spanne `76.288 B`**), `.vmp0` Virtual `1.683.425 – 1.688.128 B` (**Spanne `4.703 B`**), `.vmp2` Raw `1.127.424 – 1.203.712 B` (**Spanne `76.288 B`**).

| Lauf | Pack | Exec. | Gesamt (B) | `.vmp0` Raw / Virtual | `.vmp1` Raw / Virtual | `.vmp2` Raw / Virtual | Entr. `.vmp2` | EntryPoint | `.pdata` (`.text`/`.vmp0`/`.vmp2`) | CheckSum OK |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `exec_p0_c1_r1` | 0 | 1 | 2.114.048 | 1.687.552 / 1.687.359 | 512 / 200 | 404.480 / 404.212 | 6,44 | `0x001c748b` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p0_c1_r2` | 0 | 1 | 2.110.976 | 1.687.552 / 1.687.523 | 512 / 200 | 401.408 / 401.156 | 6,46 | `0x00207c3b` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p0_c2_r1` | 0 | 2 | 2.109.440 | 1.686.528 / 1.686.158 | 512 / 200 | 400.896 / 400.516 | 6,35 | `0x001b7d92` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p0_c2_r2` | 0 | 2 | 2.114.560 | 1.690.112 / 1.689.713 | 512 / 200 | 402.432 / 402.420 | 6,38 | `0x00200a57` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p0_c4_r1` | 0 | 4 | 2.110.464 | 1.687.040 / 1.687.024 | 512 / 200 | 401.408 / 401.092 | 6,58 | `0x001b5135` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p0_c4_r2` | 0 | 4 | 2.113.536 | 1.687.552 / 1.687.549 | 512 / 200 | 403.968 / 403.812 | 6,55 | `0x001e3d69` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p0_c10_r1` | 0 | 10 | 2.108.928 | 1.686.528 / 1.686.382 | 512 / 200 | 400.384 / 399.956 | 6,26 | `0x0020846c` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p0_c10_r2` | 0 | 10 | 2.108.928 | 1.684.992 / 1.684.786 | 512 / 200 | 401.920 / 401.508 | 6,41 | `0x001f23d9` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p1_c1_r1` | 1 | 1 | 1.206.272 | 0 / 1.683.441 | 512 / 208 | 1.203.712 / 1.203.300 | 7,79 | `0x0028556d` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p1_c1_r2` | 1 | 1 | 1.148.416 | 0 / 1.683.425 | 512 / 208 | 1.145.856 / 1.145.460 | 7,73 | `0x00292783` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p1_c2_r1` | 1 | 2 | 1.136.640 | 0 / 1.688.128 | 512 / 208 | 1.134.080 / 1.133.684 | 7,66 | `0x001b9000` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p1_c2_r2` | 1 | 2 | 1.199.104 | 0 / 1.685.516 | 512 / 208 | 1.196.544 / 1.196.516 | 7,77 | `0x002b161c` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p1_c4_r1` | 1 | 4 | 1.129.984 | 0 / 1.686.709 | 512 / 208 | 1.127.424 / 1.127.220 | 7,72 | `0x001e87c8` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p1_c4_r2` | 1 | 4 | 1.203.200 | 0 / 1.685.384 | 512 / 208 | 1.200.640 / 1.200.180 | 7,77 | `0x001d493c` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p1_c10_r1` | 1 | 10 | 1.190.912 | 0 / 1.685.962 | 512 / 208 | 1.188.352 / 1.188.116 | 7,78 | `0x001bba58` | 1.055 (`49 / 981 / 25`) | Ja |
| `exec_p1_c10_r2` | 1 | 10 | 1.180.672 | 0 / 1.686.231 | 512 / 208 | 1.178.112 / 1.177.652 | 7,75 | `0x001e5dc2` | 1.055 (`49 / 981 / 25`) | Ja |

**Interpretation:** Selbst bei 10 geschützten Markern (`vmp_c_demo_sdk_all.dll`) führt eine Erhöhung von `VMExecutorCount` von `1` auf `2`, `4` oder `10` zu **keiner** erkennbaren Vervielfachung von `.vmp0`, `.vmp2`, Gesamtgröße oder `.pdata` (`1.055` Einträge in allen 16 Läufen, identisch zu `dist_win/vmp_c_demo_sdk_all_protected.dll`!). In `Pack=0` ist `c=10` sogar minimal kleiner als `c=1` (`1.684.786` vs. `1.687.523 B`), in `Pack=1` liegen die `.vmp0`-Werte von `c=1` (`~1.683,4 KB`) nur `~2–4,7 KB` unter `c=2..10` (`~1.685,4–1.688,1 KB`) — im normalen Randomisierungsrauschen (und ohne Rückschlüsse auf Demo-Limitierungen oder interne VM-Architektur).

---

## 4. `VMCodeSectionName` auf PE (`vmp_c_demo_sdk.dll`, `Pack=0`)

| Lauf | XML-Wert | Länge | Resultierende Sections `[10..12]` | Raw-Hex (8 B) von `[10..12]` | Gesamt (B) | EntryPoint | CheckSum | `objdump -h` Tail (`[10..13]`) |
|---|---|---:|---|---|---:|---:|---|---|
| `sec_vmp` | `".vmp"` | 4 | `.vmp0`, `.vmp1`, `.vmp2` | `2e766d7030000000`, `…31…`, `…32…` | 2.063.360 | `0x001e285c` (`.vmp2`) | `0x001fa547` (OK) | `.vmp0`, `.vmp1`, `.vmp2`, `.reloc` |
| `sec_abc` | `".abc"` | 4 | `.abc0`, `.abc1`, `.abc2` | `2e61626330000000`, `…31…`, `…32…` | 2.068.992 | `0x001aeee2` (`.abc2`) | `0x0020429a` (OK) | `.abc0`, `.abc1`, `.abc2`, `.reloc` |
| `sec_myvmp` | `".myvmp"` | 6 | `.myvmp0`, `.myvmp1`, `.myvmp2` | `2e6d79766d703000`, `…31…`, `…32…` | 2.070.016 | `0x001db304` (`.myvmp2`) | `0x00208039` (OK) | `.myvmp0`, `.myvmp1`, `.myvmp2`, `.reloc` |
| `sec_customv` | `".customv"` | 8 | **`.customv`, `.customv`, `.customv`** | `2e637573746f6d76` (3× identisch!) | 2.066.944 | `0x001ad775` (`.customv`) | `0x001fa8f7` (OK) | `.customv`, `.customv`, `.customv`, `.reloc` |
| `sec_empty` | `""` | 0 | **`""`, `""`, `""`** | `0000000000000000` (3× Nullen!) | 2.066.432 | `0x001d6a8c` (`""`) | `0x002033c4` (OK) | `0019173c`, `000000c8`, `00061d98`, `.reloc`* |
| `sec_toolong12` | `".toolong12"` | 10 | **`.toolong`, `.toolong`, `.toolong`** | `2e746f6f6c6f6e67` (3× identisch!) | 2.062.848 | `0x001f233e` (`.toolong`) | `0x00202339` (OK) | `.toolong`, `.toolong`, `.toolong`, `.reloc` |

\*Bei `sec_empty` sind alle 8 Namensbytes `0x00`, weshalb unser Spalten-Regex auf `objdump -h` die nächste Spalte (VSize `0019173c`, `000000c8`, `00061d98`) als Namen liest. Alle 6 Läufe liefern `rc=0`, `.pdata = 1.046` und die erwartete `objdump`-Warnung `ignoring section flag IMAGE_SCN_MEM_NOT_PAGED` auf Section `[12]` (bzw. `in section` ohne Namen bei `sec_empty`).

**Mechanismus:** VMProtect hängt die Ziffern `0`, `1`, `2` erst an den Präfix-String an und schneidet dann hart auf das PE-8-Byte-Namenslimit ab (`snprintf(8)`-ähnlich). Bei ≥ 8 Zeichen (`.customv`, `.toolong12`) gehen die Indizes verloren und **alle drei Sections tragen denselben Namen**; für eindeutige Namen darf der Präfix maximal **7 Zeichen** lang sein. Bei `""` werden offenbar nicht einmal `0`/`1`/`2` angehängt — alle 3 Namen bleiben vollständig leer (`0x00 * 8`).

---

## 5. `CompressionMode` und CLI-Flags (`-wm`, `-bd`, `-we`) auf `vmp_c_demo_sdk.dll`

### 5.1 `CompressionMode` (`0`, `1`, `2`, `3`)

| Lauf | Options-Maske | `CompressionMode` | Gesamt (B) | `.vmp0` Virtual | `.vmp2` Raw / Virtual | Entr. `.vmp2` | Log `Kompr.` | EntryPoint | CheckSum OK |
|---|---:|---:|---:|---:|---:|---:|---|---:|---|
| `cm_0_r1` | `332544` | `0` | 1.161.728 | 1.643.888 | 1.159.168 / 1.158.952 | 7,76 | **Ja** | `0x001bda83` | Ja |
| `cm_0_r2` | `332544` | `0` | 1.145.344 | 1.642.704 | 1.142.784 / 1.142.328 | 7,74 | **Ja** | `0x0026edd3` | Ja |
| `cm_1_r1` | `332544` | `1` | 1.164.288 | 1.644.647 | 1.161.728 / 1.161.576 | 7,73 | **Ja** | `0x0028ac2f` | Ja |
| `cm_1_r2` | `332544` | `1` | 1.183.232 | 1.644.981 | 1.180.672 / 1.180.408 | 7,78 | **Ja** | `0x002b5820` | Ja |
| `cm_2_r1` | `332544` | `2` | 1.150.976 | 1.645.411 | 1.148.416 / 1.148.200 | 7,76 | **Ja** | `0x001ad946` | Ja |
| `cm_2_r2` | `332544` | `2` | 1.113.088 | 1.643.984 | 1.110.528 / 1.110.200 | 7,68 | **Ja** | `0x001b6dca` | Ja |
| `cm_3` | `332544` | `3` | 1.117.184 | 1.646.032 | 1.114.624 / 1.114.328 | 7,72 | **Ja** | `0x0029ac35` | Ja |
| `cm_2_pack0` | `332288` | `2` | 2.065.408 | 1.643.593 | 400.384 / 400.056 | 6,38 | **Nein** | `0x001d3e7e` | Ja |

- `CompressionMode="0..3"` mit `OPT_PACK=1` (`332544`): Spanne Gesamtgröße **`1.113.088 – 1.183.232 B`** (`70.144 B`), `.vmp0` Virtual **`1.642.704 – 1.646.032 B`** (`3.328 B`), kein Hinweis/Fehler selbst bei `CompressionMode="3"`.
- **Schlüsselbefund:** Allein **Bit `256` (`OPT_PACK=1`)** schaltet die Komprimierung ein/aus (`cm_0_r1/r2` komprimieren trotz `CompressionMode="0"`, `cm_2_pack0` komprimiert trotz `CompressionMode="2"` **nicht**).

### 5.2 CLI-Flags `-wm`, `-bd`, `-we`

| Test | Input / Konfiguration | `rc` | Ausgabe-DLL | Beobachtung / exakte Log-Meldung |
|---|---|---:|---|---|
| `cli_wm_missing` | `sdk.dll`, `-wm MissingWM` | **1** | keine | `[Fehler] Das Wasserzeichen "MissingWM" wurde nicht in der Wasserzeichenliste gefunden` |
| `cli_wm_missing_we` | `sdk.dll`, `-wm MissingWM -we` | **1** | keine | identisch |
| `cli_wm_xml_hex` | `sdk.dll`, `<WaterMarks><WaterMark Name="DemoWM" Value="4445…" Enabled="true"/>`, `-wm DemoWM` | **1** | keine | `[Fehler] Das Wasserzeichen "DemoWM" wurde nicht in der Wasserzeichenliste gefunden` |
| `cli_wm_xml_raw` | wie oben, `Value="DEMO_WM_PAYLOAD"` | **1** | keine | identisch |
| `wm_attr_missing` | `sdk.dll`, XML `WaterMarkName="MissingWM"` (ohne `-wm`) | **1** | keine | `[Fehler] Das Wasserzeichen "MissingWM" wurde nicht in der Wasserzeichenliste gefunden` |
| `wm_attr_with_xml_lower` | `sdk.dll`, `<Watermarks><Watermark Name="DemoWM" Value="41424344" Enabled="true"/>`, `-wm DemoWM` | **1** | keine | `[Fehler] Das Wasserzeichen "DemoWM" wurde nicht in der Wasserzeichenliste gefunden` |
| `wm_lua_add_cli` | `sdk.dll`, Lua `core:watermarks():add("DemoWM", "4445…")` + `setWatermarkName("DemoWM")` **+ `-wm DemoWM`** | **1** | keine | `[Fehler] Das Wasserzeichen "DemoWM" wurde nicht in der Wasserzeichenliste gefunden` *(Prüfung erfolgt vor `OnBeforeCompilation()`!)* |
| `wm_lua_only` | wie oben, **ohne** `-wm` | **0** | `2.067.968 B` | `wms.type=userdata`, `count_before=0`, `add ok=Watermark: 0x414a6c58`, `count_after=1`, `wm_name=DemoWM`; `DEMO_WM_PAYLOAD` & `DemoWM` **nicht** im Klartext in der DLL |
| `cli_bd_2026` | `sdk.dll`, `-bd 2026-01-01` | **0** | `2.070.528 B` | COFF-`TimeDateStamp` unverändert `0x6b27459e` (`2026-12-20 03:03:58 UTC`), `CheckSum OK` |
| `cli_bd_invalid` | `sdk.dll`, `-bd not-a-date` | **1** | keine | `[Error] Invalid value for parameter "-bd"` |
| `cli_bd_invalid_we` | `sdk.dll`, `-bd not-a-date -we` | **1** | keine | identisch |
| `cli_we_clean` | `sdk.dll`, `-we` | **0** | `2.071.552 B` | Keine Warnungen, `CheckSum OK` |
| `we_warn_off` | `vmp_c_demo.dll` (0 Marker), ohne `-we` | **0** | `2.056.192 B` | `[Warnung] Functions for protection not selected` |
| `we_warn_on` | `vmp_c_demo.dll` (0 Marker), mit `-we` | **1** | keine | `[Fehler] Functions for protection not selected` |

*(Nebenbefund aus der Lua-API-Probe `wm_lua_api_probe`: `core:watermarkName`, `core:setWatermarkName` und `core:watermarks` sind `function`, `core.buildDate` und `vmprotect.watermarks` sind `nil`.)*

---

## 6. `OnAfterSaveFile` Lua-Hook zur Section-Umbenennung

Beobachtete Event-Reihenfolge in der Vorab-Probe (`probe.dll`):
**`OnBeforeCompilation` → `Kompiliere...` → `OnBeforeSaveFile` → `Speichern...` → `Startcode speichern...` → `OnAfterSaveFile` → `Ausgabedateigröße` → `OnAfterCompilation`**.

Getestet mit dem Muster aus `Examples/Scripts/Random Section Names/Project1.exe.vmp` (`local file = vmprotect.core():outputArchitecture()`, Schleife über `file:segments()`, `seg:setName(...)`):

| Lauf | Pack | Umbenennung | Gesamt (B) | EntryPoint (Sec.) | PE-CheckSum (gespeichert = berechnet) | `objdump -h` |
|---|---:|---|---:|---|---|---|
| `hook_after_p0` | 0 | `.vmp0/.vmp1/.vmp2` → `.ren0xxx/.ren1xxx/.ren2xxx` | 2.067.456 | `0x001c25cf` (`.ren2xxx`) | `0x001fdc71` (**OK**) | `rc=0`, 14 Sections sauber |
| `hook_after_p1` | 1 | `.vmp0/.vmp1/.vmp2` → `.ren0xxx/.ren1xxx/.ren2xxx` | 1.174.528 | `0x001cfaf4` (`.ren2xxx`) | `0x0011ecfc` (**OK**) | `rc=0`, 14 Sections sauber |
| `hook_after_all_p0` | 0 | **alle 14 Sections** → `.s00xxxx` .. `.s13xxxx` | 2.064.384 | `0x001bceba` (`.s12xxxx`) | `0x00202c2f` (**OK**) | `rc=0`, `.s00xxxx`..`.s13xxxx` |
| `hook_after_long_p0` | 0 | `.vmp0/.vmp1/.vmp2` → `.longname0/.longname1/.longname2` | 2.065.920 | `0x001b0fe2` (`.longnam`) | `0x00200eb6` (**OK**) | `rc=0`, **3× `.longnam`** (8 B gekappt) |

**Zwei wichtige Details:**
1. **`CheckSum` bleibt stets gültig:** VMProtect übernimmt `seg:setName(...)` aus `OnAfterSaveFile` direkt in die final gespeicherte PE-Datei **inklusive korrekter `CheckSum`-Neuberechnung** (sowohl bei `Pack=0` als auch bei `Pack=1`!).
2. **Originalname `.eh_frame` noch im Lua-Objekt:** In `hook_after_all_p0` protokolliert das Skript `[Lua] rename .eh_frame -> .s03xxxx` — VMProtect kennt den ungekürzten Originalnamen (aus der COFF-String-Table) also intern noch, bevor er im PE-Header ohne String-Table auf `.eh_fram` gekürzt wird.
3. **8-Byte-Kappung auch im Hook:** `setName(".longname0")` / `".longname1"` / `".longname2"` ergibt im PE-Header exakt 3× `.longnam`. Die einzige `objdump`-Warnung bleibt wie gewohnt `ignoring section flag IMAGE_SCN_MEM_NOT_PAGED` auf der umbenannten `[12]`-Section (`.ren2xxx` / `.s12xxxx` / `.longnam`).
