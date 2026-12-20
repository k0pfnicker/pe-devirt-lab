# Öffentliche VMProtect-Lua-API-Phasen, `setVMSectionName` und Multi-File-`<DLLBox>`

## 1. Versuchsaufbau und Methodik

- **Direkter CLI-Aufruf:** `/home/sule/Downloads/VMProtectDemo/vmprotect_con` (`VMProtect Ultimate v 3.12.0 (build 2903) Demo Version`) mit eigenen `.vmp`/`.vms` unter `analysis/_work_w7_options/`.
- **Eingaben (unverändert):** `vmp_c_demo_sdk.dll` (`1` Marker `fn07`, `137.291 B`) und `libvmp_c_demo_sdk.so` (`1` Marker `fn07`, `48.112 B`).
- **Dummy-Dateien für `<DLLBox>`:** `d32_1.txt`..`d32_5.txt` (je **32 B**, mit `VMP_DB_M32_1..5`) und `d4k_1.txt`..`d4k_5.txt` (je **4.096 B**, mit `VMP_DB_M4K_1..5`).
- **Umfang:** **29 Läufe** (`3` Phasen-Inspektionen + `6` `setVMSectionName`/`setName`-Tests + `20` Multi-File-`<DLLBox>`-Läufe). Rein statisch über offizielle Lua-Callbacks, **keine Laufzeittests von `.so`/`.dll`, kein Disassembly/Reverse-Engineering von VMProtect-Binaries**.

---

## 2. Lua-Callback-Phasen auf PE und ELF

Abgefragt wurden ausschließlich Typen/`count()` offizieller Properties (`core`, `inputArchitecture()`, `outputArchitecture()`). In allen 3 Läufen (`ph_pe_p0`: `332288`, `ph_pe_p1`: `332544`, `ph_elf_p0`: `332288`) meldete `core`: `vmSec='.vmp'`, `wm=''`, `files=0`, `watermarks=1`, `licenses=0`.

| Phase | Target | `core` | `inArch` (`segments / functions / imports / exports / resources`) | `outArch` (`segments / functions / imports / exports / resources`) |
|---|---|---|---|---|
| `OnBeforeCompilation` | PE (`Pack=0` & `1`) | verfügbar (`opts=332288/332544`) | `amd64`: `20 / 1 / 9 / 10 / 0` | `amd64`: `20 / 1 / 9 / 10 / 0` |
| `OnBeforeSaveFile` | PE (`Pack=0` & `1`) | verfügbar | `amd64`: `20 / 1 / 9 / 10 / 0` | `amd64`: `20 / 1 / 9 / 10 / 0` |
| **`OnAfterSaveFile`** | PE (`Pack=0` & `1`) | verfügbar | `amd64`: `20 / 1 / 9 / 10 / 0` | `amd64`: **`14 / 2`** `/ 9 / 10 / 0` |
| `OnAfterCompilation` | PE (`Pack=0` & `1`) | verfügbar | **`nil`** | **`nil`** |
| `OnBeforeCompilation` | ELF (`Pack=0`) | verfügbar (`opts=332288`) | `amd64`: `11 / 1 / 4 / 10 / nil` | `amd64`: `11 / 1 / 4 / 10 / nil` |
| `OnBeforeSaveFile` | ELF (`Pack=0`) | verfügbar | `amd64`: `11 / 1 / 4 / 10 / nil` | `amd64`: `11 / 1 / 4 / 10 / nil` |
| **`OnAfterSaveFile`** | ELF (`Pack=0`) | verfügbar | `amd64`: `11 / 1 / 4 / 10 / nil` | `amd64`: **`12 / 2 / 6`** `/ 10 / nil` |
| `OnAfterCompilation` | ELF (`Pack=0`) | verfügbar | **`nil`** | **`nil`** |

**Befunde:**
1. **`OnAfterSaveFile`** ist die einzige Phase, in der `outputArchitecture()` das geschützte Ergebnis abbildet (PE: `20 → 14` Sections, `functions 1 → 2`; ELF: `11 → 12` Program Headers, `functions 1 → 2`, `imports 4 → 6`).
2. **`OnAfterCompilation`** liefert sowohl für `inputArchitecture()` als auch für `outputArchitecture()` nur noch `nil`.
3. Auf **ELF** ist `resources` nicht vorhanden (`nil`).

*(Hinweis: `has_x_bytes=True` in `ph_elf_p0` war ein zufälliger 3-Byte-Treffer `b".x0/.x1/.x2"` im 1,77-MB-ELF; `sec_elf_lua_x_p0` hatte `False`.)*

---

## 3. `core:setVMSectionName(...)` vs. XML `VMCodeSectionName` & `outArch:setName`

| Lauf | Target / Maske | Konfiguration | Lua-Log | Output-Sections `[10..12]` / SH | CheckSum OK |
|---|---|---|---|---|---|
| `sec_pe_lua_x_p0` | PE / `332288` | XML `.vmp` + Lua `OnBeforeCompilation`: `setVMSectionName(".x")` | `before='.vmp'`, `has=function`, `after='.x'` | **`.vmp0`, `.vmp1`, `.vmp2`** *(No-Op!)* | Ja (`0x00201409`) |
| `sec_pe_lua_x_p1` | PE / `332544` | XML `.vmp` + Lua `OnBeforeCompilation`: `setVMSectionName(".x")` | `before='.vmp'`, `has=function`, `after='.x'` | **`.vmp0`, `.vmp1`, `.vmp2`** *(No-Op!)* | Ja (`0x0011a6c1`) |
| `sec_pe_lua_late` | PE / `332288` | XML `.vmp` + Lua `OnBeforeSaveFile`: `setVMSectionName(".y")` | `before='.vmp'`, `after='.y'` | **`.vmp0`, `.vmp1`, `.vmp2`** *(No-Op!)* | Ja (`0x002040a5`) |
| **`sec_pe_xml_x_p0`** | PE / `332288` | **XML `VMCodeSectionName=".x"`** (ohne Lua) | *(kein Lua)* | **`.x0`, `.x1`, `.x2`** *(wirksam!)* | Ja (`0x002082bb`) |
| `sec_pe_out_setname` | PE / `332288` | Lua `OnAfterSaveFile`: `outputArchitecture():setName(...)` | `outArch.name='amd64'`, **`has_setName=nil`** | `.vmp0`, `.vmp1`, `.vmp2` | Ja (`0x00200799`) |
| `sec_elf_lua_x_p0` | ELF / `332288` | XML `.vmp` + Lua `OnBeforeCompilation`: `setVMSectionName(".x")` | `before='.vmp'`, `has=function`, `after='.x'` | `4` SH, kein `.x0/.x1/.x2` im Binary | *(n/a)* |

**Schlüsselbefund:** **`core:setVMSectionName(...)` ist ein stiller Lua-Setter-No-Op** — der Getter liefert zwar anschließend `'.x'` bzw. `'.y'`, die Ausgabe bleibt aber auf PE bei `.vmp0/.vmp1/.vmp2` (und auf ELF bei `4` Standard-SH). Damit existiert neben `fn:setCompilationType()` (Bericht `06`) ein zweiter Lua-Setter, der nur über das **XML-Attribut** (`VMCodeSectionName=".x"`) — oder auf PE alternativ über `segment:setName()` in `OnAfterSaveFile()` — wirksam wird. `outputArchitecture().setName` existiert nicht (`nil`).

---

## 4. Multi-File-`<DLLBox>` auf PE (`vmp_c_demo_sdk.dll`)

Alle 20 Läufe endeten mit `rc = 0`, `0` Warnungen, **gültiger PE-`CheckSum`** und **`0` Klartext-Treffern** für sämtliche 10 Marker-Strings (`VMP_DB_M32_1..5`, `VMP_DB_M4K_1..5`).

| Lauf | Maske | Dateien (`n × Größe`) | XML-Attr (`Lua action`) | Gesamt (B) | Sections `[10..12]` (`Raw / Virtual`) | `.pdata` | Δ `.vmp0` V ggü. `n=0` |
|---|---:|---|---|---:|---|---:|---:|
| `db_262k_n0` | `262144` | `0` *(Kontrolle)* | — | 1.202.176 | `.vmp0` `925.696/925.403`, `.vmp1` `1.536/1.224`, `.vmp2` `254.464/254.200` | 1.046 | +0 |
| `db_262k_32b_n1` | `262144` | `1 × 32 B` | `Action="0"` (`0`) | 1.279.488 | `.vmp0` `1.001.984/1.001.631`, `.vmp2` `255.488/255.144` | **1.118** | **+76.228** |
| `db_262k_32b_n3` | `262144` | `3 × 32 B` | `Action="0"` (`0,0,0`) | 1.277.952 | `.vmp0` `1.001.472/1.000.993`, `.vmp2` `254.464/254.456` | **1.118** | **+75.590** |
| `db_262k_32b_n5` | `262144` | `5 × 32 B` | `Action="0"` (`0,0,0,0,0`) | 1.274.368 | `.vmp0` `999.424/999.347`, `.vmp2` `252.928/252.536` | **1.118** | **+73.944** |
| `db_262k_4k_n1` | `262144` | `1 × 4 KB` | `Action="0"` (`0`) | 1.282.560 | `.vmp0` `1.005.568/1.005.305`, `.vmp2` `254.976/254.648` | **1.118** | **+79.902** |
| `db_262k_4k_n3` | `262144` | `3 × 4 KB` | `Action="0"` (`0,0,0`) | 1.289.728 | `.vmp0` `1.013.248/1.013.179`, `.vmp2` `254.464/254.216` | **1.118** | **+87.776** |
| `db_262k_4k_n5` | `262144` | `5 × 4 KB` | `Action="0"` (`0,0,0,0,0`) | 1.302.016 | `.vmp0` `1.023.488/1.023.142`, `.vmp2` `256.512/256.216` | **1.118** | **+97.739** |
| `db_262k_act1_n1` | `262144` | `1 × 4 KB` | `Action="1"` (**`0`**!) | 1.281.536 | `.vmp0` `1.004.544/1.004.383`, `.vmp2` `254.976/254.584` | **1.118** | +78.980 |
| `db_262k_opt1_n1` | `262144` | `1 × 4 KB` | `Options="1"` (**`1`**) | 1.276.928 | `.vmp0` `1.002.496/1.002.491`, `.vmp2` `252.416/252.168` | **1.118** | +77.088 |
| `db_262k_opt1_n3` | `262144` | `3 × 4 KB` | `Options="1"` (**`1,1,1`**) | 1.294.848 | `.vmp0` `1.015.808/1.015.659`, `.vmp2` `257.024/256.648` | **1.118** | +90.256 |
| `db_332k_n0` | `332288` | `0` *(Kontrolle)* | — | 2.065.408 | `.vmp0` `1.644.032/1.643.898`, `.vmp1` `512/200`, `.vmp2` `400.384/399.992` | 1.046 | +0 |
| `db_332k_32b_n1` | `332288` | `1 × 32 B` | `Action="0"` (`0`) | 2.184.704 | `.vmp0` `1.757.696/1.757.657`, `.vmp2` `406.016/405.832` | **1.118** | **+113.759** |
| `db_332k_32b_n3` | `332288` | `3 × 32 B` | `Action="0"` (`0,0,0`) | 2.176.512 | `.vmp0` `1.753.600/1.753.582`, `.vmp2` `401.920/401.448` | **1.118** | **+109.684** |
| `db_332k_32b_n5` | `332288` | `5 × 32 B` | `Action="0"` (`0,0,0,0,0`) | 2.174.976 | `.vmp0` `1.752.576/1.752.499`, `.vmp2` `401.408/401.208` | **1.118** | **+108.601** |
| `db_332k_4k_n1` | `332288` | `1 × 4 KB` | `Action="0"` (`0`) | 2.176.000 | `.vmp0` `1.755.136/1.755.004`, `.vmp2` `399.872/399.800` | **1.118** | **+111.106** |
| `db_332k_4k_n3` | `332288` | `3 × 4 KB` | `Action="0"` (`0,0,0`) | 2.196.480 | `.vmp0` `1.769.472/1.769.378`, `.vmp2` `406.016/405.640` | **1.118** | **+125.480** |
| `db_332k_4k_n5` | `332288` | `5 × 4 KB` | `Action="0"` (`0,0,0,0,0`) | 2.198.528 | `.vmp0` `1.775.104/1.774.701`, `.vmp2` `402.432/401.928` | **1.118** | **+130.803** |
| `db_p1_4k_n3` | `332544` | `3 × 4 KB` (`Pack=1`) | `Action="0"` (`0,0,0`) | 1.230.848 | `.vmp0` `0/1.769.004`, `.vmp1` `512/208`, `.vmp2` `1.228.288/1.228.040` | **1.118** | +125.106 |
| `db_p1_4k_n3_ren` | `332544` | `3 × 4 KB` (`Pack=1` + Hook) | `Action="0"` (`0,0,0`) | 1.191.424 | **`.rx0`** `0/1.766.342`, **`.rx1`** `512/208`, **`.rx2`** `1.188.864/1.188.808` | **1.118** | +122.444 |
| `db_p0_4k_n3_ren` | `332288` | `3 × 4 KB` (`Pack=0` + Hook) | `Action="0"` (`0,0,0`) | 2.194.432 | **`.rx0`** `1.768.960/1.768.554`, **`.rx1`** `512/200`, **`.rx2`** `404.480/404.088` | **1.118** | +124.656 |

*(Bei `db_262k_*` war `.vmp1` durchweg `1.536 / 1.224 B`, bei `db_332k_*` durchweg `512 / 200 B`.)*

**Schlüsselbefunde:**
1. **Einmaliger Fix-Overhead:** Sowohl **`+72` `.pdata`-Einträge (`1.046 → 1.118`)** als auch der initiale **`.vmp0`-Sprung (`+74–76 KB` bei `262144`, `+109–114 KB` bei `332288` mit `MemProt=1`)** fallen exakt **einmal** pro geschütztem Binary an — unabhängig von `n = 1`, `3` oder `5` eingebetteten Dateien.
2. **Lineare Nutzdaten-Skalierung (bei 4 KB):** Von `n=1` auf `n=5` (`+16.384 B` Nutzdaten) steigt `.vmp0` Virtual bei `262144` um **`+17.837 B`** (`~4,46 KB` je 4-KB-Datei) und bei `332288` um **`+19.697 B`** (`~4,92 KB` je 4-KB-Datei).
3. **`Action="1"` wird im XML ignoriert:** Erst das XML-Attribut **`Options="1"`** schaltet `file:action()` in Lua auf `1` (bei praktisch gleicher Größe).
4. **Kombinierbarkeit:** `<DLLBox>` + `Pack=1` + `OnAfterSaveFile`-Umbenennung (`.rx0/.rx1/.rx2`) funktionieren fehlerfrei zusammen (`CheckSum = OK`, `.pdata = 1.118`, `0` Klartext-Treffer).
