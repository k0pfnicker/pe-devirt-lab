# SDK-Util-APIs, `LockByKey`-Marker und `<DLLBox>` (Virtual Files) (`vmprotect_con`)

## 1. Versuchsaufbau und Methodik

- **Direkter CLI-Aufruf:** `/home/sule/Downloads/VMProtectDemo/vmprotect_con` (`VMProtect Ultimate v 3.12.0 (build 2903) Demo Version`) mit eigenen `.vmp`/`.vms` unter `analysis/_work_w5_options/`.
- **Temp-Eingabe-DLLs** (aus Kopien von `sys_ops.c` mit exakten `Makefile`-Flags `-std=c11 -Wall -Wextra -Werror -Wno-unknown-pragmas -O1 -g -fno-omit-frame-pointer -DUSE_VMP_SDK -DVMP_TARGET_FN=7 -DVMP_MARKER_STYLE=0` kompiliert, **0 Warnungen**):
  - **7 API-Varianten:** Identisches `fn07` (`VMProtectBeginVirtualization`), zusätzlich eine minimale exportierte Probe-Funktion `fn11_vmp_api_probe(char *buf, size_t cap)` mit genau **einem** SDK-Aufruf (bzw. `return 0;` in `api_none.dll` als Kontrolle).
  - **2 `LockByKey`-Varianten:** In `fn07` wurde `VMP_BEGIN_VIRT(7, "fn07_fold_hwid_and_disk")` durch `VMProtectBeginVirtualizationLockByKey(...)` (`lock_virt.dll`) bzw. `VMProtectBeginUltraLockByKey(...)` (`lock_ultra.dll`) ersetzt.
  - **`<DLLBox>`-Fixtures:** `vmp_c_demo_sdk.dll` mit `dummy_4k.txt` (**4.096 B** ASCII, enthält `VMP_DLLBOX_MARKER_987654`) sowie zur Trennung von Fix- vs. Payload-Overhead `dummy_32b.txt` (**32 B** ASCII, enthält `VMP_DLLBOX_MARKER_987654_1234567`).
- **Umfang:** **34 Läufe** insgesamt (`15` SDK-Util-APIs + `7` `LockByKey` + `1` Vorab-Probe + `5` XML/Lua-Tests + `2` `<DLL>`-Tests + `4` `<DLLBox>`-Messläufe). Rein statisch, **keine Laufzeittests, kein VMProtect-Disassembly, keine Lizenz-Umgehung**.

---

## 2. SDK-Util-APIs einzeln (`Pack=0`: `262144` und `332288`)

### 2.1 Ungeschützte Eingabe-DLLs

Alle 7 Varianten behalten `.text = 9.728 / 9.376 B` und `9` Import-Deskriptoren; jeder API-Aufruf ergänzt genau **1** Import in `VMProtectSDK64.dll` (`41 → 42` Importe, `.idata` Virtual `+44..+56 B`):

| Eingabe-DLL | Datei (B) | `.idata` Raw / Virtual | Importe (Desc. / Fns) | Zusätzlicher `VMProtectSDK64.dll`-Import |
|---|---:|---:|---:|---|
| `api_none.dll` | 137.858 | 2.560 / 2.164 | 9 / 41 | *(keiner)* |
| `api_is_prot.dll` | 138.068 | 2.560 / 2.208 | 9 / 42 | `VMProtectIsProtected` |
| `api_is_dbg_false.dll` | 138.080 | 2.560 / 2.212 | 9 / 42 | `VMProtectIsDebuggerPresent` |
| `api_is_dbg_true.dll` | 138.080 | 2.560 / 2.212 | 9 / 42 | `VMProtectIsDebuggerPresent` |
| `api_is_vm.dll` | 138.092 | 2.560 / 2.220 | 9 / 42 | `VMProtectIsVirtualMachinePresent` |
| `api_is_crc.dll` | 138.076 | 2.560 / 2.212 | 9 / 42 | `VMProtectIsValidImageCRC` |
| `api_get_hwid.dll` | 138.074 | 2.560 / 2.208 | 9 / 42 | `VMProtectGetCurrentHWID` |

### 2.2 Geschützte Ausgaben (`262144` ohne `MemProt`/`ImportProt` & `332288` mit `MemProt`+`ImportProt`)

| Lauf | Maske | Gesamt (B) | `.text` V | `.vmp0` Virtual | `.vmp1` Virtual | `.vmp2` Raw | Importe (Desc. / Fns) | `VMProtectSDK64.dll` | Warn / Err |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| `api_none_262k` | `262144` | 1.205.760 | 9.376 | 927.291 | 1.224 | 256.000 | 9 / 144 | entfernt | 0 / 0 |
| `api_none_262k_r2` | `262144` | 1.200.640 | 9.376 | 925.030 | 1.224 | 253.440 | 9 / 144 | entfernt | 0 / 0 |
| `api_is_prot_262k` | `262144` | 1.205.248 | 9.376 | 927.075 | 1.224 | 256.000 | 9 / 144 | entfernt | 0 / 0 |
| `api_is_dbg_false_262k` | `262144` | 1.202.688 | 9.376 | 925.884 | 1.224 | 254.464 | 9 / 144 | entfernt | 0 / 0 |
| `api_is_dbg_true_262k` | `262144` | 1.204.736 | 9.376 | 926.735 | 1.224 | 255.488 | 9 / 144 | entfernt | 0 / 0 |
| `api_is_vm_262k` | `262144` | 1.201.664 | 9.376 | 925.286 | 1.224 | 253.952 | 9 / 144 | entfernt | 0 / 0 |
| `api_is_crc_262k` | `262144` | 1.203.712 | 9.376 | 928.087 | 1.224 | 253.440 | 9 / 144 | entfernt | 0 / 0 |
| `api_get_hwid_262k` | `262144` | 1.198.592 | 9.376 | 923.607 | 1.224 | 252.928 | 9 / 144 | entfernt | 0 / 0 |
| `api_none_332k` | `332288` | 2.067.456 | 9.376 | 1.644.914 | 200 | 401.408 | 10 / 15 | entfernt | 0 / 0 |
| `api_is_prot_332k` | `332288` | 2.067.456 | 9.376 | 1.645.023 | 200 | 401.408 | 10 / 15 | entfernt | 0 / 0 |
| `api_is_dbg_false_332k` | `332288` | 2.066.432 | 9.376 | 1.644.366 | 200 | 400.896 | 10 / 15 | entfernt | 0 / 0 |
| `api_is_dbg_true_332k` | `332288` | 2.071.040 | 9.376 | 1.646.635 | 200 | 402.944 | 10 / 15 | entfernt | 0 / 0 |
| `api_is_vm_332k` | `332288` | 2.065.920 | 9.376 | 1.643.923 | 200 | 400.896 | 10 / 15 | entfernt | 0 / 0 |
| `api_is_crc_332k` | `332288` | 2.069.504 | 9.376 | 1.645.665 | 200 | 402.432 | 10 / 15 | entfernt | 0 / 0 |
| `api_get_hwid_332k` | `332288` | 2.066.432 | 9.376 | 1.644.205 | 200 | 400.896 | 10 / 15 | entfernt | 0 / 0 |

**Befund:** Sämtliche 6 SDK-Util-APIs werden von `vmprotect_con` fehler- und warnungsfrei verarbeitet und vollständig aus `VMProtectSDK64.dll` entfernt (keine neuen Import-DLLs; `9/144` bei `262144`, `10/15` bei `332288`). In beiden Profilen liegen alle Größen und `.vmp0`-Werte innerhalb einer engen Spanne von `~5–7 KB` (bei `262144`: `1.198.592 – 1.205.248 B` vs. `api_none` `1.200.640 – 1.205.760 B`; bei `332288`: `2.065.920 – 2.071.040 B` vs. `api_none` `2.067.456 B`). Es gibt also **keinen** großen Zusatz-Overhead pro einzelner SDK-Util-API (die Runtime-Unterstützung liegt bereits im geschützten `.vmp0`/`.vmp2`-Rahmen).

---

## 3. `LockByKey`-Marker (`VMProtectBeginVirtualizationLockByKey` & `VMProtectBeginUltraLockByKey`)

Ungeschützte Eingaben:
- `lock_virt.dll`: `137.821 B`, `.idata` Virtual `2.172 B` (+8 B ggü. `sdk.dll`), Importe `VMProtectBeginVirtualizationLockByKey`, `VMProtectEnd`.
- `lock_ultra.dll`: `137.803 B`, `.idata` Virtual `2.164 B`, Importe `VMProtectBeginUltraLockByKey`, `VMProtectEnd`.

| Lauf | Marker | Maske | `<LicenseManager>` | `rc` | Ausgabe | Lua-Erkennung (`type` / `lock` / `licenses`) | Exakte Fehlermeldung |
|---|---|---:|---|---:|---|---|---|
| `lock_virt_262k` | `VirtualizationLockByKey` | `262144` | keiner | **1** | keine | `[V] 180001E40`, `type=0`, `lock=true`, `licenses=0` | `[Fehler] Lizenzierungsparameter werden nicht initialisiert` |
| `lock_virt_332k_nolic` | `VirtualizationLockByKey` | `332288` | keiner | **1** | keine | `[V] 180001E40`, `type=0`, `lock=true`, `licenses=0` | identisch |
| `lock_ultra_262k` | `UltraLockByKey` | `262144` | keiner | **1** | keine | `[U] 180001E40`, `type=2`, `lock=true`, `licenses=0` | identisch |
| `lock_ultra_332k_nolic` | `UltraLockByKey` | `332288` | keiner | **1** | keine | `[U] 180001E40`, `type=2`, `lock=true`, `licenses=0` | identisch |
| `lock_virt_empty_lm` | `VirtualizationLockByKey` | `332288` | `<LicenseManager/>` | **1** | keine | `[V] 180001E40`, `type=0`, `lock=true`, `licenses=0` | identisch |
| `lock_virt_dummy_lm` | `VirtualizationLockByKey` | `332288` | Dummy-Eintrag (ohne `Modulus`/`PrivateExp`) | **1** | keine | `[V] 180001E40`, `type=0`, `lock=true`, `licenses=0` | identisch |
| `lock_ultra_dummy_lm` | `UltraLockByKey` | `332288` | Dummy-Eintrag (ohne `Modulus`/`PrivateExp`) | **1** | keine | `[U] 180001E40`, `type=2`, `lock=true`, `licenses=0` | identisch |

**Befund:** `vmprotect_con` v3.12.0 Demo **erkennt beide `LockByKey`-Marker korrekt** (`[V]`/`type=0` bzw. `[U]`/`type=2`, jeweils `lock=true`). Ohne vollständig initialisierte Lizenzierungsparameter (z. B. RSA-`Modulus`/`PrivateExp`) bricht die Kompilierung jedoch in allen 7 Fällen sauber mit `rc=1` und `[Fehler] Lizenzierungsparameter werden nicht initialisiert` ab (es entsteht keine Ausgabedatei). *(Eine Einbindung echter/fremder RSA-Schlüssel wurde bewusst unterlassen.)*

---

## 4. XML `<DLLBox>` / Eingebettete Dateien (4-KB-Dummy & 32-B-Kontrolle)

### 4.1 Funktionierende XML-Syntax vs. Fehlschläge

| Methode / Test | Ergebnis (`core:files():count()`) | Beobachtung |
|---|---|---|
| `<DLLBox><Folders/><File Name="…" FileName="…" Action="0"/></DLLBox>` | `0` *(ignoriert!)* | `<File>`-Tag wird nicht geladen (`rc=0`, keine `Lade`-Meldung) |
| `<DLLBox><Folders/><Files><File …/></Files></DLLBox>` | `0` *(ignoriert!)* | `<Files>`-Wrapper wird ebenfalls nicht geladen |
| Lua `vmprotect.core():files():add(...)` | `0` *(Fehler im `pcall`)* | `attempt to call a nil value (method 'add')` |
| **`<DLLBox><Folders/><DLL Name="dummy_4k.txt" FileName="…" Action="0"/></DLLBox>`** | **`1`** (`action=0`) | **Korrekte Syntax!** Log: `[Informationen] Lade dummy_4k.txt` |
| **`<DLLBox><DLL Name="dummy_4k.txt" FileName="…" Options="1" Action="0"/></DLLBox>`** | **`1`** (`action=1`) | Auch ohne `<Folders/>` akzeptiert; XML-Attribut **`Options="1"`** überschreibt `action` auf `1` |

*(Hinweis: Es traten in keinem `<DLLBox>`-Lauf Demo-Warnungen auf.)*

### 4.2 Größen-, `.pdata`- und Klartext-Wirkung (`<DLL>`-Tag)

| Lauf | Datei | Maske (`Pack`) | Gesamt (B) | `.vmp0` Raw / Virtual | `.vmp1` Raw / Virtual | `.vmp2` Raw / Virtual | `.pdata` | `VMP_DLLBOX_MARKER_987654` | `dummy_4k.txt` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `api_none_262k` / `_r2` *(Ref. ohne DLLBox)* | — | `262144` (0) | `1.200.640 – 1.205.760` | `925.184..927.744 / 925.030..927.291` | 1.536 / 1.224 | `253.440..256.000 / 253.092..255.796` | 1.046 | — | — |
| `db_262k_32b` | `32 B` | `262144` (0) | **1.273.344** *(+70 KB)* | 998.912 / **998.890** *(+73 KB)* | 1.536 / 1.224 | 252.416 / 252.104 | **1.118** *(+72)* | **0** | *(n/a)* |
| `db_262k_4k` | `4.096 B` | `262144` (0) | **1.281.024** *(+78 KB)* | 1.005.056 / **1.004.647** *(+78 KB)* | 1.536 / 1.224 | 253.952 / 253.576 | **1.118** *(+72)* | **0** | **0** |
| `api_none_332k` *(Ref. ohne DLLBox)* | — | `332288` (0) | 2.067.456 | 1.645.056 / 1.644.914 | 512 / 200 | 401.408 / 401.252 | 1.046 | — | — |
| `dll_tag` (`Action="0"`) | `4.096 B` | `332288` (0) | **2.179.072** *(+112 KB)* | 1.757.184 / **1.756.884** *(+112 KB)* | 512 / 200 | 400.896 / 400.696 | **1.118** *(+72)* | **0** | **0** |
| `dll_tag_no_folders` (`Options="1"`) | `4.096 B` | `332288` (0) | **2.179.584** *(+112 KB)* | 1.756.672 / **1.756.551** *(+112 KB)* | 512 / 200 | 401.920 / 401.544 | **1.118** *(+72)* | **0** | **0** |
| `db_332k_p0_4k` (`Action="0"`) | `4.096 B` | `332288` (0) | **2.183.168** *(+116 KB)* | 1.758.720 / **1.758.463** *(+114 KB)* | 512 / 200 | 403.456 / 403.032 | **1.118** *(+72)* | **0** | **0** |
| `db_332k_p1_4k` (`Action="0"`) | `4.096 B` | `332544` (1) | **1.175.040** | 0 / **1.756.616** *(+113 KB vs. `def_r2`)* | 512 / 208 | 1.172.480 / 1.172.120 | **1.118** *(+72)* | **0** | **0** |

**Schlüsselbefunde zu `<DLLBox>`:**
1. **Fixer VFS-/Loader-Overhead in `.vmp0`:** Bereits eine **32-Byte**-Datei vergrößert `.vmp0` bei `262144` um **`+72,7 KB`** (ggü. Mittelwert `api_none_262k`) und fügt in **allen 6** erfolgreichen `<DLLBox>`-Läufen exakt **`+72` `.pdata`-Einträge** (`1.046 → 1.118`) hinzu. Mit `MemoryProtection=1` (`332288` / `332544`) wächst der `.vmp0`-Overhead auf **`+112 bis +114 KB`** (gleiches `MemProt`-Muster wie bei `CheckDebugger`!).
2. **Nutzdaten-Zuwachs:** Die zusätzlichen `4.064 B` (`4.096 − 32 B`) erhöhen `.vmp0` Virtual bei `262144` um **`+5.757 B`** (`998.890 → 1.004.647 B`), während `.vmp2` nahezu unverändert bleibt.
3. **Klartextschutz auch bei `Pack=0`:** Weder der Marker-String `VMP_DLLBOX_MARKER_987654` noch der Dateiname `dummy_4k.txt` sind in **irgendeiner** der erzeugten `Pack=0`- oder `Pack=1`-DLLs im Klartext auffindbar (`0 / 0`).
