# Welle 6: Statisches Code- & Edge-Case-Audit (`sys_ops.*`, `vmp_markers.h`, `Makefile`, `protect.sh`, `analyze_artifact.py`)

**Art der Prüfung:** Rein statisches Review + Edge-Case-Tests an synthetischen Temp-Fixtures in `analysis/_work_w6_markers/` (vor Abschluss gelöscht). **Keine** Quellcode-/Skriptänderungen in dieser Welle, **keine Laufzeittests** (kein `make test`, keine Ausführung von `.so`/`.dll`), **kein VMProtect-Disassembly**. Alle bestehenden Projektdateien, `dist/`, `dist_win/` und Berichte `01`–`14` blieben unverändert.

**Prioritäten:**
- **P1** = sicherheitsrelevanter Bug / mögliches UB oder falscher Datenverlust
- **P2** = funktionaler Edge-Case-Bug oder irreführendes Verhalten
- **P3** = Robustheit, Lesbarkeit, Portabilität oder fehlende Zusatzinformation

---

## 1. `sys_ops.c`, `sys_ops.h` und `vmp_markers.h`

| ID | Prio | Datei:Zeile | Befund | Empfohlener Fix (Welle 7) |
|---|---|---|---|---|
| C-01 | **P1** | [sys_ops.c:89-96](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c#L89-L96), [sys_ops.c:188](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c#L188), [sys_ops.c:197](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c#L197) | **`RegQueryValueExA` ohne garantierte Null-Terminierung auf uninitialisiertem Stack:** `build[64]` und `cpu_name[256]` sind nicht null-initialisiert. `read_reg_string_a()` setzt nach `RegQueryValueExA` nur `out[cap - 1] = '\0'`, nicht `out[size] = '\0'`! Liefert die Registry einen `REG_SZ`/`REG_EXPAND_SZ`-Wert ohne abschließendes `\0` mit `size < cap - 1`, liest `trim_newline(out)` (`strlen`) uninitialisierten Stack-Speicher (**UB / Information Leak**). Zudem erfolgt der Check `cap == 0` erst *nach* `RegOpenKeyExA`/`RegQueryValueExA`. | `if (cap == 0) return 0;` an den Funktionsanfang; nach `ERROR_SUCCESS` gezielt `out[size < cap ? size : cap - 1] = '\0';` schreiben (oder `build`/`cpu_name` mit `{0}` initialisieren). |
| C-02 | **P2** | [sys_ops.c:24-25](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c#L24-L25) | **Thread-Safety:** `g_cached_hwid_hash` und `g_cached_hwid_raw[128]` sind ungeschützte globale Variablen (Write in `fn01`, Read in `fn10`) — Data Race bei parallelen DLL-Aufrufen. | Für Demo dokumentieren oder `_Atomic`/`CRITICAL_SECTION`/`pthread_mutex_t` nutzen. |
| C-03 | **P2** | [vmp_markers.h:33](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/vmp_markers.h#L33) | **Stiller Fallback bei symbolischem `-DVMP_MARKER_STYLE=generic`:** Im C-Präprozessor evaluiert ein undefinierter Bezeichner (`generic` statt `1`) in `#if (VMP_MARKER_STYLE) == 0` zu **`0`**. Ein direkter Compileraufruf `-DVMP_MARKER_STYLE=generic` fällt daher lautlos auf `explicit` (`0`) zurück, statt `#error` auszulösen. | Dokumentieren (`0`/`1`/`2` bzw. `VMP_MARKER_STYLE_GENERIC`) oder `#if defined(VMP_MARKER_STYLE)` mit expliziter Prüfung per Token-Trick / `Makefile` als einziger Einstieg. |
| C-04 | **P3** | [sys_ops.c:140-144](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c#L140-L144), [sys_ops.c:294-298](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c#L294-L298) | **Fehlender `cap == 0`-Guard in `read_host_pair_internal`:** Sowohl Windows- als auch POSIX-Variante rechnen `host_cap - 1` ohne Prüfung auf `0` (Underflow zu `SIZE_MAX`). Interne Aufrufer (`fn08`) übergeben fest `64`/`96`/`96`, daher aktuell ungefährlich. | Defensive Guards (`if (host_cap == 0 \|\| os_cap == 0 \|\| arch_cap == 0) return;`). |
| C-05 | **P3** | [sys_ops.c:321-326](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c#L321-L326) | `struct statvfs st;` ist in der POSIX-Funktion `read_sys_resources_internal` nicht per `memset` genullt (anders als Z. 280). | `memset(&st, 0, sizeof(st));` ergänzen. |
| C-06 | **P3** | [vmp_markers.h:16](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/vmp_markers.h#L16) | `#include <stdbool.h>` erfolgt ungeschützt vor `__cplusplus` (falls ein C++-Consumer `vmp_markers.h` innerhalb eines `extern "C"`-Blocks einbindet). | `#ifndef __cplusplus` um `#include <stdbool.h>` setzen (oder außerhalb von `extern "C"` inkludieren). |
| C-07 | **P3** | [vmp_markers.h:63-70](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/vmp_markers.h#L63-L70) | Bei `VMP_MARKER_STYLE=function` stehen `VMP_BEGIN_*` in `fn02`/`03`/`05`/`07`/`08`/`10` hinter dem `NULL`-Guard (funktionierte im Test auf `fn07` dennoch), sind aber semantisch als Funktionskopf-Marker gedacht. | Optional `VMP_FUNC_BEGIN` direkt nach `{` einführen (oder im Kommentar festhalten). |
| C-08 | **P3** | [sys_ops.c:28-35](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c#L28-L35) | `DisableThreadLibraryCalls(hinstDLL)`-Rückgabewert wird ignoriert (unproblematisch; bei statischem TLS könnte der Aufruf fehlschlagen, `DllMain` gibt trotzdem `TRUE` zurück). | Optional `(void)DisableThreadLibraryCalls(hinstDLL);` als bewussten Ignore markieren. |

**Geprüft & unauffällig:**
- `sys_ops.h` ([sys_ops.h:1-59](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.h#L1-L59)): Include-Guards, `#ifdef __cplusplus extern "C" { ... } #endif`, `EXPORT_API` und `NOINLINE` sauber gesetzt.
- `fn08` ([sys_ops.c:531-566](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c#L531-L566)): `if (!out_buf || out_cap < 4) return;` verhindert Underflow von `(out_cap - 1) / 2`; maximal geschriebene Bytes `16*2+1 = 33` (bzw. `max_bytes*2+1 <= out_cap`).
- `fn01`–`fn10` Arithmetik: durchgehend unsigned (`uint32_t`/`uint64_t`/`uint8_t`), Schichten (`r &= 63U`/`7U`) vermeiden UB-Shifts; `fn10` clampt `extra_rounds` auf `1..64`.
- `read_first_block_sectors` ([sys_ops.c:241-276](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c#L241-L276)): prüft `snprintf`-Truncation (`written < 0 || (size_t)written >= sizeof(path)`) und schließt alle `FILE *` und `DIR *`.

---

## 2. `protect.sh` und `Makefile`

| ID | Prio | Datei:Zeile | Befund | Empfohlener Fix (Welle 7) |
|---|---|---|---|---|
| S-01 | **P2** | [protect.sh:217-222](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh#L217-L222) | **`VMP_PROCEDURES`-Trennung bei Kommas:** `IFS=',' read -r -a _manual_procs` zerreißt Bezeichner, die selbst ein Komma enthalten (z. B. C++-Templatesignaturen `foo<int,int>`). | Alternatives Trennzeichen (z. B. `;` oder Newline) oder Escaping unterstützen. |
| S-02 | **P3** | [protect.sh:181-183](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh#L181-L183) | `xml_escape()` entfernt/escaped keine CR/LF-Steuerzeichen in XML-Attributwerten und escaped kein `'` (letzteres ok, da alle Attribute `"..."` verwenden; `$(xml_escape ...)` schneidet nur abschließende Newlines ab). | Optional `\r` entfernen / `&#10;` escapen und `&apos;` ergänzen. |
| S-03 | **P3** | [protect.sh:371-373](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh#L371-L373) | `EP="$(x86_64-w64-mingw32-objdump -p ... \| awk ...)"` hat unter `set -euo pipefail` kein `\|\| true` — schlägt `objdump -p` fehl, endet `protect.sh` mit Fehlercode *nach* bereits erfolgreichem Schutzlauf. | `\|\| true` analog zu Z. 372 anhängen. |
| S-04 | **P3** | [protect.sh:254](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh#L254) | Discovery-Sentinel-Prüfung `[[ "$DISC_LOG" != *"__VMP_DISCOVERY_DONE__"* ]]` könnte durch einen Marker mit diesem exakten Namen im Binary vorgetäuscht werden. | Zufalls-Token pro Lauf (z. B. `mktemp`/PID) oder exaktes Zeilen-Matching auf `[Fehler]`. |
| S-05 | **P3** | [protect.sh:231](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh#L231) | Discovery-`.vmp` übernimmt das volle `$OPTIONS_MASK` (inkl. `Pack=1`, `MemProt=1`). Aktuell folgenlos, da vor `Kompiliere...` abgebrochen wird; `Options="0"` wäre minimal sauberer. | `Options="0"` in `DISC_VMP` verwenden. |
| M-01 | **P3** | [Makefile:53-76](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/Makefile#L53-L76) | **Unquotierte Pfade:** `$(VMP_INC)`, `$(VMP_LINUX_LIB)` und `$(VMP_WIN_MINGW_LIB)` sind in den Rezepten nicht in Anführungszeichen gesetzt — bricht, falls `HOME` oder `VMP_DIR` Leerzeichen enthält. | `-I"$(VMP_INC)"`, `-L"$(VMP_LINUX_LIB)"`, `"$(VMP_WIN_MINGW_LIB)/VMProtectSDK64.a"` quoten. |
| M-02 | **P3** | [Makefile:51-76](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/Makefile#L51-L76) | Fehlende explizite Abhängigkeit auf `$(VMP_INC)/VMProtectSDK.h` und die SDK-Bibliotheken (durch `.PHONY` in Z. 39 aber kein Stale-Build-Risiko). | Optional als Order-Only/Prerequisite ergänzen. |

**Geprüft & unauffällig:**
- `protect.sh` `cleanup_temp()` ([protect.sh:185-194](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh#L185-L194)): `DISC_TMP_DIR` wird sowohl regulär (Z. 266) als auch per `EXIT`-Trap sauber entfernt; `VMP_PROJECT_FILE`/`VMS_SCRIPT_FILE` sind vor `trap` initialisiert (Z. 143–144).
- Lua-Interpolation in `.vms` ([protect.sh:305-310](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh#L305-L310)): `$COMPILATION_MODE` und `$MODE_NUM` sind per Allowlist in Z. 116–125 validiert (keine Injection möglich).
- `Makefile` Parallel-Sicherheit (`make -j all-libs`): alle 6 Targets schreiben getrennte Ausgabedateien (`.so`/`.dll`) ohne Kollision; `test` deklariert `so so-sdk so-sdk-all` sauber als Abhängigkeiten.
- `protect.sh` Quoting für Leerzeichen in `INPUT_FILE`/`OUTPUT_DIR`: `CMD=(...)`, `realpath`, `stat`, `sha256sum`, `mkdir` durchgehend sauber gequotet.

---

## 3. `analyze_artifact.py` — Code-Audit & Edge-Case-Fixture-Tests

### 3.1 Getestete synthetische Temp-Fixtures (`_work_w6_markers/`)

| Fixture | Format / Aufbau | `rc` / `stderr` | Beobachtung |
|---|---|---|---|
| `test_exe.exe` | PE32+ `.exe` (mit `main()` → `fn01..fn10`) | `0` / leer | `182.910 B`, `EP=0x1440(.text)`, `cs_ok=True`, `syms=2111`, `dllch=0x160`, `10/10`, `11/59` Importe — **OK** |
| `test_exe_reloc_stripped.exe` | obige `.exe` geschützt mit `StripFixups=1` (`365056`) | `0` / leer | `1.825.792 B`, `EP=0x18c450(.vmp2)`, `cs_ok=True`, `syms=0`, `dllch=0x120`, `.reloc` fehlt — aber **`RELOCS_STRIPPED` wird nicht ausgewiesen** (s. A-03) |
| `test_rsrc.dll` | PE32+ `.dll` mit `.rsrc` (`STRING` + `RCDATA` via `windres`) | `0` / leer | `137.821 B`, `Resource DD=256 B (.rsrc)` erkannt, `cs_ok=True`, `10/10` — **OK** |
| `test_noname.dll` | PE32+ `.dll` mit `.def` `@1..@10 NONAME` | `0` / leer | `137.803 B`, `Export DD=360 B (.edata)`, aber **`exp_tot=0`, `fn=0/10`** (s. A-02) |
| `test_noname_p1.dll` | `test_noname.dll` geschützt (`Pack=1`, `332544`) | `0` / leer | `1.208.320 B`, `Export DD=97 B (.vmp2)`, **`exp_tot=0`, `fn=0/10`**, `18/18` Strings entfernt (s. A-02) |
| `test_strip.dll` | `vmp_c_demo_sdk.dll` nach `strip -s` | `0` / leer | `19.470 B`, `syms=0`, `cs_ok=True`, `10/10`, `9/41` — **OK** |
| `test_so_p0.so` | `libvmp_c_demo_sdk.so` geschützt (`Pack=0`, `332288`) | `0` / leer | `1.774.480 B`, `EP=0x1a66b5(LOAD[5])`, `8` `LOAD`, `5/116/130` — **`DT_TEXTREL`/`DT_RELACOUNT` fehlen in `dynamic`** (s. A-06) |
| `dup.dll` (`VMCodeSectionName=".customv"`) | `test_strip.dll` mit 3× `.customv`-Section | `0` / leer | JSON listet alle 3 `.customv`-Sections; **`--compare` verschluckt 2 davon!** (s. A-01) |

### 3.2 Gefundene Bugs und Grenzen in `analyze_artifact.py`

| ID | Prio | Datei:Zeile | Befund | Empfohlener Fix (Welle 7) |
|---|---|---|---|---|
| A-01 | **P2** | [analyze_artifact.py:620-622](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analyze_artifact.py#L620-L622) | **Reproduziert — Datenverlust bei doppelten Section-Namen in `--compare`:** `b_secs = {s["name"]: s ...}` / `a_secs = ...` kollabiert identische Namen (z. B. 3× `.customv` oder 3× `""` bei `VMCodeSectionName=.customv` / `""`). Im Test mit `dup.dll` fehlten `.customv[0]` (`1.648.640 B`) und `.customv[1]` (`512 B`) komplett — nur `.customv[2]` (`404.992 B`) erschien! | Bei Duplikaten eindeutige Vergleichsschlüssel vergeben (z. B. `name#idx` oder Paarung nach Index/RVA) und alle Einträge anzeigen. |
| A-02 | **P2** | [analyze_artifact.py:297-309](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analyze_artifact.py#L297-L309) | **Reproduziert — Ordinal-Only-Exports (`NONAME`) unsichtbar:** `parse_pe32plus()` iteriert nur über `n_names`. Bei `test_noname.dll` / `test_noname_p1.dll` (`n_funcs=10, n_names=0`) liefert das Tool `exports={}` und `0/10` ohne Hinweis auf die 10 Ordinal-Exporte. | `export_num_funcs`, `export_num_names`, `export_base` ausgeben und Ordinal-Only-Einträge (z. B. `ord#1..ord#10`) separat erfassen. |
| A-03 | **P2** | [analyze_artifact.py:211](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analyze_artifact.py#L211), [analyze_artifact.py:339-362](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analyze_artifact.py#L339-L362) | **`COFF Characteristics` verworfen & `DllCharacteristics` nicht dekodiert:** `coff_chars` wird in Z. 211 gelesen, aber nicht gespeichert — so ist `RELOCS_STRIPPED` (`0x0001`) auf `test_exe_reloc_stripped.exe` im Tool nicht erkennbar; ebenso fehlt eine lesbare Dekodierung von `dll_characteristics` (`DYNAMIC_BASE`/`ASLR`, `HIGH_ENTROPY_VA`, `NX_COMPAT`). | `coff_characteristics` (+ Flags wie `RELOCS_STRIPPED`, `DLL`) und `dll_characteristics_flags` ins JSON und die Markdown-Tabelle aufnehmen. |
| A-04 | **P3** | [analyze_artifact.py:256](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analyze_artifact.py#L256) | **Stiller Fallback bei abgeschnittener Section:** Wenn `rptr + rsize > len(data)`, wird `blob = b""` (`entropy=0.0000`) ohne Warnhinweis verwendet. | `truncated: True`-Flag setzen oder `min(len(data), rptr + rsize)` + Hinweis ausgeben. |
| A-05 | **P3** | [analyze_artifact.py:375-383](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analyze_artifact.py#L375-L383) | **Fehlende `e_phentsize`-Untergrenze (ELF):** Z. 375 prüft `e_phoff + e_phnum * e_phentsize > len(data)`, aber nicht `e_phentsize < 56` vor `struct.unpack_from("<IIQQQQQQ", data, po)` — kaputtes ELF kann `struct.error` statt `ArtifactError` werfen. | `if e_phentsize < 56: raise ArtifactError(...)` ergänzen (ebenso optional `shoff`/`shentsize`-Check). |
| A-06 | **P3** | [analyze_artifact.py:77-104](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analyze_artifact.py#L77-L104) | **Fehlende `.dynamic`-Tags `DT_TEXTREL` und `DT_RELACOUNT`:** In `test_so_p0.so` fehlen `DT_TEXTREL` (`0x16`) und `DT_RELACOUNT` (`0x6FFFFFF9`) in `dynamic` (beide in Bericht `11` als wesentliche `Pack=0`-Merkmale identifiziert). | `22: "DT_TEXTREL"`, `0x6FFFFFF9: "DT_RELACOUNT"` in `DT_NAMES` ergänzen. |
| A-07 | **P3** | [analyze_artifact.py:663-664](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analyze_artifact.py#L663-L664) | Kosmetik in `build_compare()`: Gibt `None` statt `ausserhalb` aus, falls `entry_location is None`. | `before['entry_location'] or 'ausserhalb'` verwenden. |

---

## 4. Priorisiertes Patch-Backlog für Welle 7

1. **P1 (`C-01`):** `sys_ops.c` `read_reg_string_a()` — `cap == 0`-Guard vor Registry-Aufruf und exaktes `out[size < cap ? size : cap - 1] = '\0'`.
2. **P2 (`A-01`):** `analyze_artifact.py` `build_compare()` — eindeutige Schlüssel für doppelte/leere PE-Section-Namen.
3. **P2 (`A-02`):** `analyze_artifact.py` `parse_pe32plus()` — Ordinal-Only-Exports (`NONAME`) und `NumFuncs`/`NumNames` ausweisen.
4. **P2 (`A-03`):** `analyze_artifact.py` — `coff_characteristics` (`RELOCS_STRIPPED`, `DLL`) und `dll_characteristics`-Flags dekodieren.
5. **P2 (`C-03`):** `vmp_markers.h` — Fehlerabsicherung / Doku gegen symbolisches `-DVMP_MARKER_STYLE=generic`.
6. **P2 (`S-01`):** `protect.sh` — robustes `VMP_PROCEDURES`-Trennzeichen (für Namen mit Kommas) und `|| true` in Z. 373 (`S-03`).
7. **P3 (`A-04`..`A-07`, `C-04`..`C-08`, `M-01`..`M-02`, `S-02`/`S-04`/`S-05`):** Optionale Härtung/Kosmetik (`DT_TEXTREL`/`DT_RELACOUNT`, `e_phentsize < 56`, `Makefile`-Quoting, `memset` in POSIX `read_sys_resources_internal`, `read_host_pair_internal`-Guards).
