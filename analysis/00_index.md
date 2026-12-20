# Master-Index der statischen VMProtect-Analyse (`vmp_c_demo`)

Alle Untersuchungen wurden **rein statisch** auf unseren eigenen Binaries (`vmp_c_demo*.dll`, `libvmp_c_demo*.so`, `dist/`, `dist_win/` sowie temporären Builds) mit `VMProtect Ultimate v 3.12.0 (build 2903)` (`Demo Version`) durchgeführt — **ohne Laufzeittests** und **ohne Disassemblierung von VMProtect-eigenen Binaries oder `.vmp*`-Sections**.

## 1. Berichtsübersicht

### Abgeschlossene Berichte (`01`–`20`, `23`)

| Nr. | Bericht | Kernaussage |
|---|---|---|
| 01 | [01_options_diff.md](01_options_diff.md) | 38 PE-Schutzläufe gegen Basis (`262144`) und Default (`332544`): `OPT_PACK`, `OPT_IMPORT_PROTECTION`, `OPT_MEMORY_PROTECTION` und `OPT_CHECK_DEBUGGER` sind eindeutig signifikant; übrige Optionen auf diesem Input ohne klaren Effekt. |
| 02 | [02_vmp_sections_layout.md](02_vmp_sections_layout.md) | PE-Sections (`.vmp0` RX, `.vmp1` RW 512 B, `.vmp2` `0x68000060` RX + `MEM_NOT_PAGED`), DataDirectories, 3× `KERNEL32.dll`-Importe und Vergleich mit Linux-ELF (`8 PT_LOAD`, 4 Section Headers). |
| 03 | [03_markers_and_compiler.md](03_markers_and_compiler.md) | Ungeschützter Code-/Section-Vergleich (`fn01..fn10`, Konstanten, `__IAT_start__`-Alias), `-O0`/`-O1`/`-O2` (`-O0` indirekter `call rax` wird trotzdem erkannt) sowie echte `M`/`V`/`U`-Quellcode-Varianten auf 10 Markern (`+2 / +117 / +196 KB`). |
| 04 | [04_linux_elf_options_diff.md](04_linux_elf_options_diff.md) | 30 Linux-ELF-Schutzläufe auf `libvmp_c_demo_sdk.so`: `OPT_PACK`, `OPT_MEMORY_PROTECTION` und `OPT_CHECK_DEBUGGER` analog zu PE stark; zentraler Unterschied: `OPT_IMPORT_PROTECTION` hat auf ELF **keinen** Effekt. |
| 05 | [05_pe_details_and_entropy_profile.md](05_pe_details_and_entropy_profile.md) | PE-Header-Details (`OSVersion 4.0→5.2`, gültige `CheckSum`, `DllChars 0x0160`), `TLS`, `.pdata`, `.reloc`, vollständige Import-API-Liste, Sliding-Window-Entropieprofile (PE & ELF) und `.eh_frame`→`.eh_fram`-Umbenennung. |
| 06 | [06_generic_markers_and_variants.md](06_generic_markers_and_variants.md) | 51 Läufe zu `VMProtectBegin`, `VMProtectFunction*` (exportiert selbst gestrippt erkannt; `static` scheitert in `-g`/GNU-`.map`/`-s`) und `-O0..-O3/-Os` + Frame-Pointer (`-O3` entrollt CRC32 72-fach). Beweist: Lua `setCompilationType()` lässt `.vmp0` auf V-Größe, erst XML `<Procedures>` schaltet wirklich um. |
| 07 | [07_vm_executors_sections_and_lua_hooks.md](07_vm_executors_sections_and_lua_hooks.md) | 50 direkte `vmprotect_con`-Läufe: `VMExecutorCount=1..10` ohne Skalierungseffekt, `VMCodeSectionName` (≤ 7 Zeichen für `0..2`), `CompressionMode` nachgeordnet hinter `OPT_PACK`, `-wm`/`-bd`/`-we`-Verhalten und funktionierender `OnAfterSaveFile`-Section-Rename-Hook. |
| 08 | [08_pe_strings_bytes_and_compressibility.md](08_pe_strings_bytes_and_compressibility.md) | String-Überleben (`Pack=0` vs. `Pack=1`, 0 UTF-16LE), byteweiser Diff in `fn01..fn10` (`Pack=0`), `zlib-9`/Null-%/Chi²-Profil (`Pack=1`-Plateaus unkomprimierbar, `χ² ≈ 248–260`) und `.pdata`-Abgleich der `.vmp0→.text`-UI-Zeiger. |
| 09 | [09_marker_style_implementation.md](09_marker_style_implementation.md) | Umsetzung von `VMP_STYLE=explicit\|generic\|function` und XML-`<Procedures>` (Discovery-Pass + `VMP_PROCEDURES`) in `vmp_markers.h`, `Makefile` und `protect.sh` inkl. `xml_escape()`-Fix (Bash 5.2+ `patsub_replacement`); belegt `M < V < U` auf PE (`generic`/`function`) und ELF (`generic`). |
| 10 | [10_reproducibility_strings_and_strip.md](10_reproducibility_strings_and_strip.md) | 36 Läufe: 5× `Pack=0`/`Pack=1` mit 5/5 eindeutigen SHA-256 (0 % identische 4-KB-Blöcke in `.vmp2`), XML `string "..."` scheitert an normalen C-Strings während `VMProtectDecryptStringA` sie auch bei `Pack=0` restlos entfernt, Skalierung von `CheckDebugger`/`MemoryProtection` (1 vs. 10 Marker), `strip -s` erhält Marker vollständig. |
| 11 | [11_elf_deep_anatomy_and_hardening.md](11_elf_deep_anatomy_and_hardening.md) | ELF-Tiefenanalyse (`DT_*`, `DT_TEXTREL` nur bei `Pack=0`), Relocations (`DT_RELA`/`DT_JMPREL`), `.dynsym`-Klassifikation (`37→130`, 35 Duplikate bei `UND`), Hardening-Flags (`PT_GNU_STACK`/`PT_GNU_EH_FRAME` erhalten, `PT_GNU_RELRO` weg) und `zlib-9`/Chi² pro `LOAD`-Segment. |
| 12 | [12_artifact_tool_and_compiler_hardening.md](12_artifact_tool_and_compiler_hardening.md) | Neues Stdlib-Analysetool [../analyze_artifact.py](../analyze_artifact.py) (`--json`, `--strings`, `--compare`) sowie Compiler-Hardening-Studie (`-flto`, `-march=x86-64-v2`, `-fstack-protector-strong`, `-fno-asynchronous-unwind-tables`): alle 5 behalten den Marker; `-fstack-protector-strong` zieht `libssp-0.dll` + `crt-utility` hinein. |
| 13 | [13_sdk_apis_lockbykey_and_dllbox.md](13_sdk_apis_lockbykey_and_dllbox.md) | 34 direkte `vmprotect_con`-Läufe: 6 SDK-Util-APIs warnungsfrei & ohne relevanten Zusatz-Overhead entfernt; `LockByKey` wird erkannt, bricht aber ohne Lizenzparameter sauber ab (`rc=1`); `<DLLBox><DLL .../></DLLBox>` funktioniert (32 B = +72,7 KB Fix-Overhead & +72 `.pdata`, Marker-String auch bei `Pack=0` weg). |
| 14 | [14_pe_rsrc_exe_def_and_payloads.md](14_pe_rsrc_exe_def_and_payloads.md) | PE-Sonderfälle: echtes `.rsrc` mit `ResProt=1` entfernt `STRING`+`RCDATA` (`+250 KB` `.vmp0`, `MANIFEST` bleibt Klartext); `OPT_STRIP_FIXUPS=1` wirkt auf `.exe` (`.reloc` weg, `ASLR=False`, −11,6/−12,2 %), nicht auf `.dll`; `.def` `NONAME` eliminiert alle Exportnamen auch unter `Pack=1`; 64-KB-Payload skaliert kompressibel vs. PRNG (+28,3 KB). |
| 15 | [15_linux_elf_feature_parity.md](15_linux_elf_feature_parity.md) | 32 ELF-Paritätsläufe: `strip`, `VMProtectDecryptStringA`, 6 Util-APIs & `-we` identisch zu PE; **`static` `VMProtectFunction*()` funktioniert auf ELF mit `-g` (`.symtab`)**, scheitert erst nach `strip -s`; `<DLLBox>` lädt ohne den 73-KB-PE-Sprung (`4 KB`: `+6,6–12,7 KB`); `OnAfterSaveFile` + `seg:setName()` scheitert auf ELF (`PT_LOAD`, `nil`). |
| 16 | [16_pe_indicators_overlay_and_cpp.md](16_pe_indicators_overlay_and_cpp.md) | Struktur-Indikatoren-Matrix (`Pack=0` vs. `Pack=1`, `hi4K` `0,0–0,6 % → 62–68 %`), exaktes MinGW-COFF-Overlay (`31.293–32.753 B`; `strip -s` lässt 14 B `.eh_frame`-Rest) und C++17 `try/catch` (SEH in `.pdata`/`.xdata`, VMProtect addiert exakt `972 + 25 = 997` `.pdata`, statisches `libstdc++` unter `Pack=1` 43 % kleiner als Original). |
| 17 | [17_code_and_tool_audit.md](17_code_and_tool_audit.md) | Statisches Audit von `sys_ops.*`, `vmp_markers.h`, `Makefile`, `protect.sh` und `analyze_artifact.py` inkl. synthetischer Fixtures (`NONAME`, `StripFixups`, doppelte/leere Sections, `.rsrc`, `strip -s`) → P1/P2/P3-Backlog (`C-01..C-08`, `S-01..S-05`, `M-01..M-02`, `A-01..A-07`). |
| 18 | [18_audit_fixes_c_and_scripts.md](18_audit_fixes_c_and_scripts.md) | Welle-7-Fixes in `sys_ops.c` (`C-01` `read_reg_string_a`-Terminierung + `{0}`, `C-02`/`C-04`/`C-05`/`C-08`), `vmp_markers.h` (`C-03` Token-Pasting-`#error`, `C-06` `__cplusplus`, `C-07`), `Makefile` (`M-01` Quoting; `M-02` zurückgestellt wg. `.PHONY`/Leerzeichen) und `protect.sh` (`S-01` `VMP_PROCEDURES_SEP`, `S-02` `xml_escape`, `S-03` `\|\| true`, `S-04` Zufalls-Sentinel, `S-05` Discovery `Options="0"`). |
| 19 | [19_analyze_artifact_fixes.md](19_analyze_artifact_fixes.md) | Welle-7-Fixes `A-01..A-07` in [../analyze_artifact.py](../analyze_artifact.py) (`_keyed_sections`, `NONAME`/Ordinal-Exports, `COFF`-/`DllCharacteristics`-Flags, `[TRUNC]`, ELF-Header-Guards, `DT_TEXTREL`/`DT_RELACOUNT`, `ausserhalb`) + Ausbau von [../test_analyze.py](../test_analyze.py) auf **13/13** Regressionstests. |
| 20 | [20_lua_api_and_multifile_dllbox.md](20_lua_api_and_multifile_dllbox.md) | 29 Läufe: `outArch` spiegelt geschützte Struktur erst in `OnAfterSaveFile` (`OnAfterCompilation` → `nil`); **`core:setVMSectionName()` ist ein stiller Lua-No-Op** (erst XML `VMCodeSectionName` wirkt); Multi-File-`<DLLBox>` (`0/1/3/5` Dateien) zeigt einmaligen Fix-Overhead (+74–76 / +109–114 KB, `.pdata +72`) und ab `n=1` lineare Skalierung (~4,5–4,9 KB / 4 KB-Datei); XML **`Options="1"`** (nicht `Action="1"`) setzt Lua `action=1`. |
| 23 | [23_protect_sh_test_suite.md](23_protect_sh_test_suite.md) | Welle-8-Unit-Test-Suite [../test_protect.py](../test_protect.py) (Fake-`vmprotect_con`-Stub ohne echte Binaries): Validierung, `OPT_*`-Bitmasken, `xml_escape()` + Leerzeichenpfade, `VMP_PROCEDURES_SEP`, `keep`/`KEEP_CONFIG_FILES=0`, Discovery-Deduplizierung + Spoof-Schutz (`DISC_SENTINEL`), `objdump`-Fehlerfall sowie Link-Check auf `README.md` und `00_index.md`. |

### Weiterführendes Labor (`re_lab/`)

Die ursprünglich geplanten Berichte `21_xml_and_lua_contract_matrix.md` und `22_pdata_unwind_and_tls_metadata.md` wurden durch den Richtungswechsel auf legale Windows-PE64-RE-, Emulations-, Tracing-, Lifting- und Deobfuskations-Grundlagen abgelöst — siehe [../re_lab/README.md](../re_lab/README.md).

---

## 2. Konsolidierte Wirksamkeitsmatrix: PE vs. ELF (`01`, `04`, `07`, `13`–`15`, `20`)

| Option / Parameter | Bit / Typ | Windows PE (`.dll`) | Linux ELF (`.so`) |
|---|---|---|---|
| `OPT_PACK` | `256` | **Massiv** (−554 KB / +922 KB invers; Raw=0 für Original/`.vmp0`, `.reloc` 668→36 B) | **Massiv** (−455 KB / +807 KB; `LOAD[1..4]` FileSiz=0, `LOAD[0]` 3176→904 B) |
| `OPT_IMPORT_PROTECTION` | `512` | **Stark** (`.vmp0` +14 KB, `.vmp1` 1536→512 B, Importe `9/144 ↔ 10/15`) | **Kein Effekt** (`DT_NEEDED=5`, `.dynsym=130`, `PLTRELSZ=1968`, 0 KB) |
| `OPT_MEMORY_PROTECTION` | `4096` | **Massiv** (+851 KB ungepackt / −481 KB gepackt; H ~5,8→6,47) | **Massiv** (+831 KB / −459 KB; `LOAD[6]` 848→4436 B) |
| `OPT_CHECK_DEBUGGER` | `1024` | **Stark** (+152–163 KB ungepackt, +379 KB `.vmp0` V gepackt) | **Stark** (+193 KB ungepackt / +398 KB `LOAD[4]` MemSiz gepackt) |
| `OPT_RESOURCE_PROTECTION` | `65536` | **Stark bei echtem `.rsrc`** (`14`): entfernt `STRING`+`RCDATA` (`+250 KB` `.vmp0`, nur `MANIFEST` bleibt); ohne `.rsrc` wirkungslos (`01`) | Kein Effekt (kein `.rsrc`-Konzept) |
| `OPT_CHECK_KERNEL_DEBUGGER` | `131072` | Nur Rauschen (auch kombiniert mit `CheckDebugger=1`) | Nur Rauschen |
| `OPT_CHECK_VIRTUAL_MACHINE` | `2048` | Nur Rauschen (kein positiver Overhead) | Nur Rauschen |
| `OPT_STRIP_DEBUG_INFO` | `262144` | Kein Effekt (9 `.debug_*` + COFF-Symtab auch bei `0` entfernt) | Kein Effekt (8 `.debug_*` + `.symtab`/`.strtab` immer weg) |
| `OPT_STRIP_FIXUPS` | `32768` | **Auf `.dll` ignoriert**, **auf `.exe` stark** (`14`): `.reloc` entfernt, `COFF 0x0027`, `ASLR=False`, −11,6 %/−12,2 % | Kein Effekt |
| `VM_EXECUTOR_COUNT` | XML | Kein Skalierungseffekt (`1/2/4/10` auf 10 Markern, `07`) | Kein Effekt (`1 vs 2` auf 1 Marker) |
| `VM_SECTION_NAME` | XML / Lua | **XML wirksam** (≤ 7 Zeichen für `0..2`, `""` → `0x00*8`, `07`); **Lua `setVMSectionName()` = No-Op** (`20`) | **Kein Effekt** (`.testvmp` taucht nicht auf; immer 4 Sections) |
| `CompressionMode` | XML | Nachgeordnet: allein `OPT_PACK` schaltet Kompression (`07`) | *(nicht separat variiert)* |
| SDK-Util-APIs | SDK | 6 Util-APIs warnungsfrei entfernt (~0 Overhead, `13`) | 6 Util-APIs warnungsfrei entfernt (`vmp=[]`, ~0 Overhead, `15`) |
| `<DLLBox>` | XML | Einmaliger Fix-Overhead (+74–76 / +109–114 KB, `.pdata +72`), ab `n=1` linear (~4,5–4,9 KB / 4 KB-Datei), Klartext `0/0`, XML **`Options="1"`** (`13`, `20`) | Lädt (`files_count=1`, Klartext `0/0`), **kein** 73-KB-Sprung (`32 B` ≈ 0, `4 KB` `+6,6–12,7 KB`, `15`) |
| `LockByKey` | SDK | Erkannt (`type`/`lock=true`), ohne Lizenzparameter Abbruch `rc=1` (`13`) | *(nicht getestet)* |
| `OnAfterSaveFile` + `seg:setName()` | Lua | **Funktioniert** (einzige Phase mit geschütztem `outArch`, `CheckSum` gültig, `07`, `20`) | **Scheitert** (`PT_LOAD`, Methode `setName` ist `nil`, `rc=1`, `15`) |
| `-we` (Warnings as Errors) | CLI | `rc=0` + Warnung → `rc=1` ohne Datei (`07`) | `rc=0` + Warnung → `rc=1` ohne Datei (`15`) |
| `.def` `NONAME` | Linker | Alle 10 Exportnamen verschwinden auch bei `Pack=1` (`14`) | *(PE-spezifisch)* |

---

## 3. Marker-Style- und String-Schutz-Matrix (`06`, `09`, `10`, `15`)

| Mechanismus / Stil | Build-Flag / API | Lua `setCompilationType()` (`OnBeforeCompilation`) | XML `<Procedures>` (`protect.sh` ab Welle 3) | Voraussetzung / Effekt |
|---|---|---|---|---|
| `explicit` *(Default)* | `VMP_STYLE=explicit` (`VMProtectBeginMutation/Virt/Ultra`) | **Wirkungslos** (kein `Ändern`, Typ unverändert) | **Ignoriert** (`protect.sh` gibt `[Lua] Hinweis:` aus) | Modus fest im C-Code; 100 % abwärtskompatibel |
| `generic` | `VMP_STYLE=generic` (`VMProtectBegin(name)`) | **Scheinbar** (`Ändern [M]/[U]`, aber `.vmp0` bleibt V!) | **Wirksam** (`M < V < U` auf PE **und** ELF!) | Empfohlen für zentrale Steuerung über `COMPILATION_MODE` |
| `function` | `VMP_STYLE=function` (`VMProtectFunction()`, `End`=No-Op) | **Scheinbar** (`Ändern [M]/[U]`, aber `.vmp0` bleibt V!) | **Wirksam** (`M < V < U` auf PE & ELF) | Auf **PE** nur für Exporte (`.edata`); auf **ELF** zusätzlich für `static` mit `-g` (`.symtab`), erst nach `strip -s` verloren (`15`) |
| Normale C-Strings | XML `MapAddress='string "..."'` | — | **Scheitert** (`????????` + Warnung; Klartext bleibt bei `Pack=0`) | Nicht ausreichend für String-Schutz bei `Pack=0` |
| SDK-String-Schutz | `VMProtectDecryptStringA` + `VMProtectFreeString` | automatisch erkannt (0 Warnungen) | nicht nötig | Entfernt Strings restlos auch bei `Pack=0` auf PE **und** ELF (`0/0`) |

---

## 4. Wichtigste Stolpersteine & Erkenntnisse

1. **Bash 5.2+ `patsub_replacement`-Bug in `xml_escape()` (behoben in Welle 3, gehärtet in Welle 7):** `${s//\"/&quot;}` expandierte `&` zum Match (`"`), sodass `"quot;` entstand und VMProtect die XML-Datei verwarf (stiller Rückfall auf `Pack=1`). In [../protect.sh](../protect.sh) per `tr`/`sed` gefixt (Welle 7: zzgl. `\r`-Strip, `&apos;`, `&#10;`, `VMP_PROCEDURES_SEP`, Zufalls-`DISC_SENTINEL` und `Options="0"` im Discovery-Pass).
2. **Stille Lua-No-Ops (`setCompilationType()` & `setVMSectionName()`):** Auf generischen Markern druckt `fn:setCompilationType()` zwar `Ändern [M]/[U]`, lässt `.vmp0` aber auf Virtualization-Größe; erst XML-`<Procedures>` schaltet wirklich um (`06`, `09`). Ebenso ändert `core:setVMSectionName(".x")` nur den Getter, nicht die PE-Sections — erst XML `VMCodeSectionName=".x"` erzeugt `.x0`/`.x1`/`.x2` (`20`).
3. **XML-`<DLLBox>` Attribut-Falle:** `Action="1"` wird still ignoriert; erst `Options="1"` setzt in Lua `action=1` (`20`).
4. **`OPT_IMPORT_PROTECTION` greift auf Linux ELF nicht:** Im Gegensatz zu PE (`9/144 → 10/15`) bleiben `DT_NEEDED`, `.dynsym` (`130`, inkl. 35 Duplikaten) und `PLTRELSZ` auf ELF komplett unverändert (`04`, `11`).
5. **Hardening-Verluste / -Artefakte:** Auf ELF fällt `PT_GNU_RELRO` weg (`11`), auf `Pack=0` wird `DT_TEXTREL` gesetzt. Auf Windows-PE zieht `-fstack-protector-strong` dynamisch `libssp-0.dll` und `api-ms-win-crt-utility-l1-1-0.dll` hinein (`12`); statisches C++ (`libstdc++`/`libwinpthread-1.dll`) schrumpft unter `Pack=1` sogar auf 56 % der Originalgröße (`16`).
6. **`strip -s` zerstört Marker nicht:** `VMProtectBeginVirtualization` und exportierte `VMProtectFunction()` bleiben auf PE **und** ELF nach `strip -s` vollständig erhalten; nur `static`-Funktionen verlieren auf ELF ihr `.symtab`-Symbol (`06`, `10`, `15`).
7. **Randomisierungs-Rauschen beachten:** Identische Läufe liefern stets neue SHA-256-Hashes und zufällige `EntryPoint`-RVAs. Ungepackt liegt die Spanne bei ~`1,5–10,8 KB` (`Pack=0`), gepackt bei **`33–93 KB`** Dateigröße — bei `Pack=1` daher stets **`.vmp0` VirtualSize** (PE) bzw. **`LOAD[4]` MemSiz** (ELF) vergleichen (`01`, `04`, `10`).
8. **Compiler-Flags & PE-Spezialitäten:** `-O3` entrollt CRC32 in `fn07` 72-fach (`279 → 1.525 B`, `+19 KB` `.vmp0`, `06`); `-fno-asynchronous-unwind-tables` entfernt `fn07` aus `.pdata`, ohne die Marker-Erkennung zu stören (`12`). `.eh_frame` wird zu `.eh_fram` gekappt (`05`, `16`); `.vmp2` (`0x68000060`) ist **RX + `MEM_NOT_PAGED`**; `VMCodeSectionName` ≥ 8 Zeichen löscht `0..2`-Suffixe, `""` erzeugt drei `0x00*8`-Namen (`07`).
9. **Präprozessor-Falle in `vmp_markers.h` (behoben in Welle 7):** `-DVMP_MARKER_STYLE=generic` (undefiniertes Symbol) evaluierte im C-Präprozessor still zu `0` (`explicit`) — seit Welle 7 fängt ein Token-Pasting-Check dies mit `#error` ab (`17`, `18`).
