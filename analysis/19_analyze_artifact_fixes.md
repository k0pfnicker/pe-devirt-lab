# Audit-Fixes in `analyze_artifact.py` & `test_analyze.py` (Welle 7)

Gezielte Behebung aller 7 in [17_code_and_tool_audit.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/17_code_and_tool_audit.md) dokumentierten Audit-Befunde (`A-01` bis `A-07`) für das reine Python-3-Standardbibliotheks-Tool [analyze_artifact.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analyze_artifact.py) sowie Ausbau von [test_analyze.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/test_analyze.py) von 6 auf **13 statische Regressionstests**.

Keine Änderungen an `sys_ops.*`, `vmp_markers.h`, `Makefile`, `protect.sh`, `test_so.py`, `README.md`, `dist/`, `dist_win/`, bestehenden `.so`/`.dll`, `analysis/00_index.md` oder Berichten `01`–`17`. Keine Laufzeittests von `.so`/`.dll`, kein VMProtect-Disassembly, keine Drittpakete.

---

## 1. Behobene Befunde (`A-01` bis `A-07`)

| ID | Prio | Änderung in `analyze_artifact.py` | Wirkung / Abwärtskompatibilität |
| --- | --- | --- | --- |
| **`A-01`** | **P2** | Neues Helper `_keyed_sections(sections, dup_names)` für `build_compare()`: Namen, die in `before` **oder** `after` mehrfach vorkommen, erhalten 1-basierte Schlüssel (`<name>#1`, `<name>#2`, …); leere Namen werden als `(leer)` (bzw. `(leer)#1`, …) dargestellt. | Verhindert Datenverlust bei z. B. 3× `.customv` oder 3× `""` (`VMCodeSectionName=.customv` / `""`). Eindeutige Section-Namen bleiben unverändert lesbar. |
| **`A-02`** | **P2** | `parse_pe32plus()` liest jetzt `n_funcs` mit aus und iteriert über alle `n_funcs` EAT-Einträge (auch wenn `n_names == 0` / `AddressOfNames == 0` wie bei `NONAME` + `Pack=1`). Unbenannte Einträge landen als `ord#<ordinal>` mit `"named": false`, benannte mit `"named": true`. Neu im JSON (PE & ELF): `total_exports`, `named_exports`, `ordinal_only_exports` (sowie `export_base` bei PE). Markdown zeigt zusätzliche Zeile `Exporte gesamt`. | `NONAME`-Ordinal-Exporte werden vollständig gezählt und ausgegeben; `exports` und `fn_exports_ok` bleiben vollständig abwärtskompatibel. |
| **`A-03`** | **P2** | Neue Flag-Tabellen `PE_COFF_FLAGS` (inkl. `RELOCS_STRIPPED`, `EXECUTABLE_IMAGE`, `LINE_NUMS_STRIPPED`, `LOCAL_SYMS_STRIPPED`, `LARGE_ADDRESS_AWARE`, `DEBUG_STRIPPED`, `DLL`) und `PE_DLL_FLAGS` (inkl. `HIGH_ENTROPY_VA`, `DYNAMIC_BASE/ASLR`, `FORCE_INTEGRITY`, `NX_COMPAT/DEP`, `NO_ISOLATION`, `NO_SEH`, `NO_BIND`, `APPCONTAINER`, `GUARD_CF/CFG`, `TERMINAL_SERVER_AWARE`) plus `decode_bitflags()`. In JSON (`coff_characteristics`, `coff_characteristics_flags`, `dll_characteristics_flags`) und Markdown-Tabelle (`COFF-Characteristics`, `DllCharacteristics`) ausgewiesen. | `RELOCS_STRIPPED` (z. B. `OPT_STRIP_FIXUPS=1` auf `.exe`) und ASLR/DEP/CFG-Status sind sofort lesbar; bisherige `dll_characteristics`-Hex-Angabe bleibt erhalten. |
| **`A-04`** | **P3** | Bei `rptr + rsize > len(data)` (PE) bzw. `p_offset + p_filesz > len(data)` (ELF `PT_LOAD`) wird `"truncated": true` gesetzt, der vorhandene Präfix ausgewertet (`data[rptr:]` statt `b""`) und im Markdown `[TRUNC]` an den Namen angehängt. | Kein stiller `entropy=0.0000`-Fallback mehr bei abgeschnittenen Sections/Segmenten. |
| **`A-05`** | **P3** | In `parse_elf64()` explizite Guards: `e_phnum > 0 and e_phentsize < 56`, `e_shnum > 0 and e_shentsize < 64` sowie `e_shnum > 0 and e_shoff + e_shnum * e_shentsize > len(data)` → `ArtifactError` (Exit-Code `1` + klare Meldung auf `stderr`, kein `struct.error`-Traceback). | Stripped ELFs mit `e_shnum == 0` bleiben weiterhin akzeptiert. |
| **`A-06`** | **P3** | `DT_NAMES` um `22: "DT_TEXTREL"` (Hex-Ausgabe `0x0`) und `0x6FFFFFF9: "DT_RELACOUNT"` (Dezimalwert) ergänzt. | `Pack=0`-ELF-Spezifika (`DT_TEXTREL`, `DT_RELACOUNT`) erscheinen nun direkt im `dynamic`-Objekt und Markdown. |
| **`A-07`** | **P3** | `build_compare()` formatiert fehlende EntryPoint-Zuordnung als `ausserhalb` statt `None` (`before['entry_location'] or 'ausserhalb'`). | Konsistente Darstellung zwischen Einzelansicht und `--compare`. |

---

## 2. Neue Regressionstests in `test_analyze.py`

Alle 7 neuen Tests nutzen ausschließlich In-Memory-Builders (`_make_pe32plus`, `_make_elf64_dyn`) in `tempfile.TemporaryDirectory()` (ohne persistente Temp-Dateien und ohne Ausführen von Binaries):

| Test | Geprüfter Fall | Ergebnis |
| --- | --- | :---: |
| `test_a01_compare_duplicate_and_empty_section_names` | `--json --compare` mit 3× `.customv` und 2× `""` → `.customv#1..3`, `(leer)#1..2` mit korrekten `after_vsize` (111/222/333/444/555) | `ok` |
| `test_a02_noname_ordinal_only_exports` | Synthetische `NONAME`-DLL (`n_funcs=10, n_names=0, an=0, ao=0`) → `10 (0 benannt, 10 ordinal-only)`, `ord#1..ord#10`, `ord#7` RVA `0x1060` | `ok` |
| `test_a03_coff_and_dll_characteristics_flags` | Echte `vmp_c_demo_sdk.dll` (`0x2026`, `DLL`, `ASLR`, `DEP`, `HIGH_ENTROPY_VA`) + synthetische `0x0027`/`0x0120`-`.exe` (`RELOCS_STRIPPED`, kein `DLL`, kein `ASLR`) | `ok` |
| `test_a04_truncated_pe_section_flagged` | PE32+ mit `rptr + rsize > EOF` → `truncated: true` im JSON, `[TRUNC]` im Markdown | `ok` |
| `test_a05_elf_bad_phentsize_and_shentsize` | ELF64 mit `e_phentsize=40` bzw. `e_shnum=1, e_shentsize=32` → `rc != 0`, Meldung auf `stderr`, kein `Traceback` | `ok` |
| `test_a06_dt_names_textrel_and_relacount` | ELF64 mit `DT_TEXTREL` (`22=0`) und `DT_RELACOUNT` (`0x6FFFFFF9=20`) → `dynamic["DT_TEXTREL"] == "0x0"`, `dynamic["DT_RELACOUNT"] == 20` | `ok` |
| `test_a07_compare_entry_outside_label` | PE32+ mit `entry_rva=0x9000` außerhalb `.text` → `0x9000 (ausserhalb)` (kein `None`) | `ok` |

---

## 3. Verifikation

- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile analyze_artifact.py test_analyze.py` → **Exit 0** (danach von `py_compile` erzeugtes `__pycache__/` wieder entfernt).
- `PYTHONDONTWRITEBYTECODE=1 python3 -B test_analyze.py -v` → **`Ran 13 tests in 2.387s — OK`** (alle 6 bestehenden + 7 neuen Tests grün).
- Stichprobe Markdown-Ausgabe auf `dist_win/vmp_c_demo_sdk_protected.dll`:
  - `COFF-Characteristics`: `` `0x2026` (EXECUTABLE_IMAGE, LINE_NUMS_STRIPPED, LARGE_ADDRESS_AWARE, DLL) ``
  - `DllCharacteristics`: `` `0x160` (HIGH_ENTROPY_VA, DYNAMIC_BASE/ASLR, NX_COMPAT/DEP) ``
  - `Exporte gesamt`: `10 (10 benannt, 0 ordinal-only)`
  - `` `fn01..fn10`-Exporte ``: `10 / 10`
