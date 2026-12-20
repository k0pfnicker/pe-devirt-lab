# Welle 8: Unit-Test-Suite `test_protect.py`, Index- & README-Aktualisierung

**Umfang:** Rein statische Absicherung von [protect.sh](../protect.sh) über eine neue Python-3-Standardbibliotheks-Suite [test_protect.py](../test_protect.py) (`chmod +x`, ausschließlich Fake-`vmprotect_con`-Stub in `tempfile.TemporaryDirectory()`, **keine** Ausführung echter `.so`/`.dll` oder des echten `vmprotect_con`) sowie Aktualisierung von [00_index.md](00_index.md) (Berichte `01`–`20` + `23`, `21`/`22` ohne Link als „in Arbeit (Welle 8)“) und [README.md](../README.md).

**Unverändert gelassen:** `sys_ops.*`, `vmp_markers.h`, `Makefile`, `protect.sh`, `test_so.py`, `analyze_artifact.py`, `test_analyze.py`, `dist/`, `dist_win/`, Root-`.so`/`.dll` sowie Berichte `01`–`20`.

---

## 1. Testabdeckung in `test_protect.py`

Alle Tests verwenden einen temporär erzeugten Bash-Stub (`fake_vmprotect_con`), der `argv`, `-pf` (`.vmp`) und `-sf` (`.vms`) sichert und lediglich eine Dummy-Ausgabedatei schreibt. Ein optionaler `FAKE_VMP_MODE` simuliert den Discovery-Pass (liest das tatsächliche laufspezifische `error("...")`-Sentinel aus `discover.vms`) bzw. einen Spoofing-Versuch mit dem alten statischen `__VMP_DISCOVERY_DONE__`.

| Test | Geprüfter Vertrag / Edge-Case | Ergebnis |
|---|---|---:|
| `test_01_invalid_inputs_and_flags` | Ungültiger `COMPILATION_MODE`, ungültiger `AUTO_BUILD`, ungültiger `VMP_STYLE`, fehlende Eingabedatei, nicht ausführbares `VMP_CON` → jeweils `rc != 0` + erwartete Meldung auf `stderr`, `0` Stub-Aufrufe | `ok` |
| `test_02_option_bitmasks` | `OPT_*`: alle aus (`0`, `CompressionMode="0"`), Default (`332544`, `CompressionMode="1"`), `OPT_PACK=0` (`332288`), alle an (`1548032`, `CheckKernelDebugger="true"`) + `-bd`/`-wm`/`-we` in `argv` und `core:setOptions(...)` in `.vms` | `ok` |
| `test_03_xml_escape_and_spaces_in_paths` | `xml_escape()` mit `& < > " '` + `\r\n` in `WATERMARK`, `VM_SECTION_NAME` und `VMP_PROCEDURES` sowie Leerzeichen in Input-/Output-Pfad: rohes XML enthält `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&#10;`, kein `\r`; `xml.etree.ElementTree`-Roundtrip exakt | `ok` |
| `test_04_vmp_procedures_separators_and_modes` | `VMP_PROCEDURES` + `VMP_PROCEDURES_SEP` für `comma_default`, Auto-`;` mit Komma im Namen, Auto-Newline/CRLF, explizites `;` (einzelner Name mit Komma), `\|` und mehrzeicheniges `\|\|`; `CompilationType="0\|1\|2"`, `Options="0"`, Deduplizierung & Whitespace-Trimming | `ok` |
| `test_05_keep_mode_and_config_cleanup` | `COMPILATION_MODE=keep`: kein Discovery-Pass (`calls == 1`), kein `<Procedures>`-Tag; `KEEP_CONFIG_FILES=0` löscht `.vmp`/`.vms`, `KEEP_CONFIG_FILES=1` behält beide | `ok` |
| `test_06_discovery_dedup_and_sentinel_spoof_rejection` | `COMPILATION_MODE=mutation`: Discovery-Pass (`calls == 2`), `discover.vmp` mit `Options="0"`/`CompressionMode="0"`, laufspezifisches `^__VMP_DISC_DONE_\d+_\d+__$` (≠ `__VMP_DISCOVERY_DONE__`), Deduplizierung & `\r`-Strip (`3 → 2` `<Procedure>`), Cleanup des Discovery-Temp-Ordners; Negativtest lehnt gespooftes `__VMP_DISCOVERY_DONE__` ab (`rc != 0`, `calls == 1`, Temp-Ordner gelöscht) | `ok` |
| `test_07_failing_objdump_ep_does_not_abort` | Fehlschlagendes `x86_64-w64-mingw32-objdump` (`exit 1`) bricht `protect.sh` unter `set -euo pipefail` nach erfolgreichem Lauf nicht ab (`S-03`, `rc == 0`, `Fertig!`, kein `EntryPoint:`) | `ok` |

**Ausführung:**
```text
PYTHONDONTWRITEBYTECODE=1 python3 -B test_protect.py -v
Ran 7 tests in 1.050s — OK
```

*(Kein `__pycache__/` erzeugt bzw. vorhanden.)*

---

## 2. Aktualisierte Dokumentation & Link-Check

- **[analysis/00_index.md](00_index.md):** Berichte `15`–`20` (aus Wellen 6–7) sowie `23` vollständig verlinkt und in die Wirksamkeits-/Marker-/Stolperstein-Übersichten eingepflegt (`core:setVMSectionName()`-Lua-No-Op, `<DLLBox>` `Options="1"` vs. `Action="1"`, `OnAfterSaveFile` auf ELF, `static` `VMProtectFunction*()` auf ELF, `vmp_markers.h` Token-Pasting-`#error`). `21_xml_and_lua_contract_matrix.md` und `22_pdata_unwind_and_tls_metadata.md` stehen ohne Link unter „In Arbeit (Welle 8)“.
- **[README.md](../README.md):** Verweist auf `01`–`20` + `23`, nennt `13/13` in `test_analyze.py`, ergänzt `test_protect.py`, `VMP_PROCEDURES_SEP`, den Präprozessor-Check in `vmp_markers.h`, die Welle-7-Features in `analyze_artifact.py` sowie den Hinweis, dass Root-`.so`/`.dll` und `dist/`/`dist_win/` noch aus dem Stand vor Welle 7 stammen.
- **Link-Prüfung (siehe Abschnitt 3):** alle relativen Markdown-Links in `README.md` und `analysis/00_index.md` verifiziert.

---

## 3. Ergebnis der Link- & Hygiene-Prüfung

| Prüfung | Ergebnis |
|---|---|
| `README.md` relative Links | `9` Links, **0 tot** |
| `analysis/00_index.md` relative Links | `26` Links, **0 tot** (alle Berichte `01`–`20` sowie `23` verlinkt) |
| `analysis/00_index.md` Status `21` / `22` | **nicht verlinkt** (wie vorgesehen als „in Arbeit (Welle 8)“ gelistet) |
| Gesamt | **35 relative Links, 0 tot** |
| `test_protect.py` Dateimodus / `__pycache__` | ausführbar (`+x`), **kein** `__pycache__/` im Root oder in `analysis/` |
