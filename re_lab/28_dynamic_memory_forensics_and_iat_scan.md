# Dynamische Memory-Forensics, 4-KB-Page-Diff & IAT-Hook-Scanner (`re_lab`)

> [!IMPORTANT]
> Dieser Bericht dokumentiert das defensive Analyse-Werkzeug `re_lab/win_pe_mem_forensics.py` — ein kompaktes Python-3-Stdlib-Gegenstück zu PE-sieve/Scylla-Integritätsprüfungen auf **unseren eigenen emulierten PE64-Speicherabbildern** (`toy_packed_demo.dll` und `vmp_c_demo_sdk.dll` @ `0x200000000`, `24 DIR64`, Null-Page unmapped). Kein VMProtect-Code, keine Anti-Debug-/AV-Evasion-Tricks, kein `pip`-Install.

---

## 1. Analyse-Pipeline (`win_pe_mem_forensics.py`)

```mermaid
flowchart LR
    PRE["Snapshot t0 (post-DIR64, vor Ausfuehrung): 14 x 4-KB-Seiten + erwartete IAT-Map"] --> RUN["Emulation (toy_unpack_stub bzw. fn01..fn10)"]
    RUN --> POST["Snapshot t1: 14 x 4-KB-Seiten + HEAP"]
    POST --> DIFF["4-KB-Page-Diff (geaenderte Bytes, Entropie-Delta, .text-Check)"]
    POST --> CARVE["ASCII-String-Carver (len >= 6, neu materialisierte Strings)"]
    POST --> IAT["IAT-Integrity-Scanner (CRITICAL_IAT_HOOK vs. REDIRECTED_THUNK)"]
```

- **Modulare Wiederverwendung:** Importiert `win_pe_emu_harness.py`, `win_pe_packer_sim.py` und `emu_all_10_win32.py` rein lesend — keine Altdatei wurde verändert.
- **Zweistufige Hook-Klassifikation:** Jede Abweichung eines Live-IAT-Slots vom erwarteten Loader-Thunk wird gemeldet:
  - `CRITICAL_IAT_HOOK`: Zielpointer zeigt **außerhalb** von `IAT_TRAP` (z. B. nach `.text` oder in einen fremden Code-Bereich).
  - `REDIRECTED_THUNK`: Zielpointer zeigt auf einen **anderen** Thunk innerhalb von `IAT_TRAP` (API-Umleitung).

---

## 2. 4-KB-Page-Diff-Ergebnisse (`--target both`)

| Ziel (`DLL @ 0x200000000`) | Seiten gescannt / modifiziert | `.text` geändert | Section / RVA / Rechte | Geänderte Bytes | 4-KB-Page-Entropie (`t0 → t1`) | Payload-Slice-Entropie (`256 B`) | IAT-Slots / Hooks |
|---|---:|---:|---|---:|---|---|---:|
| **`packer`** (`toy_packed_demo.dll`, gepackt) | `14` / **`1`** | **`0`** | `.payld` / `0x4000` / `RW-` | **`253 B`*** | `0,7847 → 0,2958` (`-0,4889`) | **`7,2556 → 3,1589`** (`-4,0967`) | `27` / **`0`** (`clean=True`) |
| **`all10`** (`vmp_c_demo_sdk.dll`, `default`) | `14` / **`1`** | **`0`** | `.bss` / `0x9000` / `RW-` | **`44 B`**† | `0,0000 → 0,1346` (`+0,1346`) | — | `41` / **`0`** (`clean=True`) |

*\*3 der 256 Keystream-Bytes fielen auf `0x00` im Null-Padding und veränderten ihr Zielbyte nicht; alle 256 Bytes wurden jedoch korrekt entschlüsselt (`FNV-1a = 0xbe4bcb10`).*
*†Exakt `36 B` für `g_cached_hwid_raw` (`0x200009080`) + `8 B` für `g_cached_hwid_hash` (`0x200009100`), geschrieben von `fn01_fetch_and_store_hwid`.*

---

## 3. Neu materialisierte ASCII-Strings (`len >= 6`)

| Ziel | Speicherort | Im Initial-Image (`t0`) | Neu entdeckt nach Ausführung (`t1`) |
|---|---|---|---|
| `packer` | `.payld` (`0x4000`) | `0` Klartext-Marker | **`'HELLO_FROM_PACKED_SECTION_2026'`**, `' !"#$%&\'01234567@ABCDEFGPQRSTUVW\`abcdefgpqrstuvw'` *(druckbarer Teil von `key_table` `0x20..0x77`)* |
| `all10` | `.bss` (`0x9000`) | leer (`0`-Page) | **`'00112233-4455-6677-8899-aabbccddeeff'`** (`MachineGuid` aus `fn01`) |
| `all10` | `HEAP` (`0x8000000000`) | leer (`0`-Bytes) | **`'00112233-4455-6677-8899-aabbccddeeff'`**, **`'1E1DA897C470BC3BA1B223FE284B16B1'`** (`scrambled_host` aus `fn08`) |

*(Alle Strings sind gegenüber `t0` gefiltert — bekannte `.rdata`-Strings werden nicht erneut gemeldet, sodass ausschließlich Laufzeit-Materialisierungen sichtbar bleiben.)*

---

## 4. IAT-Hook-Scanner & Vergleich zu PE-sieve

Im regulären Lauf bleiben alle `27` (`toy_packed_demo.dll`) bzw. `41` (`vmp_c_demo_sdk.dll`) IAT-Slots unverändert (`hooks=0`, `clean=True`). Im Negativtest (`test_simulated_iat_hook_detected_with_exact_api`) erkennt `scan_iat_integrity` gezielte Manipulationen exakt:
- Überschreiben des `ADVAPI32.dll!RegOpenKeyExA`-Slots auf `0x200001000` (`.text`) → **`1` Hook, `severity = "CRITICAL_IAT_HOOK"`**, exakte `slot_va`, `dll`, `symbol` und `actual_va`.
- Umleiten auf den `RegCloseKey`-Thunk innerhalb von `IAT_TRAP` → **`1` Hook, `severity = "REDIRECTED_THUNK"`**.

| Kriterium | PE-sieve (Live-Windows-Prozess) | `win_pe_mem_forensics.py` (`re_lab`) |
|---|---|---|
| Eingabe | Echter Prozess-Adressraum | Emulierter `VirtualMemoryMap` (`t0` vs. `t1`) |
| Erkennung gepackter/modifizierter Pages | Working-Set-/Section-Vergleich | Exakter 4-KB-Byte-Diff + Page- & Slice-Entropie |
| Runtime-String-Recovery | Externe `strings`-Tools | Eingebautes `t1 \ t0`-ASCII-Carving (PE + `HEAP`) |
| IAT-Hook-Check | Disk-IAT vs. Live-IAT | Erwartete Loader-Thunk-Map vs. Live-IAT (inkl. `CRITICAL` vs. `REDIRECTED`) |

---

## 5. Verifikation (`test_mem_forensics.py`)

`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_mem_forensics.py -v` → **`Ran 4 tests in 0.987s — OK`**:
1. `test_packer_page_diff_and_materialized_marker`: `.payld`-Diff (`1/14`, `.text=0`), Slice-Entropie `7,2556 → 3,1589`, Marker vorhanden, `FNV-1a=0xbe4bcb10`, `27` IAT-Slots clean.
2. `test_all10_bss_diff_and_heap_strings`: `.bss`-Diff (`44 B`, `0,0000 → 0,1346`, `.text=0`), `MachineGuid` in `.bss` & `HEAP`, `scrambled_host` in `HEAP`, `41` IAT-Slots clean.
3. `test_simulated_iat_hook_detected_with_exact_api`: Beide Hook-Klassen (`CRITICAL_IAT_HOOK`, `REDIRECTED_THUNK`) exakt auf `ADVAPI32.dll!RegOpenKeyExA` erkannt.
4. `test_cli_both_json`: End-to-End `--target both --json`.

### Reproduktion
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/win_pe_mem_forensics.py --target both
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_mem_forensics.py -v
```
