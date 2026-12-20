# 82 — 4-Idiom String-Obfuskation & blindes Unicorn-2 String-Harvesting

Diese Einheit zeigt an einer eigenen, harmlosen PE64-Demo-DLL ([toy_str_enc_demo.c](toy_str_enc_demo.c) / [toy_str_enc_demo.dll](toy_str_enc_demo.dll)) vier klassische String-Obfuskations-Idiome (`0/5` Klartext-Treffer auf Disk) und deren **vollständig blindes automatisches Harvesting** über `UC_HOOK_MEM_WRITE` in **Unicorn 2.1.4** ([auto_string_decryptor_emu.py](auto_string_decryptor_emu.py), `.venv/` gemäß [requirements-re.txt](requirements-re.txt)) — **ohne** hartcodierte Schlüssel oder Ziel-Strings.

> **Abgrenzung:** Rein harmlose Konfigurations-/Status-Strings, kein Anti-Debug, keine Evasion, kein VMProtect-Disassembly und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [toy_str_enc_demo.c](toy_str_enc_demo.c) | C-Quelle der 4 harmlosen String-Dekodier-Idiome (`str_stack_build`, `str_xor_single`, `str_xor_rolling`, `str_table_decode`) |
| [toy_str_enc_demo.dll](toy_str_enc_demo.dll) | Mit `x86_64-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Werror -Wl,--image-base,0x180000000` gebaute PE64-DLL (`106.637 B`, `CheckSum=0x00022495`, `clean=True`, `anomalies=[]`, `0/5` Klartext-Strings auf Disk) |
| [auto_string_decryptor_emu.py](auto_string_decryptor_emu.py) | Blinder Unicorn-2 Write-Hook-Harvester (`stack` + `out_buffer`), ASCII-/Entropie-Filter, automatische `.venv/bin/python -B`-Delegation |
| [test_auto_string_decryptor.py](test_auto_string_decryptor.py) | Stdlib-`unittest`-Suite (`3` Tests: `5/5` Recovery + Negativproben, PE-Integrität + AST-Audit ohne Keys/Strings + `--no-venv`, Klassifikator-Tests) |
| `82_pe_rolling_string_decrypt_auto_recovery.md` | Dieser Bericht |

```bash
# Kompaktbericht (delegiert automatisch an .venv/bin/python -B)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/auto_string_decryptor_emu.py

# JSON-Bericht inkl. Pro-Call-Write-Counts und Negativproben
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/auto_string_decryptor_emu.py --json

# Direkt im Projekt-Venv ohne Re-Exec
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B re_lab/auto_string_decryptor_emu.py --no-venv --json

# Unittests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_auto_string_decryptor.py -v
```

## 2. Harvesting-Architektur

```mermaid
flowchart LR
    DLL["toy_str_enc_demo.dll (0/5 Klartext auf Disk)"] --> UC["Unicorn 2.1.4 @ 0x200000000 (26 DIR64, Null-Page unmapped)"]
    UC -->|"UC_HOOK_MEM_WRITE"| ST["stack-Shadow-Map"]
    UC -->|"UC_HOOK_MEM_WRITE"| OUT["out_buffer-Shadow-Map"]
    ST --> SEG["Nullterminierte Runs (extract_null_terminated_runs)"]
    OUT --> SEG
    SEG --> FLT["ASCII-/Bezeichner-/Entropie-Filter (min_len=6, 1.5<=H<=5.5)"]
    FLT --> SCAN["Roh-Byte-Scan gegen Disk-DLL -> 0/5 Treffer"]
```

- **Kein Hardcoding:** Weder die 5 Klartext-Strings noch die XOR-Schlüssel (`0x5A`, `0x33`, `0xA7`, `0x6D`) sind in [auto_string_decryptor_emu.py](auto_string_decryptor_emu.py) enthalten. Der On-Disk-Vergleich prüft nachträglich exakt die dynamisch geernteten Zeichenketten gegen die Rohbytes von [toy_str_enc_demo.dll](toy_str_enc_demo.dll).
- **Filterkriterien (`classify_string_candidate`):** Länge `>= 6`, `100 %` druckbares ASCII (`0x20..0x7E`), mindestens `80 %` alphanumerische/Trennzeichen (`_ - . / : =`), Shannon-Entropie im Bereich `1.5 <= H <= 5.5` (verwirft sowohl monotone Füllbytes wie `AAAA...` als auch Zufallsbytes).
- **Laufzeitrahmen:** Geladen über [win_pe_emu_harness.py](win_pe_emu_harness.py) (`relocs_applied=26`, `null_page_mapped=False`, `callee_saved_ok=True`), PE-Integrität geprüft über [pe_integrity_and_clone_cluster.py](pe_integrity_and_clone_cluster.py).

## 3. On-Disk vs. Live-Recovery (`5/5`)

Messlauf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/auto_string_decryptor_emu.py --json` (`all_checks_ok=True`, `wall_ms=61.12 ms` inkl. Cold-Import `unicorn`):

| Export / Aufruf | Obfuskations-Idiom | Geernteter Klartext | Auf Disk? | Zielregion(en) | Länge | Write-Count | Entropie `H` |
|---|---|---|---|---|---:|---:|---:|
| `str_stack_build()` | Byteweiser Stack-Aufbau (`volatile uint8_t`) | `DEMO_CONFIG_V2` | `False` | `stack` (`0x70000fffc0`), `out_buffer` (`0x8000000000`) | `14` | `15` / `15` | `3.5216` |
| `str_xor_single()` | Single-Byte-XOR (`0x5A`) | `SAMPLE_PATH_OK` | `False` | `out_buffer` (`0x8000000000`) | `14` | `15` | `3.3788` |
| `str_xor_rolling()` | Rolling XOR+ADD (`key + i * 7`) | `LAB_HASH_READY` | `False` | `out_buffer` (`0x8000000000`) | `14` | `15` | `3.1820` |
| `str_table_decode(0)` | Seed-Tabelle (`id=0`) | `VERSION_TAG_28` | `False` | `out_buffer` (`0x8000000000`) | `14` | `15` | `3.6645` |
| `str_table_decode(1)` | Seed-Tabelle (`id=1`) | `MODE_SANDBOX_OK` | `False` | `out_buffer` (`0x8000000000`) | `15` | `16` | `3.3232` |

**Gesamtergebnis:** `unique_recovered_count=5`, `on_disk_plaintext_hits=0`, `callee_saved_ok=True`.

## 4. Negativtests

| Probe | Ergebnis | Detail |
|---|---|---|
| `str_table_decode(99, out, 128)` | `ret=0`, `harvested=0` | `out_write_bytes=0`, kein False-Positive-String |
| Synthetischer Zufallsbyte-Puffer (`32 B`) | `is_string=False` | Abgelehnt (`non_printable_bytes`, `H=4.8125`) |
| Monotoner Füllpuffer (`"AAAAAAAAAAAAAAAA"`) | `is_string=False` | Im Unittest abgefangen (`entropy_out_of_range`) |

## 5. Verifikation

- [test_auto_string_decryptor.py](test_auto_string_decryptor.py) prüft alle `5/5` erwarteten Strings, `0/5` On-Disk-Treffer, `CheckSum`-Integrität (`clean=True`, `anomalies=[]`), AST-Freiheit von Keys (`0x5A`, `0x33`, `0xA7`, `0x6D`) und Ziel-Strings in [auto_string_decryptor_emu.py](auto_string_decryptor_emu.py), `--no-venv --json` sowie die Klassifikator-Negativfälle.
- Übersicht: [README.md](README.md).
