# 73 — Binärebene-CFF-Dead-Branch-Trap-Patcher & Unicorn-2-Äquivalenzprüfung

Diese Einheit setzt auf dem `objdump`-freien CFG-Builder [capstone_cfg_builder.py](capstone_cfg_builder.py) (`--hoisted`) und **Unicorn 2.1.4** (`.venv/`, [requirements-re.txt](requirements-re.txt)) auf, um tote Köder-Blöcke in den Control-Flow-Flattening-Funktionen (`cff_bitwise`, `cff_mix`) von [obf_bench.dll](obf_bench.dll) **ohne hartcodierte Adressen oder Block-IDs** automatisch zu lokalisieren, in einer temporären Kopie vollständig mit `0xCC` (`INT3`) zu trappen und anschließend auf einem neuen Verification-Seed sowie relokiert `@ 0x300000000` gegen das Original zu verifizieren.

> **Abgrenzung:** Rein eigene DLL ([obf_bench.dll](obf_bench.dll), Header: [obf_bench.h](obf_bench.h)), Quell-DLL auf Disk **unverändert** (`SHA-256` geprüft), kein VMProtect-Disassembly, keine offensiven/Anti-Debug-APIs und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [pe_cff_dead_branch_patcher.py](pe_cff_dead_branch_patcher.py) | Vollpipeline (`extract_cfg_blocks`, `UnicornRunner`, `profile_function_blocks`, `patch_blocks_with_int3`, `verify_patched_function`, `run_negative_live_trap`), automatische `.venv/bin/python -B`-Delegation |
| [test_cff_dead_patcher.py](test_cff_dead_patcher.py) | Stdlib-`unittest`-Suite (`3` Tests: 5.000er-Lauf + Negativprobe, `--out`/`--seed`/`--no-venv`, AST-Prüfung gegen hartcodierte Köder-Adressen/-Labels) |
| `73_capstone_unicorn_cff_unflatten_verify.md` | Dieser Bericht |

```bash
# Standardlauf (5.000 Profiling- + 5.000 Verification-Läufe pro Funktion/Basis, TemporaryDirectory)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_cff_dead_branch_patcher.py --runs 5000

# Strukturierter JSON-Bericht
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_cff_dead_branch_patcher.py --runs 5000 --json

# Gepatchte Kopien gezielt ablegen, eigener Seed, direkt im Projekt-Venv
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B re_lab/pe_cff_dead_branch_patcher.py --runs 5000 --seed 42 --out /tmp/cff_out --no-venv

# Unittests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_cff_dead_patcher.py -v
```

## 2. Pipeline-Ablauf

```mermaid
flowchart LR
    DLL["obf_bench.dll (read-only, SHA-256)"] --> CFG["capstone_cfg_builder.py (--hoisted)"]
    CFG --> PROF["Unicorn 2 UC_HOOK_BLOCK (Seed 20250101, 5.000x)"]
    PROF --> PATCH["0xCC-Trap-Patch in TempDir-Kopie + CheckSum"]
    PATCH --> AUD["pe_integrity_and_clone_cluster.py (clean=True)"]
    AUD --> VER1["Unicorn 2 @ 0x180000000 (Seed 2761027266, 5.000x)"]
    AUD --> VER2["Unicorn 2 @ 0x300000000 (24 Relocs, 5.000x)"]
    PROF --> NEG["Negativtest: Live-Block (flag==0) mit 0xCC -> INT3"]
```

- **Wiederverwendete Altmodule (rein lesend):** [capstone_cfg_builder.py](capstone_cfg_builder.py) (Funktionsgrenzen, gehoistete `.rdata`-Sprungtabellen, Leader-/Blockzerlegung), [win_pe_emu_harness.py](win_pe_emu_harness.py) (Relokations-Loader), [pe_detour_and_patcher.py](pe_detour_and_patcher.py) (`compute_pe_checksum`) und [pe_integrity_and_clone_cluster.py](pe_integrity_and_clone_cluster.py) (`audit_pe_bytes`).
- **Exakte Block-Trefferzuordnung:** `UC_HOOK_BLOCK` markiert jeden CFG-Block, dessen Instruktionsspanne `[start_va, end_va)` das gemeldete QEMU-Translation-Block-Intervall `[addr, addr + max(size, 1))` schneidet. Dadurch werden auch Fallthroughs über Sprungziel-Leader innerhalb desselben Translation-Blocks zuverlässig erfasst, während unerreichbare Köder-Blöcke unbesucht bleiben.
- **Sicherheitsprüfungen vor dem Patch:** Jeder zu überschreibende Byte-Bereich muss innerhalb der `.pdata`-Funktionsgrenzen liegen und darf **keine** `.reloc`-Einträge überlappen (`reloc_overlaps == 0`). Abschließend prüft das Skript, dass sich ausschließlich `0xCC`-Bytes und die 4-Byte-PE-`CheckSum` (`0xd8`) gegenüber dem Original geändert haben.

## 3. CFG-Erkennung & automatisch gepatchte Köder-Blöcke

Passend zur strukturellen Voranalyse in [11_cff_unflattening_and_opaque_detection.md](11_cff_unflattening_and_opaque_detection.md) entdeckt die dynamisch-strukturelle Pipeline vollautomatisch die beiden 5-Block-Köderketten (`168 B`, `27` Instruktionen je Funktion):

| Funktion | `.pdata`-RVA | Gehoistete Sprungtabelle | Blöcke (besucht / gesamt) | Tote Blöcke | VA-Bereich | Bytes | Profiling (`5.000×`) |
|---|---|---|---:|---|---|---:|---:|
| `cff_bitwise` | `0x1b0b..0x1fb8` | `0x180005050` (`7` Ziele, `jmp 0x180001d6b`) | `26 / 31` | `B24, B25, B26, B27, B28` | `0x180001eee..0x180001f96` | `168 B` | `350.28 ms` |
| `cff_mix` | `0x1fb8..0x2776` | `0x18000506c` (`9` Ziele, `jmp 0x1800020ee`) | `30 / 35` | `B28, B29, B30, B31, B32` | `0x1800026ac..0x180002754` | `168 B` | `498.26 ms` |

Einzelaufschlüsselung aller **10** mit `0xCC` gefüllten Blöcke (**`336 B`** gesamt):

| Funktion | Block | VA-Bereich | Größe | Instruktionen |
|---|---|---|---:|---:|
| `cff_bitwise` | `B24` | `0x180001eee..0x180001f57` | `105 B` | `16` |
| `cff_bitwise` | `B25` | `0x180001f57..0x180001f63` | `12 B` | `2` |
| `cff_bitwise` | `B26` | `0x180001f63..0x180001f74` | `17 B` | `3` |
| `cff_bitwise` | `B27` | `0x180001f74..0x180001f8a` | `22 B` | `4` |
| `cff_bitwise` | `B28` | `0x180001f8a..0x180001f96` | `12 B` | `2` |
| `cff_mix` | `B28` | `0x1800026ac..0x180002715` | `105 B` | `16` |
| `cff_mix` | `B29` | `0x180002715..0x180002721` | `12 B` | `2` |
| `cff_mix` | `B30` | `0x180002721..0x180002732` | `17 B` | `3` |
| `cff_mix` | `B31` | `0x180002732..0x180002748` | `22 B` | `4` |
| `cff_mix` | `B32` | `0x180002748..0x180002754` | `12 B` | `2` |

## 4. Integritätsaudit & Unicorn-2-Äquivalenzprüfung

Messlauf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_cff_dead_branch_patcher.py --runs 5000 --json` (`profile_seed=20250101`, `verify_seed=2761027266`, `all_checks_ok=True`):

- **Quell-Integrität (`obf_bench.dll`):** `SHA-256` vor und nach dem Lauf identisch (`e06ef3b8b4e2cc37d510a12df21bd4f356beee5ce98c64eb9a40e8a5a2761e55`, `source_unchanged=True`).
- **PE-Integritätsaudit (gepatchte Kopie):** `clean=True`, `checksum_stored=0x1b6ca`, `checksum_computed=0x1b6ca`, `checksum_ok=True`, `error_count=0`, `anomalies=[]`, `reloc_dir64_count=24`, `reloc_overlaps=0`.

| Funktion | Basisadresse | Relocs | Läufe (neuer Seed) | `INT3`-Traps | Mismatches | Callee-Saved OK | Laufzeit (Orig+Patch) |
|---|---|---:|---:|---:|---:|---|---:|
| `cff_bitwise` | `0x180000000` | `0` | `5.000` | `0` | `0` | `True` | `284.87 ms` |
| `cff_bitwise` | `0x300000000` | `24` | `5.000` | `0` | `0` | `True` | `284.72 ms` |
| `cff_mix` | `0x180000000` | `0` | `5.000` | `0` | `0` | `True` | `469.81 ms` |
| `cff_mix` | `0x300000000` | `24` | `5.000` | `0` | `0` | `True` | `467.47 ms` |

Insgesamt **`20.000`** geprüfte Ausführungen gegen das Original (je `5.000` neue Eingaben je Funktion und Basisadresse) ohne einzigen Trap-Treffer oder Rückgabewert-Unterschied. Alle 8 nichtflüchtigen Register (`RBX`, `RBP`, `RDI`, `RSI`, `R12..R15`) und `RSP == rsp_start + 8` bleiben erhalten.

## 5. Negativtest (Live-Block mit `0xCC`)

Aus dem dynamischen Profiling von `cff_bitwise` wurden die ausschließlich bei `flag == 0` erreichten Blöcke ermittelt (`['B4', 'B5', 'B13', 'B14']`). In einer zweiten temporären Kopie wurde `B4` (`0x180001b86..0x180001bbd`, `55 B`) mit `0xCC` belegt:

| Feld | Wert |
|---|---|
| Funktion / Zielblock | `cff_bitwise` / `B4` (`0x180001b86..0x180001bbd`, `55 B`) |
| Gegenbeispiel-Eingabe | `("0x12345678", "0x9abcdef0", 0)` |
| Ergebnis | `trap_hit=True`, `intno=3`, `trap_va=0x180001b86`, `in_target_block=True` |

## 6. Grenzen & Verifikation

- **Statisch vs. dynamisch:** Unbesuchte Blöcke sind ein empirischer Beweis relativ zur getesteten Eingabeverteilung; das `0xCC`-Trapping dient daher gezielt als ausführbare Laufzeit-Schutzbehauptung („Dead-Code-Guard“) statt als ungeprüftes Löschen.
- **Unittests & Hygiene:** [test_cff_dead_patcher.py](test_cff_dead_patcher.py) prüft den kompletten `5.000`-Lauf, `--out`/`--seed`/`--no-venv` sowie per `ast`, dass keine hartcodierten Köder-Adressen oder Block-Labels (`B24`, `B28`, `B32`) im Code stecken.
- **Übersicht:** Siehe [README.md](README.md).
