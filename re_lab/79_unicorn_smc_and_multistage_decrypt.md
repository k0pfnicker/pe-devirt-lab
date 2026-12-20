# 79 — Unicorn-2 Write-Epoch- & Wipe-Dumper für 2-Stage Rolling-Key-Daten

Diese Einheit demonstriert an einer eigenen, vollständig harmlosen PE64-Daten-Demo ([toy_multistage_demo.c](toy_multistage_demo.c) / [toy_multistage_demo.dll](toy_multistage_demo.dll)), warum ein naiver **Post-Mortem-RAM-Dump** ephemere Zwischenstufen verpasst — und wie ein dynamischer **Unicorn-2.1.4 Write-Epoch-Tracer** ([unicorn_multistage_tracer.py](unicorn_multistage_tracer.py), `.venv/` gemäß [requirements-re.txt](requirements-re.txt)) ohne hartcodierte `.bss`-RVAs beide Klartext-Stufen rechtzeitig sichert.

> **Abgrenzung:** Rein harmlose Datenentschlüsselung in `.bss` (`LCG-XOR` + `FNV-1a`), kein Anti-Debug, keine Evasion, kein RWX-Shellcode, kein VMProtect-Disassembly und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [toy_multistage_demo.c](toy_multistage_demo.c) | C-Quelle der 2-stufigen LCG-Rolling-Key-Daten-Demo inkl. explizitem `0x00`-Wipe von Stage 1 |
| [toy_multistage_demo.dll](toy_multistage_demo.dll) | Mit `x86_64-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Werror -Wl,--image-base,0x180000000` gebaute PE64-DLL (`106.527 B`, `CheckSum=0x000292d9`, `clean=True`, `anomalies=[]`, keine Klartext-Leaks) |
| [unicorn_multistage_tracer.py](unicorn_multistage_tracer.py) | Dynamischer Unicorn-2 Write-Epoch-Tracer (`WRITE -> READ -> ZERO_WIPE`), automatische `.venv/bin/python -B`-Delegation |
| [test_multistage_tracer.py](test_multistage_tracer.py) | Stdlib-`unittest`-Suite (`3` Tests: Epoch-Recovery + Exit-Wipe, PE-Integrität + fehlende Klartext-Leaks + `--no-venv`, AST-Prüfung ohne hartcodierte `.bss`-RVAs) |
| `79_unicorn_smc_and_multistage_decrypt.md` | Dieser Bericht |

```bash
# Kompaktbericht (delegiert automatisch an .venv/bin/python -B)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_multistage_tracer.py

# JSON-Bericht inkl. vollständiger Epoch-Timeline und SHA-256/FNV-1a-Nachweisen
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_multistage_tracer.py --json

# Direkt im Projekt-Venv ohne Re-Exec
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B re_lab/unicorn_multistage_tracer.py --no-venv --json

# Unittests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_multistage_tracer.py -v
```

## 2. Ablaufdiagramm (Epochen & Wipe)

```mermaid
flowchart LR
    R1[".rdata G_ENC_STAGE1 (64 B, H=5.7188)"] -->|"LCG Seed 0x13579bdf"| W1["Region 0 WRITE (0x80c0..0x8100)"]
    W1 -->|"64 B FNV-1a + 4 B Seed"| RD1["READ_PEAK_SNAPSHOT (H=4.6213, Seed 0x51a7c2e9)"]
    RD1 -->|"expliziter volatile 0x00-Loop"| ZP1["ZERO_WIPE (64 B -> H=0.0000)"]
    R2[".rdata G_ENC_STAGE2 (64 B, H=5.8750)"] -->|"LCG Seed 0x51a7c2e9"| W2["Region 1 WRITE (0x8080..0x80c0)"]
    W2 -->|"64 B FNV-1a"| RD2["READ_PEAK_SNAPSHOT (H=4.1184, exit=persistent)"]
```

- **Ohne hartcodierte Puffer-RVAs:** `UC_HOOK_MEM_WRITE` und `UC_HOOK_MEM_READ` überwachen den gesamten gemappten Image-Bereich `[base, base + size_of_image)`. Zusammenhängende Byte-Schreibzugriffe derselben aktiven `WRITE`-Burst-Phase werden in `_RegionTracker`-Objekten geclustert — **ohne** benachbarte `.bss`-Puffer (`0x8080..0x80c0` und `0x80c0..0x8100`) zusammenzulegen.
- **Peak-Snapshot-Logik:** Sobald nach einer `WRITE`-Phase der erste `READ` erfolgt (oder unmittelbar vor dem ersten Überschreiben mit `0x00`), friert der Tracer den vollständigen Shadow-Zustand als `peak_snapshot` ein.
- **Unicorn-Sicherheitsrahmen:** Geladen via [win_pe_emu_harness.py](win_pe_emu_harness.py) (`loaded_base=0x200000000`, `relocs_applied=24`, `null_page_mapped=False`, `callee_saved_ok=True`). Die PE-Validierung erfolgt über [pe_integrity_and_clone_cluster.py](pe_integrity_and_clone_cluster.py).

## 3. Entropie-, Hash- & Epoch-Ergebnisse

Messlauf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_multistage_tracer.py --json` (`all_checks_ok=True`, `wall_ms=5.84 ms`):

| Stufe | Dynamische `.bss`-Range | Epochen | `R/W/Z`-Events | `H` (`.rdata` → Peak → Exit) | FNV-1a (`C == Ref`) | SHA-256 (Peak == Ref) | Epoch-Dumper | Post-Mortem RAM-Hits |
|---|---|---|---:|---|---|---|---|---:|
| **Stage 1** (`0x13579bdf`) | `0x80c0..0x8100` (`64 B`) | `WRITE -> READ -> ZERO_WIPE` | `68 R / 64 W / 64 Z` | `5.7188 → 4.6213 → 0.0000` | `0xb49238b7` | `55bdd58d...1e7a470c` | **`True`** | **`0`** (`wiped_at_exit=True`) |
| **Stage 2** (`0x51a7c2e9`) | `0x8080..0x80c0` (`64 B`) | `WRITE -> READ` | `64 R / 64 W / 0 Z` | `5.8750 → 4.1184 → 4.1184` | `0x277d128c` | `32f6b5e2...9bb58d3c` | **`True`** | **`1`** |

*(Hinweis: Bei Stage 1 werden `64` Bytes für den `FNV-1a`-Hash plus die `4` Seed-Bytes an Offset `56..59` gelesen, zusammen `68` `READ`-Events.)*

Chronologische `epoch_timeline` aus dem Lauf:

| `seq` | Ereignis | RVA / Bereich | Bytes | Entropie |
|---:|---|---|---:|---:|
| `1` | `WRITE_START` | `0x80c0` | — | — |
| `2` | `READ_PEAK_SNAPSHOT` | `0x80c0..0x8100` | `64` | `4.6213` |
| `3` | `ZERO_WIPE_START` | `0x80c0..0x8100` | `64` | `4.6213` *(vor Wipe)* |
| `4` | `WRITE_START` | `0x8080` | — | — |
| `5` | `READ_PEAK_SNAPSHOT` | `0x8080..0x80c0` | `64` | `4.1184` |

Geborgene Klartext-Vorschauen (nicht im Disk-Image enthalten — `RELAB_STAGE1_OK` / `RELAB_STAGE2_DONE` fehlen in `toy_multistage_demo.dll`!):

- **Stage 1 (`FIRST_READ_AFTER_WRITE`):** `RELAB_STAGE1_OK|CFG=ROLLING_LCG_DEMO|NEXT=STAGE2|PAD=00` (+ LE32-Seed `0x51a7c2e9` @ `+56`)
- **Stage 2 (`FIRST_READ_AFTER_WRITE`):** `RELAB_STAGE2_DONE|MODE=2STAGE_DATA_DEMO|STATE=VERIFIED_PLAIN_OK`

## 4. Negativvergleich (Epoch-Dumper vs. Post-Mortem-Dump)

Am Ende von `ms_run_demo()` durchsucht der Tracer sämtliche gemappten Regionen (Image, Heap, Stack) nach den Klartext-Markern:

| Methode | Stage 1 gefunden? | Stage 2 gefunden? | Bewertung |
|---|---|---|---|
| **Naiver Post-Mortem-RAM-Dump** *(am Funktionsende)* | **`False`** (`0` Treffer, `exit_entropy=0.0000`, `64/64` Nullbytes) | `True` (`1` Treffer) | Verpasst ephemere Zwischenstufe komplett |
| **Unicorn-2 Write-Epoch-Dumper** *(Peak vor Wipe)* | **`True`** (`sha256_match`, `fnv1a=0xb49238b7`) | **`True`** (`sha256_match`, `fnv1a=0x277d128c`) | Erfasst beide Stufen inkl. Seed-Übergabe |

## 5. Verifikation

- [test_multistage_tracer.py](test_multistage_tracer.py) prüft beide Stufen inkl. `exit_entropy == 0.0`, `post_mortem_hits_in_ram == 0`, PE-`CheckSum` (`clean=True`, `anomalies=[]`), fehlende Klartext-Leaks im Binary, `--no-venv --json` sowie per `ast`, dass keine `.bss`-RVAs (`0x8080`, `0x80c0`, `0x8100`) im Tracer hartcodiert sind.
- Übersicht: [README.md](README.md).
