# 80 – 15-DLL Sliding-Window-Entropie-, Chi²-, Byte-Klassen- & Code-Cave-Atlas

Dieses Dokument beschreibt **RE-Lab Welle 27 (`re-pe-obf-score-refresh-and-sync`)**: [`pe_section_entropy_atlas.py`](pe_section_entropy_atlas.py) berechnet rein mit der **Python-3-Standardbibliothek** (`0 glob/rglob`, alle DLLs read-only) über die feste Liste der **15 eigenen W19-DLLs** pro Section sowie über gleitende 256-Byte-Fenster (`stride=128 B`):

- **Shannon-Entropie** (`whole`, `min`, `avg`, `max` inkl. Peak-RVA),
- **Chi²-Zufälligkeitswert** gegen Gleichverteilung (`0.0` = perfekt uniform),
- **Byte-Klassen-Anteile** (`zero`, `ascii_printable`, `high_byte_or_code`),
- **Ausführbare Code-Caves** (`0x00`/`0x90`/`0xCC`-Slack `>= 16 B` hinter `VirtualSize` sowie eingebettete Läufe in `.text`).

## 1. CLI-Verwendung

```bash
# Kompakte 15-DLL-Tabelle inkl. aller Trailing-Slack-Caves in .text
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_section_entropy_atlas.py --summary --caves

# Konfigurierbare Fenster- & Mindest-Cave-Größe oder JSON
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_section_entropy_atlas.py --window 128 --min-cave 32 --summary
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_section_entropy_atlas.py --json

# Unit-Tests (inkl. synthetischer Verteilungs- & Cave-Checks)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_entropy_atlas.py -v
```

## 2. 15-DLL-Gesamtübersicht (`window=256 B`, `min_cave=16 B`)

- **Globaler Peak (ungeschützte Quellen):** `vmp_c_demo.dll:.text` (`sec_H = 6.0183`, `win_max = 5.9943 @ 0x2180`, `χ² = 130930.4`). Zum Vergleich erreichen die VMProtect-geschützten Artefakte aus `dist_win/` in `.vmp2` `H = 7.6250` bzw. `7.7175` (siehe Projekt-[`README.md`](../README.md)).
- **Ausführbare Code-Caves gesamt:** **`18` Caves (`3.942 B`)** über `14/15` DLLs (`toy_vm_with_api_demo.dll`: `0` Caves `>= 16 B`).

| DLL | Secs | Peak-Section | `SecH` | `WinMax` (`256 B`) | `Chi²` | Exec-Caves (B) |
|---|---:|---|---:|---:|---:|---:|
| `vmp_c_demo.dll` | `20` | `.text` | `6.0183` | `5.9943` | `130930.4` | `2 (488)` |
| `vmp_c_demo_sdk.dll` | `20` | `.text` | `6.0549` | `5.9588` | `123460.3` | `2 (392)` |
| [`toy_stack_vm.dll`](toy_stack_vm.dll) | `20` | `.text` | `6.0194` | `5.8780` | `107700.1` | `1 (368)` |
| [`toy_reg_vm.dll`](toy_reg_vm.dll) | `20` | `.text` | `5.8923` | `5.8790` | `108314.9` | `2 (463)` |
| [`obf_bench.dll`](obf_bench.dll) | `20` | `.text` | `5.7767` | `5.8933` | `150153.0` | `1 (208)` |
| [`api_hash_demo.dll`](api_hash_demo.dll) | `20` | `.text` | `6.0759` | `5.8707` | `62664.4` | `1 (48)` |
| [`toy_packed_demo.dll`](toy_packed_demo.dll) | `21` | `.text` | `5.9052` | `5.9095` | `78055.9` | `2 (247)` |
| [`toy_vm_with_api_demo.dll`](toy_vm_with_api_demo.dll) | `20` | `.text` | `6.0596` | `5.8769` | `70770.2` | `0 (0)` |
| [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) | `20` | `.text` | `6.0276` | `5.8933` | `81605.9` | `1 (208)` |
| [`toy_dynload_demo.dll`](toy_dynload_demo.dll) | `20` | `.text` | `5.7160` | `5.8627` | `113600.2` | `1 (496)` |
| [`toy_tls_demo.dll`](toy_tls_demo.dll) | `20` | `.text` | `5.9481` | `5.8769` | `73373.1` | `1 (144)` |
| [`toy_fwd_provider.dll`](toy_fwd_provider.dll) | `20` | `.text` | `5.8299` | `5.8780` | `89279.4` | **`1 (368)`** |
| [`toy_fwd_proxy.dll`](toy_fwd_proxy.dll) | `21` | `.text` | `5.9941` | `5.8779` | `87859.8` | `1 (128)` |
| [`toy_eh_demo.dll`](toy_eh_demo.dll) | `20` | `.text` | `5.9786` | `5.8707` | `72708.9` | `1 (176)` |
| [`toy_rsrc_demo.dll`](toy_rsrc_demo.dll) | `21` | `.text` | `5.9020` | `5.8780` | `78782.6` | `1 (208)` |

## 3. Vergleich charakteristischer Sections (Byte-Klassen & Fenster)

| DLL : Section | RVA | `VS / Raw` | `H` | `Win (min/avg/max)` | `Chi²` | `zero / ascii / code` |
|---|---|---|---:|---|---:|---|
| `vmp_c_demo_sdk.dll:.text` | `0x1000` | `9376 / 9728` | `6.0549` | `0.00 / 5.15 / 5.96` | `123460.3` | `0.20 / 0.31 / 0.48` |
| `vmp_c_demo_sdk.dll:.rdata` | `0x5000` | `1912 / 2048` | `3.9733` | `0.73 / 3.23 / 5.00` | `117163.2` | `0.47 / 0.49 / 0.04` |
| `vmp_c_demo_sdk.dll:.data` | `0x4000` | `112 / 512` | `0.3225` | `0.00 / 0.19 / 0.57` | `121055.0` | `0.96 / 0.01 / 0.03` |
| `toy_packed_demo.dll:.payld` *(ungepackt)* | `0x4000` | `256 / 512` | `1.7931` | `0.00 / 1.05 / 3.16` | `86928.0` | `0.82 / 0.15 / 0.03` |
| `toy_rsrc_demo.dll:.rsrc` | `0xc000` | `1400 / 1536` | `3.8616` | `1.80 / 3.52 / 5.09` | `103243.3` | `0.51 / 0.44 / 0.05` |

> **Querverweis `.payld`:** Im ungepackten Quell-Artefakt liegt das 256-B-Fenster von `.payld` bei `win_max = 3.1589` — exakt derselbe Zielwert, auf den [72_unicorn_oep_unpack_and_rebuild_pipeline.md](72_unicorn_oep_unpack_and_rebuild_pipeline.md) nach dem Live-Entschlüsseln von `7.2556` zurückfällt.

## 4. Trailing-Slack-Code-Caves in `.text` (`14` Sections, alle `0x00`)

| DLL | Cave-RVA | Raw-Offset | Größe (B) | Abgleich |
|---|---|---|---:|---|
| **`toy_fwd_provider.dll`** | **`0x2490`** | **`0x1a90`** | **`368`** | exakt wie in [58_pe_code_cave_detour_and_patch_verify.md](58_pe_code_cave_detour_and_patch_verify.md) |
| `toy_dynload_demo.dll` | `0x2610` | `0x1c10` | `496` | größter Trailing-Slack-Cave im Bestand |
| `vmp_c_demo.dll` | `0x3440` | `0x2a40` | `448` | — |
| `toy_reg_vm.dll` | `0x2a50` | `0x2050` | `432` | — |
| `toy_stack_vm.dll` | `0x2e90` | `0x2490` | `368` | — |
| `vmp_c_demo_sdk.dll` | `0x34a0` | `0x2aa0` | `352` | — |
| `obf_bench.dll`, `toy_packed_demo.dll`, `toy_nested_vm_demo.dll`, `toy_rsrc_demo.dll` | `0x3730` / `0x2530` / `0x2930` / `0x2530` | `0x2d30` / `0x1b30` / `0x1f30` / `0x1b30` | `208` | je `208 B` |
| `toy_eh_demo.dll` / `toy_tls_demo.dll` / `toy_fwd_proxy.dll` / `api_hash_demo.dll` | `0x2550` / `0x2570` / `0x2b80` / `0x25d0` | `0x1b50` / `0x1b70` / `0x2180` / `0x1bd0` | `176 / 144 / 128 / 48` | — |

## 5. Synthetische Selbsttests & Welle-26-Querverweise

- [`test_pe_entropy_atlas.py`](test_pe_entropy_atlas.py) prüft u. a.: `all-zero` (`H = 0.0`, `χ² = 65280.0`, `zero = 1.0`), `uniform 256 B` (`H = 8.0`, `χ² = 0.0`), einen eingebetteten `64 B` `0x90`-Cave (`rva = 0x1064`) sowie einen synthetischen PE32+-Header mit `128 B` Trailing-Slack.
- Welle-26-Berichte jetzt im Index ([`re_lab/README.md`](README.md)): [75_unicorn_auto_dumped_vm_to_ir.md](75_unicorn_auto_dumped_vm_to_ir.md) (Unicorn-2 VM-Devirt- & Z3-Bridge) und [76_unicorn_pe_loader_tls_eh_rsrc_fwd.md](76_unicorn_pe_loader_tls_eh_rsrc_fwd.md) (einheitlicher Unicorn-2 PE64-Lifecycle-Harness).
