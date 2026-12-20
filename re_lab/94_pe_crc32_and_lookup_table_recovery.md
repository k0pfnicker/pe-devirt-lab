# 94 — `.rdata`-Lookup-Tabellen-, Konstanten-Fingerprinting & Unicorn-2-Prüfung

Diese Einheit ergänzt das RE-Lab um einen generischen Scanner für eingebettete Standard- und Near-Match-Lookup-Tabellen in `.rdata` sowie Hash-/Krypto-Konstanten in `.text` ([pe_rdata_table_scanner.py](pe_rdata_table_scanner.py), `.venv/` gemäß [requirements-re.txt](requirements-re.txt)). Die eigene, harmlose Test-DLL ([toy_tables_demo.c](toy_tables_demo.c) / [toy_tables_demo.dll](toy_tables_demo.dll)) vereint `CRC32`, `CRC32C`, eine gezielt **1-Bit-modifizierte `CRC32`-Variante**, `Base64` sowie eine `1 KB`-Köder-Tabelle (`decoy_fp=0`).

> **Abgrenzung:** Rein eigene harmlose Demo-DLLs, kein `glob()`/`rglob()`, kein VMProtect-Disassembly, keine offensiven APIs und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [toy_tables_demo.c](toy_tables_demo.c) | C-Quelle mit `CRC32_IEEE_TBL`, `CRC32C_CASTAGNOLI_TBL`, `CRC32_MOD_TBL` (`[206] ^= 1`), `BASE64_ALPHABET` und `1 KB` `DECOY_RANDOM_TBL` |
| [toy_tables_demo.dll](toy_tables_demo.dll) | Mit `x86_64-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Werror -Wl,--image-base,0x180000000` gebaute PE64-DLL (`110.788 B`, `CheckSum=0x0001b352`, `clean=True`, `reloc_dir64=24`, `anomalies=[]`) |
| [pe_rdata_table_scanner.py](pe_rdata_table_scanner.py) | Algorithmischer `.rdata`-Tabellenscanner (0 hartcodierte 256-Wort-Blobs) + Capstone-5 `.text`-Konstantenscanner + Unicorn-2-Verifikation, automatische `.venv/bin/python -B`-Delegation |
| [test_rdata_tables.py](test_rdata_tables.py) | Stdlib-`unittest`-Suite (`2` Tests: 4-DLL-Scan + `decoy_fp=0` + Unicorn-Vektoren, PE-Integrität + `0 glob/rglob` + `--no-venv`) |
| `94_pe_crc32_and_lookup_table_recovery.md` | Dieser Bericht |

```bash
# Kompaktbericht über alle 4 festen DLLs inkl. Unicorn-2-Prüfung
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_rdata_table_scanner.py --summary

# JSON-Bericht inkl. Diff-Masken und Sample-RVAs
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_rdata_table_scanner.py --summary --json

# Einzelne DLL direkt im Projekt-Venv ohne Re-Exec
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B re_lab/pe_rdata_table_scanner.py --dll re_lab/toy_tables_demo.dll --no-venv --json

# Unittests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_rdata_tables.py -v
```

## 2. Gefundene `.rdata`-Tabellen (`toy_tables_demo.dll`)

Alle Referenontabellen werden zur Laufzeit aus Polynom (`0xEDB88320`, `0x82F63B78`) bzw. RFC-4648-Alphabet erzeugt. Die `1 KB` große Pseudozufalls-Ködertabelle (`DECOY_RANDOM_TBL`, `256/256` Abweichungen) erzeugt **keinen Fehlalarm (`decoy_fp=0`)**.

| Erkannter Typ | Sektion | RVA | Datei-Offset | Größe | Polynom | Exakt? | Diff-Detail |
|---|---|---|---:|---:|---|---|---|
| `CRC32_IEEE_MODIFIED` | `.rdata` | `0x44c0` | `0x24c0` | `1.024 B` | `0xedb88320` | `False` | `1` Diff: `index=206`, `expected=0x7cdcefb7`, `stored=0x7cdcefb6`, `xor_mask=0x00000001` |
| `CRC32C_CASTAGNOLI` | `.rdata` | `0x48c0` | `0x28c0` | `1.024 B` | `0x82f63b78` | `True` | — |
| `CRC32_IEEE` | `.rdata` | `0x4cc0` | `0x2cc0` | `1.024 B` | `0xedb88320` | `True` | — |
| `BASE64_ALPHABET` | `.rdata` | `0x4060` | `0x2060` | `64 B` | — | `True` | — |

## 3. Gefundene `.text`-Konstanten (Capstone 5, `detail=True`)

Über den read-only Header-Parser aus [capstone_cfg_builder.py](capstone_cfg_builder.py) und `Capstone 5` werden `X86_OP_IMM`-Konstanten über die gesamte `.text`-Sektion indiziert:

| DLL | Erkannte Konstanten (`value`, `hits`, Sample-RVA) |
|---|---|
| [toy_tables_demo.dll](toy_tables_demo.dll) | *(keine — nutzt ausschließlich `.rdata`-Tabellen)* |
| [api_hash_demo.dll](api_hash_demo.dll) | `FNV1A_32_OFFSET_BASIS` (`0x811c9dc5`, `2`, `0x1554, 0x157e`), `FNV1A_32_PRIME` (`0x1000193`, `1`, `0x1569`) |
| [toy_rsrc_demo.dll](toy_rsrc_demo.dll) | `FNV1A_32_OFFSET_BASIS` (`0x811c9dc5`, `1`, `0x14fe`), `FNV1A_32_PRIME` (`0x1000193`, `1`, `0x152b`) |
| [vmp_c_demo_sdk.dll](../vmp_c_demo_sdk.dll) | `CRC32_IEEE_POLY` (`0xedb88320`, `2`, `0x1e89, 0x1ec9`), `FNV1A_32_OFFSET_BASIS` (`0x811c9dc5`, `1`, `0x172c`), `FNV1A_32_PRIME` (`0x1000193`, `1`, `0x1785`), `FNV1A_64_OFFSET_BASIS` (`0xcbf29ce484222325`, `2`, `0x189d, 0x1963`), `FNV1A_64_PRIME` (`0x100000001b3`, `1`, `0x18a7`), `MIX_PRIME_32` (`0x9e3779b1`, `1`, `0x1b7b`) |

## 4. Live-Unicorn-2-Verifikation (`toy_tables_demo.dll` @ `0x200000000`)

Ausgeführt über [win_pe_emu_harness.py](win_pe_emu_harness.py) (`relocs_applied=24`, `null_page_mapped=False`, `callee_saved_ok=True`, `vectors_ok=True`):

| Export | Eingabe | Ergebnis (Unicorn 2) | Referenz / Hinweis |
|---|---|---|---|
| `calc_crc32` | `"123456789"` (`9 B`) | `0xcbf43926` | == `zlib.crc32` (`0xcbf43926`) |
| `calc_crc32c` | `"123456789"` (`9 B`) | `0xe3069283` | == Castagnoli-Referenz (`0xe3069283`) |
| `calc_crc32_mod` | `"123456789"` (`9 B`) | `0x075e39b8` | `!= 0xcbf43926` (Eintrag `[206] ^= 1`, direkt auf erstem Index getroffen) |
| `encode_b64` | `"RE-Lab!"` (`7 B`) | `"UkUtTGFiIQ=="` (`len=12`) | == `base64.b64encode` |
| `decoy_fold` | `0` | `0x4e021f8e` | hält `DECOY_RANDOM_TBL` lebendig (`decoy_fp=0`) |

## 5. Verifikation

- [test_rdata_tables.py](test_rdata_tables.py) prüft alle `4` Tabellen inkl. `index=206` / `xor_mask=0x00000001`, `decoy_fp=0`, `FNV-1a`- & `CRC32`-Konstanten in den Vergleichs-DLLs, Unicorn-Vektoren, PE-`CheckSum` (`clean=True`, `anomalies=[]` via [pe_integrity_and_clone_cluster.py](pe_integrity_and_clone_cluster.py)), `0 glob/rglob` sowie `--no-venv --json`.
- Übersicht: [README.md](README.md).
