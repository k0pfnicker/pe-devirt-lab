# 64 – `LIEF 1.0.0` `PE.Builder` vs. Stdlib-PE64-Rebuild & Unicorn-2-Re-Emulation

Dieser Bericht dokumentiert **Wave 22 (`re-lief-pe-rebuilder`)** des RE-Labors: [`lief_pe_manipulator_lab.py`](lief_pe_manipulator_lab.py) vergleicht unseren eigenen Stdlib-Patcher ([`pe_detour_and_patcher.py`](pe_detour_and_patcher.py)) direkt gegen **`lief.PE.Builder` (`LIEF 1.0.0-d05b3499b`)** auf einer Kopie unserer harmlosen [`toy_fwd_provider.dll`](toy_fwd_provider.dll) (Quell-DLL bleibt bit-identisch unverändert!) sowie die DataDirectory-Erhaltung auf [`toy_tls_demo.dll`](toy_tls_demo.dll), [`toy_eh_demo.dll`](toy_eh_demo.dll) und [`toy_rsrc_demo.dll`](toy_rsrc_demo.dll). Alle vier rebuilt-Varianten werden mit [`pe_integrity_and_clone_cluster.py`](pe_integrity_and_clone_cluster.py), **`pefile 2024.8.26`** und **live in Unicorn 2.1.4** (`0x200000000` **und** `0x300000000`) geprüft.

> **Abgrenzung:** Rein eigene Quell-DLLs (alle Altmodule & `.venv/` nur lesend). Default-Output ausschließlich im `TemporaryDirectory`. Kein VMProtect-Disassembly, kein `pip install`, keine `__pycache__`/`*.pyc` außerhalb `.venv/`.

---

## 1. Rebuild-Matrix (`toy_fwd_provider.dll`, `SHA-256` unverändert)

Original: `103313` B, `20` Sections, `SizeOfImage = 0x22000`, `CheckSum = 0x24e1f` (gültig), `PointerToSymbolTable = 0x12e00` (`1181` COFF-Symbole).

| Variante | Größe (B) | Secs | `SizeOfImage` | Letzte Sec | `CheckSum` (stored / calc) | `PtrToSymTab` (`COFF intact?`) | `anomalies[]` | Unicorn `0x200..` / `0x300..` |
|---|---:|---:|---|---|---|---|---|---|
| **`stdlib_patch`** | `103936` | `21` | `0x23000` | `.patch` | `0x23d0b` / `0x23d0b` (**OK**) | `0x12e00` (**`true`**) | **`[]`** (`clean=true`) | `True/True` · `True/True` |
| `lief_default` | `103825` | `21` | `0x23000` | `.liefp` | `0x24e1f` / `0x1cb9f` (**FAIL**) | `0x12e00` (**`false`**) | `CHECKSUM_MISMATCH` | `True/True` · `True/True` |
| **`lief_fixed`** | `103825` | `21` | `0x23000` | `.liefp` | `0x1cd9f` / `0x1cd9f` (**OK**) | `0x13000` (**`true`**) | **`[]`** (`clean=true`) | `True/True` · `True/True` |
| `lief_full_rebuild` | `105873` | **`23`** | `0x25000` | `.edata` | `0x24e1f` / `0x1ce15` (**FAIL**) | `0x12e00` (**`false`**) | `CHECKSUM_MISMATCH` + **`6× IMPORT_UNALIGNED_THUNK`** | `True/True` · `True/True` |

> In allen 4 Varianten wurden `prov_hash_u32` (4 Eingaben `0x12345678`, `0xdeadbeef`, `0x00000001`, `0xcafebabe`), das 25-Byte-RIP-relative Trampolin, `counter = [0, 1, 2, 3, 4]` und `callee_saved_ok = true` sowohl bei `0x200000000` als auch reloziert bei `0x300000000` in **Unicorn 2.1.4** bit-exakt bestanden (`24 DIR64`-Relocations, `2` Exporte, `38` `.pdata`-Einträge erhalten).

---

## 2. Konkrete `LIEF 1.0.0`-`PE.Builder`-Tücken (empirisch belegt)

1. **`CheckSum` wird nicht neu berechnet:** `lief.PE.Builder` übernimmt in allen Modi unverändert die alte `CheckSum` (`0x24e1f`) aus der Quell-DLL → `CHECKSUM_MISMATCH` in `pe_integrity_and_clone_cluster.py` und `pefile.verify_checksum() == False`.
2. **Veralteter COFF-`PointerToSymbolTable` (stille Symbol-Korruption):** MinGW-w64-DLLs tragen ihre COFF-Symboltabelle hinter der letzten Section (`0x12e00`). `LIEF` behandelt sie als Overlay, fügt `.liefp` (`0x200` B) bei **`0x12e00`** ein und verschiebt die COFF-Bytes intakt nach **`0x13000`** – belässt `FILE_HEADER.PointerToSymbolTable` aber bei **`0x12e00`** (zeigt nun auf Maschinencode `90 90 90 c3...`!). Unser Stdlib-Patcher vermeidet das komplett, indem `.patch` erst nach dem 512-Byte-ausgerichteten Dateiende (`0x19400`) angehängt wird.
3. **`config_t(imports=True, exports=True)` erzeugt Section-Bloat und 4-Byte-aligned ILT-Thunks:** Es entstehen `23` statt `21` Sections (`105873` B, `SizeOfImage = 0x25000`, neue `.idata`/`.edata`), und **alle 6** neu geschriebenen ILT-`OriginalFirstThunk`-RVAs (`0x2308c`, `0x230fc`, `0x23114`, `0x23124`, `0x23164`, `0x2317c`) sind nur **4-Byte-** statt 8-Byte-aligned (`IMPORT_UNALIGNED_THUNK` in PE32+!).
4. **Saubere Nachbearbeitung (`lief_fixed`):** Wer `lief.PE.Builder` im Default-Modus einsetzt, erhält erst nach zwei Post-Build-Patches (`PointerToSymbolTable += raw_delta` + `compute_pe_checksum()` aus [`pe_detour_and_patcher.py`](pe_detour_and_patcher.py)) ein zu 100 % sauberes PE32+-Artefakt (`clean = true`, `anomalies = []`).

---

## 3. DataDirectory-Erhaltung (`LIEF` Default-`config_t()`)

| Quell-DLL | `CheckSum` (orig → calc) | Exporte | `.pdata` | `DIR64` | `TLS`-CBs | `.rsrc`-Blätter | `COFF intact?` |
|---|---|---:|---:|---:|---:|---:|---|
| [`toy_tls_demo.dll`](toy_tls_demo.dll) | `0x29499` → `0x1ece2` (`FAIL`) | `2/2` OK | `41/41` OK | `26/26` OK | **`4/4` OK** | `0/0` OK | **`false`** |
| [`toy_eh_demo.dll`](toy_eh_demo.dll) | `0x1ae4f` → `0x20697` (`FAIL`) | `4/4` OK | **`41/41` OK** | `24/24` OK | `2/2` OK | `0/0` OK | **`false`** |
| [`toy_rsrc_demo.dll`](toy_rsrc_demo.dll) | `0x1c1d0` → `0x231a8` (`FAIL`) | `2/2` OK | `38/38` OK | `24/24` OK | `2/2` OK | **`4/4` OK** | **`false`** |

> **Fazit:** `LIEF 1.0.0` erhält im Default-`config_t()` sämtliche strukturellen DataDirectories (`exports`, `.pdata`, `.reloc`, `TLS`, `.rsrc`) fehlerfrei – lediglich **`CheckSum`** und **`PointerToSymbolTable`** müssen bei MinGW-PE64-DLLs zwingend nachgezogen werden (und `imports=True, exports=True` sollte ohne Not vermieden werden).

---

## 4. CLI, Tests & Reproduktion

[`lief_pe_manipulator_lab.py`](lief_pe_manipulator_lab.py) delegiert unter System-`python3` automatisch an `.venv/bin/python -B`. [`test_lief_pe_lab.py`](test_lief_pe_lab.py) prüft **1/1 End-to-End-Test (`1.029s`)** (`stdlib_patch`, `lief_default`, `lief_fixed`, `lief_full_rebuild`, `SHA-256`-Unversehrtheit, Unicorn-2 @ `0x200000000` & `0x300000000`, DataDir-Erhaltung auf allen 3 Spezial-DLLs).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/lief_pe_manipulator_lab.py
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/lief_pe_manipulator_lab.py --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_lief_pe_lab.py -v
```
