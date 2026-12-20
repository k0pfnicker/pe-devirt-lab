# 72 – End-to-End Unicorn-2 Unpack-, OEP-Dump-, PE-Rebuild- & Re-Emulations-Pipeline (`unicorn_unpack_pipeline.py`)

Dieses Dokument beschreibt **RE-Lab Welle 25 (`re-unicorn-packer-and-dump`)**: Die durchgängige End-to-End-Pipeline [`unicorn_unpack_pipeline.py`](unicorn_unpack_pipeline.py) samt Testsuite [`test_unicorn_unpack_pipeline.py`](test_unicorn_unpack_pipeline.py). Auf Basis unserer eigenen, unveränderten Demo-DLL [`toy_packed_demo.dll`](toy_packed_demo.dll) verbindet sie **Unicorn 2.1.4** (`UC_HOOK_MEM_WRITE`), [`win_pe_packer_sim.py`](win_pe_packer_sim.py), [`win_pe_rebuilder.py`](win_pe_rebuilder.py), **`pefile`**, [`pe_integrity_and_clone_cluster.py`](pe_integrity_and_clone_cluster.py) und [`capstone_cfg_builder.py`](capstone_cfg_builder.py) in einem einzigen, spurlosen `TemporaryDirectory`-Lauf.

---

## 1. Pipeline-Ablauf

```mermaid
flowchart LR
    A["toy_packed_demo.dll (read-only)"] --> B["Pack .payld (TempDir)"]
    B --> C["Unicorn 2 @ 0x200000000 + UC_HOOK_MEM_WRITE"]
    C --> D["Live-RAM-Dump -> win_pe_rebuilder @ 0x180000000"]
    D --> E["pefile + pe_integrity Audit"]
    E --> F["Capstone-5 CFG (ohne objdump)"]
    F --> G["Re-Emu @ 0x180000000 & 0x300000000 (0xbe4bcb10)"]
```

---

## 2. Entropie-, Dump-, Rebuild- & Integritäts-Ergebnisse

| Stufe | Werkzeug / Prüfung | Konkretes Messergebnis |
|---|---|---|
| **1. Packen (TempDir)** | [`win_pe_packer_sim.py`](win_pe_packer_sim.py) | `.payld` (`256 B`), Entropie `3,1589` → **`7,2556`**, Klartext-Marker `1` → **`0`** |
| **2. Unicorn-2 Live-Unpack** | `UC_HOOK_MEM_WRITE` @ `0x200004000..0x200004100` | **`256` Writes / `256 B`** unique, Entropie **`7,2556` → `3,1589`** (`Δ = -4,0967`), Marker **`0` → `1`**, `stub_fnv1a == verify_fnv1a == 0xbe4bcb10` |
| **3. Disk-PE64-Rebuild** | [`win_pe_rebuilder.py`](win_pe_rebuilder.py) | `SizeOfImage` `0x23000` → **`0xe000` (`57.344 B`)**, Dateigröße **`14.848 B`**, **`12`** Runtime-Sections behalten, **`9`** Debug-Sections gedroppt, **`27`** IAT-Slots wiederhergestellt, **`24`** `DIR64` zurückgerechnet, `CheckSum = 0x0000f4b3`, `6/6` Directories `True` |
| **4. `pefile`-Validierung** | `pefile 2024.8.26` | `ImageBase = 0x180000000`, `stored == calculated == 0xf4b3` (**`checksum_valid = True`**), `12` Sections, `4` Exports, `6` Import-DLLs, `24` `DIR64`-Relocs |
| **5. Integritäts-Audit** | [`pe_integrity_and_clone_cluster.py`](pe_integrity_and_clone_cluster.py) | **`clean = True`**, **`error_count = 0`**, **`anomalies = []`**, `checksum_ok = True` |
| **6. Capstone-5-CFG (`objdump`-frei)** | [`capstone_cfg_builder.py`](capstone_cfg_builder.py) | `toy_verify_checksum`: `17` Insns, `6` Blocks, `8` Edges, `CC = 4`, `1` Loop; `toy_unpack_stub`: `30` Insns, `7` Blocks, `9` Edges, `CC = 4`, `1` Loop |
| **7. Duale Re-Emulation** | Unicorn 2 @ `0x180000000` & `0x300000000` | Beide **`0xbe4bcb10`**, `relocs_applied = 24`, `callee_saved_ok = True`, SHA-256 **`9c9c5de37c3da390…0d28c5c`** (`0,11 ms` / `0,10 ms`) |
| **8. Quell-DLL-Schutz** | SHA-256-Gegenprobe | `source_dll_unchanged = True` |

---

## 3. Speedup vs. Pure-Python (`--compare-stdlib`) & Negativtest

| Metrik | Pure-Python ([`win_pe_packer_sim.py`](win_pe_packer_sim.py)) | Unicorn 2.1.4 (`hooked` / `warm`) | Speedup | Parität |
|---|---:|---:|---:|---|
| **`toy_unpack_stub` (`5.143` Schritte)** | **`46,52 ms`** *(gesamt `67,70 ms`)* | **`0,6702 ms`** / **`0,0876 ms`** | **`69,4×`** *(hooked)* / **`531,1×`** *(warm)* | **`SHA-256` `True`** |

*(Hinweis: Im ersten Lauf lagen `stdlib_stub` bei `47,85 ms` vs. `0,725 ms` / `0,094 ms` = `66,0×` / `509,0×`; alle Läufe liefern bit-identische `SHA-256`-Werte.)*

### Negativtest (1-Byte-Tamper im gepackten `.payld`)

In einer temporären Kopie wird Byte `0` von `.payld` (`File-Offset 0x1e00`) gekippt (`0xa4 -> 0xa5`, PE-`CheckSum` nachgezogen):
- `stub_fnv1a`: **`0xdcee8a31`** statt **`0xbe4bcb10`** (`crc_mismatch = True`)
- `sha256_mismatch`: **`True`** → **`tamper_detected = True`** (Quell-DLL unverändert).

---

## 4. CLI & Tests

```bash
# Vollstaendige Pipeline inkl. Pure-Python-Laufzeitvergleich
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_unpack_pipeline.py --compare-stdlib

# JSON-Export oder Ablage der Artefakte in eigenem Verzeichnis
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_unpack_pipeline.py --compare-stdlib --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_unpack_pipeline.py --out-dir /tmp/my_unpack_test

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_unpack_pipeline.py -v
```
