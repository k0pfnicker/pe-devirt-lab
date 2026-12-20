# Master-Report & Live-Metrik-Dashboard (`re_lab/`)

> Automatisch generiert von [re_dashboard.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/re_dashboard.py) am `2026-12-20T13:54:49Z` (`10/10` Live-Collectoren `ok`, Gesamtdauer `8.874s`). Rein Python-3-Stdlib, ausschließlich eigene ungeschützte DLLs — kein VMProtect-Disassembly, keine Anti-Debug-/AV-Evasion-Tricks.

## 1. Labor-Inventar & Collector-Status

| Kennzahl | Anzahl |
| :--- | :---: |
| Berichte (`[0-9][0-9]_*.md`) | 28 |
| Werkzeuge (`*.py` ohne `test_*`) | 26 |
| Test-Suites (`re_lab/test_*.py`) | 25 |
| Eigene Windows-PE64-DLLs | 5 |
| Trace- & API-Log-Dateien (`traces/`) | 20 |
| Geliftete LLVM-IR-Dateien (`out/*.ll`) | 12 |
| Dekompilierte C11-Dateien (`out/*.c`) | 12 |
| Formale SMT-LIB2-Beweise (`out/proofs/*.smt2`) | 5 |

| Collector | Status | Laufzeit (s) |
| :--- | :---: | :---: |
| `artifacts` | `ok` | 0.901 |
| `pe_diff` | `ok` | 2.285 |
| `vm_profiler` | `ok` | 1.383 |
| `cff_merge` | `ok` | 0.473 |
| `bb_devirt` | `ok` | 1.239 |
| `all10_emu` | `ok` | 0.594 |
| `packer_roundtrip` | `ok` | 0.315 |
| `pe_rebuilder` | `ok` | 0.371 |
| `api_hash_lab` | `ok` | 0.104 |
| `smt2_equiv` | `ok` | 1.209 |

## 2. Eigene Windows-PE64-Artefakte (`analyze_artifact.py`)

| DLL | Größe (B) | `ImageBase` | `CheckSum` (gültig) | Sections | Exports | Importe (DLLs/APIs) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `vmp_c_demo_sdk.dll` | 137,291 | `0x180000000` | `0x23d9f` (`True`) | 20 | 10 | 9 / 41 |
| `toy_stack_vm.dll` | 118,502 | `0x180000000` | `0x2a8de` (`True`) | 20 | 8 | 6 / 27 |
| `obf_bench.dll` | 108,680 | `0x180000000` | `0x1c173` (`True`) | 20 | 6 | 6 / 27 |
| `toy_packed_demo.dll` | 104,016 | `0x180000000` | `0x28ae3` (`True`) | 21 | 4 | 6 / 27 |
| `api_hash_demo.dll` | 103,492 | `0x180000000` | `0x23e60` (`True`) | 20 | 5 | 6 / 27 |

## 3. Black-Box-Devirtualisierung & CFF-Multi-Trace-Merge

| Pipeline | Target | Eingangs-Schritte (`x64`) | AST (`Tree`: vor → nach) | Finale IR-Insn | C11-Body-Z. | Reduktion | `match` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `cff_multi_trace_merge.py` | `obf_cff_bitwise_merged` (3 Pfade) | 2,670 | `4,162 → 15` | **15** | — | **−99.44 %** | `True` |
| `toy_vm_x64_devirt.py` | `toy_vm_x64_pure_mix` | 3,436 | `675 → 15` | **5** | 2 | **−99.85 %** | `True` |
| `toy_vm_x64_devirt.py` | `toy_vm_x64_bitwise_merged` (3 Pfade) | 8,344 | `163 → 15` | **15** | 7 | **−99.82 %** | `True` |

## 4. VM-Interpreter-Profiling (`toy_stack_vm.dll`)

| Aufruf | `T'_x64` | `T'_vm` = `main_jt` | Fetch/Decode/Dispatch | Stack/Mem | ALU/Payload | Slicer (`raw` → Adapter) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `vm_pure_mix` | 3,436 | 53 | 75.90 % | 19.91 % | 4.19 % | 99.36 % → 889 (−74.13 %) |
| `vm_bitwise_func:0` | 2,551 | 40 | 74.17 % | 20.50 % | 5.33 % | 99.06 % → 619 (−75.74 %) |
| `vm_bitwise_func:1` | 2,856 | 45 | 74.75 % | 19.43 % | 5.81 % | — |
| `vm_bitwise_func:2` | 2,937 | 46 | 74.29 % | 20.36 % | 5.35 % | — |

## 5. Vollständige 10/10-Windows-DLL-Emulation (`vmp_c_demo_sdk.dll`)

| Profil | Exports | Schritte | API-Calls | `callee_saved_ok` | `fn06` Score | `fn10` `flags` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `default` | 10/10 | 6,710 | 36 | `True` | `95.263913` | `0x07` |
| `minimal-vm` | 10/10 | 6,653 | 36 | `True` | `44.506956` | `0x03` |
| `high-spec` | 10/10 | 6,794 | 36 | `True` | `195.979833` | `0x07` |

## 6. Formale Äquivalenzprüfung & SMT-LIB2 (`QF_BV`)

- **Gesamtstatus:** `all_proven = True` (`z3_available = False`)
- **Strukturelle AST-Normalform-Beweise:** `6/6` `True`
- **Geprüfte Funktions-Checks:** `6` (`228,285` Vektoren) · **MBA-/Opaque-Identitäten:** `10` (`755,360` Vektoren)
- **Exportierte `.smt2`-Dateien:** `5` (alle valide `QF_BV`)

## 7. Binary-Diff-Highlights (`pe_patch_and_diff.py`)

- **`vmp_c_demo.dll` vs. `vmp_c_demo_sdk.dll`:** `9/10` `identical`, Rest `patched_marker` (`fn07`).
- **`vmp_c_demo.dll` vs. `vmp_c_demo_sdk_all.dll`:** `10/10` `patched_marker`.

| Vergleich (`obf_bench.dll` / Kreuz-DLL) | `Const` | `CFG` | `Score` | Klasse |
| :--- | :---: | :---: | :---: | :--- |
| `obf_bench.dll:clean_bitwise` vs. `obf_bench.dll:mba_bitwise` | `0.000` | `0.632` | **`0.314`** | `mba_rewritten` |
| `obf_bench.dll:clean_bitwise` vs. `obf_bench.dll:cff_bitwise` | `0.000` | `0.187` | **`0.176`** | `cff_flattened` |
| `obf_bench.dll:mba_bitwise` vs. `obf_bench.dll:cff_bitwise` | `0.000` | `0.285` | **`0.336`** | `cff_flattened` |
| `obf_bench.dll:clean_mix` vs. `obf_bench.dll:mba_mix` | `0.833` | `0.430` | **`0.529`** | `mba_rewritten` |
| `obf_bench.dll:clean_mix` vs. `obf_bench.dll:cff_mix` | `0.611` | `0.118` | **`0.369`** | `cff_flattened` |
| `obf_bench.dll:mba_mix` vs. `obf_bench.dll:cff_mix` | `0.526` | `0.284` | **`0.524`** | `cff_flattened` |
| `obf_bench.dll:clean_mix` vs. `vmp_c_demo_sdk.dll:fn04_mix_disk_params` | `1.000` | `1.000` | **`1.000`** | `identical` |
| `obf_bench.dll:clean_mix` vs. `vmp_c_demo.dll:fn04_mix_disk_params` | `1.000` | `1.000` | **`1.000`** | `identical` |
| `vmp_c_demo_sdk.dll:fn04_mix_disk_params` vs. `toy_stack_vm.dll:vm_exec` | `0.120` | `0.005` | **`0.165`** | `unrelated` |
| `obf_bench.dll:clean_bitwise` vs. `vmp_c_demo_sdk.dll:fn07_fold_hwid_and_disk` | `0.000` | `0.254` | **`0.200`** | `unrelated` |

## 8. Packer-Roundtrip, PE64-Rebuilder & API-Hash-Lab

- **Packer (`toy_packed_demo.dll`):** `.payld` Entropie `3.1589 → 7.2556 → 3.1589` bits/B, Marker `1 → 0 → 1`, FNV-1a `0xbe4bcb10`, SHA-256-Parität `True`.
- **PE64-Rebuilder:** `14,848` B disk-aligned, `12` Sections, `27` IAT-Slots, `CheckSum=0x0000f4b3` (`valid=True`), `payld_sha256_match=True`, Re-Emulation `@0x180000000` & `@0x300000000` OK.
- **Stack-Strings & API-Hashing (`api_hash_demo.dll`):** `68` Funktionen gescannt, **`0`** Klartext-Treffer in `.rdata`, `2` Stack-Strings & `5` API-Hashes exakt wiederhergestellt.

*(Alle Zahlen live gemessen; kein externer Netzwerk-/Paketzugriff.)*
