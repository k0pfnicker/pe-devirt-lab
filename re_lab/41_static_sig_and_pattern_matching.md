# 41 — Defensiver YARA-artiger Wildcard- & Entropie-Signaturscanner

Dieses Dokument beschreibt [pe_yara_style_rules.py](pe_yara_style_rules.py) und die zugehörige Testsuite [test_sig_scanner.py](test_sig_scanner.py). Die Rule-Engine nutzt ausschließlich Python-3-Stdlib und importiert [../analyze_artifact.py](../analyze_artifact.py) *read-only* — rein deskriptive/defensive Regeln für **unsere eigenen Windows-x64-DLLs**, ohne Malware-/AV-Evasion-Regeln, ohne VMProtect-Disassembly und ohne `pip`-Pakete.

## 1. Regel-Engine & unterstützte Konstrukte

| Feature | Syntax / Umsetzung | Beispiel aus `BUILTIN_RULES` |
|---|---|---|
| ASCII-Strings | `{"kind": "ascii", "value": "..."}` | `"OP_LOAD_ARG"`, `"REG_OP_LOAD_IMM"`, `"PACKED_SECTION_2026"` |
| UTF-16LE-Strings | `{"kind": "utf16le", "value": "..."}` | Unit-Test in `test_sig_scanner.py` |
| Hex-Patterns mit `??`-Wildcards | Byte-Regex (`re.DOTALL`) | `BA 5A 00 00 00 B9 00 00 00 00 E8 ?? ?? ?? ??` (`call mba_xor32` in `cff_bitwise`) |
| Bedingungen | `all`, `any`, `N of`, `structural_only` | `Own_VmpDemo_SDK_Ref`: `3 of` + `import_dll` |
| Strukturelle Constraints | `section_name_prefix`, `min_raw_zero_ratio` (ohne `.bss`/`/`-DWARF), `min_entropy`, `import_dll` | `Own_Packed_PE_Structure`: `.vmp`, `raw_zero_ratio >= 0.50`, `max_section_entropy >= 7.20` |

## 2. Die 7 Regeln & gemessene Hit-Offsets

| Regel | Kategorie | Bedingung | Schlüsseltreffer (Beispiele / Datei-Offsets) |
|---|---|---|---|
| `Own_ToyStackVM_DLL` | `lab_vm` | `all` (5/5) | `OP_LOAD_ARG` (`0x2868`, `0x649c`), `OP_ROTL32` (`0x28cb`, `0x6517`), `h_mix_xor` (`0x2b42`), `h_mix_add` (`0x2b72`), `vm_opcode_len` (`0x3ad2`) |
| `Own_ToyRegVM_DLL` | `lab_vm` | `all` (4/4) | `REG_OP_LOAD_IMM` (`0x24f0`), `REG_OP_SUB` (`0x2516`), `h_mix_pair` (`0x26a4`), `reg_vm_exec` (`0x3487`) |
| `Own_ObfBench_CFF_DLL` | `lab_bench` | `all` (4/4) | `h_cff_seed` (`0x111c`, mit `??`-Wildcards), `cff_bitwise` (`0x4072`), `cff_mix` (`0x407e`), `mba_mix` (`0x40aa`) |
| `Own_ApiHash_Demo_DLL` | `lab_demo` | `all` (5/5) | `h_fnv_basis` (`0xb54`, `0xb7e`), `h_fnv_prime` (`0xb69`), `h_ror13_loop` (`0xba0`), `demo_hash_fnv1a` (`0x2c84`), `demo_hash_ror13` (`0x2c94`) |
| `Own_PackedDemo_Payld` | `lab_packer` | `all` (3/3) + `.payld` | `PACKED_SECTION_2026` (`0x1e0b`), `toy_unpack_stub` (`0x2e8d`), `h_fnv_prime` (`0xaa8`), `section_name_prefix=.payld` |
| `Own_VmpDemo_SDK_Ref` | `lab_sdk_unpacked` | `3 of` (4) + `import_dll` | `MachineGuid` (`0x2edf`/`0x2ef9`), `SOFTWARE\Microsoft\Cryptography`, `fn07_fold_hwid_and_disk`, `fn01_fetch_and_store_hwid`, Import `VMProtectSDK64.dll` |
| `Own_Packed_PE_Structure` | `structural_packed` | `structural_only` | `section_name_prefix=.vmp`, `raw_zero_ratio=0.77` (`>=0.50`), `max_section_entropy=7.625`/`7.7175` (`>=7.20`) |

## 3. Vollständige Treffer-/Fehlalarm-Matrix (`--scan-repo`, 12 DLLs × 7 Regeln)

Erzeugt mit:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_yara_style_rules.py --scan-repo
```

| Datei | Größe | `maxEnt` | `rawZero` | Getroffene Regeln |
|---|---:|---:|---:|---|
| `vmp_c_demo.dll` | `135.741 B` | `6.0183` | `0.00` | `—` *(kein `VMProtectSDK64.dll`-Import)* |
| `vmp_c_demo_sdk.dll` | `137.291 B` | `6.0549` | `0.00` | **`Own_VmpDemo_SDK_Ref`** |
| `vmp_c_demo_sdk_all.dll` | `141.297 B` | `6.1572` | `0.00` | **`Own_VmpDemo_SDK_Ref`** |
| `dist_win/vmp_c_demo_sdk_protected.dll` | `1.108.992 B` | `7.6250` | `0.77` | **`Own_Packed_PE_Structure`** |
| `dist_win/vmp_c_demo_sdk_all_protected.dll` | `1.164.800 B` | `7.7175` | `0.77` | **`Own_Packed_PE_Structure`** |
| `re_lab/api_hash_demo.dll` | `103.492 B` | `6.0759` | `0.00` | **`Own_ApiHash_Demo_DLL`** |
| `re_lab/obf_bench.dll` | `108.680 B` | `5.8696` | `0.00` | **`Own_ObfBench_CFF_DLL`** |
| `re_lab/toy_nested_vm_demo.dll` | `105.242 B` | `6.0276` | `0.00` | `—` *(0 Fehlalarme)* |
| `re_lab/toy_packed_demo.dll` | `104.016 B` | `5.9052` | `0.00` | **`Own_PackedDemo_Payld`** |
| `re_lab/toy_reg_vm.dll` | `105.705 B` | `5.8923` | `0.00` | **`Own_ToyRegVM_DLL`** |
| `re_lab/toy_stack_vm.dll` | `118.502 B` | `6.0194` | `0.00` | **`Own_ToyStackVM_DLL`** |
| `re_lab/toy_vm_with_api_demo.dll` | `105.616 B` | `6.0596` | `0.00` | `—` *(0 Fehlalarme)* |

**Bilanz:** `7/7` Regeln exakt, **`0` False Positives** und **`0` False Negatives** über alle 12 eigenen Windows-x64-DLLs. Insbesondere lösen `toy_packed_demo.dll` und `toy_vm_with_api_demo.dll` trotz identischer FNV-1a-32-Konstanten (`0x811c9dc5`, `0x01000193`) **nicht** `Own_ApiHash_Demo_DLL` aus, weil die `all`-Regel zusätzlich die `ROR13`-Schleife und Export-Namen verlangt.

## 4. Byte-Signaturen vs. Struktur-Regeln & Grenzen

- **Fragilität von Byte-/Import-Signaturen nach `Pack=1`:** In `dist_win/vmp_c_demo_sdk_protected.dll` und `dist_win/vmp_c_demo_sdk_all_protected.dll` schlägt `Own_VmpDemo_SDK_Ref` **bewusst nicht** mehr an: Die Original-Sections (`.text`, `.rdata`, `.idata`) sind gepackt (`raw_size == 0`), der Import `VMProtectSDK64.dll` entfällt, und Klartext-Strings liegen nicht mehr unkomprimiert vor.
- **Robustheit struktureller Regeln:** `Own_Packed_PE_Structure` erkennt beide geschützten Artefakte rein anhand von Section-Layout (`raw_zero_ratio = 0.77`), hoher Entropie (`7.625` / `7.7175` vs. `5.87..6.16` bei allen 10 ungeschützten DLLs) und Präfix `.vmp`.
- **Grenze bei Umbenennung:** Würde ein Schutzlauf die Section-Präfixe per `OnAfterSaveFile` umbenennen, entfiele `section_name_prefix=.vmp` — übrig blieben dann reine Pack-Heuristiken (`min_raw_zero_ratio` + `min_entropy`), die keine Tool-Familie mehr eindeutig belegen, sondern nur noch „wahrscheinlich gepackt“ anzeigen.
- **Abdeckung:** Reine Byte-Signaturen auf `vmp_c_demo_sdk.dll` profitieren zudem davon, dass `objdump`/Header-Exportnamen vorhanden sind; nach Stripping oder Verschlüsselung greift erst die Kombination aus struktureller Analyse und Emulation/Unpacking (vgl. [22_custom_winpe_packer_and_oep_dump.md](22_custom_winpe_packer_and_oep_dump.md)).

## 5. Verifikation

Testlauf:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_sig_scanner.py -v
```

Geprüft werden `??`-Hex-Wildcards, UTF-16LE-Matching, `all`/`any`/`N of`-Bedingungen, die exakte `0 False Positives`-Matrix über alle eigenen Repo-DLLs sowie die CLI-Modi `--scan`, `--scan-repo` und `--json`.
