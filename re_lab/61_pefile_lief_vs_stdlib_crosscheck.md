# 61 – Kreuzvalidierung: Stdlib-PE64-Parser vs. `pefile` und `LIEF` (15 DLLs)

Dieser Bericht dokumentiert **Wave 21 (`re-pefile-lief-crosscheck`)** des RE-Labors: [`pe_parsers_crosscheck.py`](pe_parsers_crosscheck.py) validiert unsere vier reinen Python-3-Stdlib-PE64-Parser ([`pe_metadata_triage.py`](pe_metadata_triage.py), [`pe_exception_pdata_analyzer.py`](pe_exception_pdata_analyzer.py), [`pe_rsrc_parser_and_emu.py`](pe_rsrc_parser_and_emu.py), [`pe_integrity_and_clone_cluster.py`](pe_integrity_and_clone_cluster.py)) unabhängig gegen **`pefile 2024.8.26`** und **`LIEF 1.0.0-d05b3499b`** aus der Projekt-`.venv` über den **festen Bestand der 15 eigenen Windows-DLLs** (Stand Welle 19, kein `glob`/`rglob`).

> **Abgrenzung:** Rein eigene DLLs (alle Altmodule & `.venv/` nur lesend). Kein VMProtect-Disassembly, kein `pip install`, keine `__pycache__`/`*.pyc` außerhalb `.venv/`.

---

## 1. Gesamtergebnis & geprüfte Felder

- **Übereinstimmung Struktur (Stdlib == `pefile` == `LIEF`):** **`15 / 15` DLLs (`0` Mismatches)**
- **Übereinstimmung Mandiant-`Imphash` (`pe_metadata_triage.py` == `pefile.get_imphash()`):** **`15 / 15` DLLs (`0` Abweichungen)**
- **Geprüfte Felder (18 + Section-Tuples + `Imphash`):**
  1. Header: `ImageBase`, `AddressOfEntryPoint`, `SizeOfImage`, `CheckSum` (`stored`, `computed`, `valid` inkl. `pefile.generate_checksum()` / `verify_checksum()` / `lief.compute_checksum()`), `NumberOfSections`, sowie sämtliche Section-Tuples `(name, VA, VirtualSize, PointerToRawData, SizeOfRawData, Characteristics)`.
  2. Importe: DLL-Anzahl, Funktions-Anzahl, Mandiant-`Imphash` (MD5).
  3. Exporte & Spezial-Directories: Export-Anzahl, Forwarder (`toy_fwd_proxy.dll`), Delay-Import (`Entry 13`), TLS-Callbacks (`toy_tls_demo.dll`), `.pdata`-Einträge & `UNW_FLAG_EHANDLER` (`toy_eh_demo.dll`), `.rsrc`-Blätter (`toy_rsrc_demo.dll`), `.reloc` `DIR64`-Zählung.

---

## 2. Vergleichsmatrix aller 15 DLLs (`--summary`)

| DLL | Status | `secs` | `imp` (DLL/Fn) | `exp` / `fwd` | `dly` | `tls` | `pdata` / `eh` | `rsrc` | `DIR64` | Mandiant-`Imphash` (MD5) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| [`vmp_c_demo.dll`](../vmp_c_demo.dll) | `OK` | `20` | `8/39` | `10/0` | `0` | `2` | `49/0` | `0` | `24` | `3291a8e71332678895960885d17cc110` |
| [`vmp_c_demo_sdk.dll`](../vmp_c_demo_sdk.dll) | `OK` | `20` | `9/41` | `10/0` | `0` | `2` | `49/0` | `0` | `24` | `0357fb5edf2e5fe3be123286837b0479` |
| [`toy_stack_vm.dll`](toy_stack_vm.dll) | `OK` | `20` | `6/27` | `8/0` | `0` | `2` | `45/0` | `0` | `24` | `50978d96003b39f1fc0cbea5dacee1f1` |
| [`toy_reg_vm.dll`](toy_reg_vm.dll) | `OK` | `20` | `6/27` | `6/0` | `0` | `2` | `42/0` | `0` | `24` | `50978d96003b39f1fc0cbea5dacee1f1` |
| [`obf_bench.dll`](obf_bench.dll) | `OK` | `20` | `6/27` | `6/0` | `0` | `2` | `43/0` | `0` | `24` | `50978d96003b39f1fc0cbea5dacee1f1` |
| [`api_hash_demo.dll`](api_hash_demo.dll) | `OK` | `20` | `6/27` | `5/0` | `0` | `2` | `41/0` | `0` | `24` | `50978d96003b39f1fc0cbea5dacee1f1` |
| [`toy_packed_demo.dll`](toy_packed_demo.dll) | `OK` | `21` | `6/27` | `4/0` | `0` | `2` | `40/0` | `0` | `24` | `50978d96003b39f1fc0cbea5dacee1f1` |
| [`toy_vm_with_api_demo.dll`](toy_vm_with_api_demo.dll) | `OK` | `20` | `6/30` | `3/0` | `0` | `2` | `39/0` | `0` | `24` | `584681d48f13afb13f7b379756d21a12` |
| [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) | `OK` | `20` | `6/27` | `2/0` | `0` | `2` | `40/0` | `0` | `28` | `50978d96003b39f1fc0cbea5dacee1f1` |
| [`toy_dynload_demo.dll`](toy_dynload_demo.dll) | `OK` | `20` | `6/27` | `2/0` | `0` | `2` | `38/0` | `0` | `24` | `50978d96003b39f1fc0cbea5dacee1f1` |
| [`toy_tls_demo.dll`](toy_tls_demo.dll) | `OK` | `20` | `6/27` | `2/0` | `0` | **`4`** | `41/0` | `0` | `26` | `50978d96003b39f1fc0cbea5dacee1f1` |
| [`toy_fwd_provider.dll`](toy_fwd_provider.dll) | `OK` | `20` | `6/27` | `2/0` | `0` | `2` | `38/0` | `0` | `24` | `50978d96003b39f1fc0cbea5dacee1f1` |
| [`toy_fwd_proxy.dll`](toy_fwd_proxy.dll) | `OK` | `21` | `6/30` | `3/`**`2`** | **`1`** | `2` | `41/0` | `0` | `27` | `6e6b41a254a7759a57e38e6ebea521cc` |
| [`toy_eh_demo.dll`](toy_eh_demo.dll) | `OK` | `20` | `6/27` | `4/0` | `0` | `2` | `41/`**`1`** | `0` | `24` | `50978d96003b39f1fc0cbea5dacee1f1` |
| [`toy_rsrc_demo.dll`](toy_rsrc_demo.dll) | `OK` | `21` | `6/31` | `2/0` | `0` | `2` | `38/0` | **`4`** | `24` | `b428ff0ac9096de9131decdd434c4d5c` |

> **Imphash-Gruppierung:** `10` DLLs teilen sich denselben MinGW-Standard-Imphash (`50978d96003b39f1fc0cbea5dacee1f1`), die übrigen `5` DLLs (`vmp_c_demo`, `vmp_c_demo_sdk`, `toy_vm_with_api_demo`, `toy_fwd_proxy`, `toy_rsrc_demo`) tragen jeweils einen eindeutigen Fingerprint — alle `15/15` bit-identisch zu `pefile.get_imphash()`.

---

## 3. Ehrliche Bibliotheks-Unterschiede & Besonderheiten

1. **`LIEF 1.0.0` überspringt `.pdata`/`.xdata` per Default:** In `lief.PE.ParserConfig.default_conf()` ist `parse_exceptions = False`. Ohne explizites `cfg.parse_exceptions = True` liefert `binary.exceptions` `0` Einträge auf sämtlichen DLLs. Mit aktiviertem Flag stimmen alle `15/15` `.pdata`-Zählungen und `toy_eh_demo.dll` (`EHANDLER` @ `0x14c0..0x14f4 → 0x1517`) exakt mit Stdlib und `pefile` überein.
2. **`LIEF 1.0.0` Delay-Import-Warnung auf `toy_fwd_proxy.dll`:** Beim Parsen von `Entry d` (`dlltool --output-delaylib`) gibt LIEF die C++-Warnung `Delay imports parsing failed or incomplete ('read_error')` aus, liefert aber trotzdem den vollständigen Eintrag `toy_fwd_provider.dll!prov_hash_u32` (`delay_import_count = 1`). In [`pe_parsers_crosscheck.py`](pe_parsers_crosscheck.py) wird `lief.logging.disable()` gesetzt, damit `--json`-Stdout sauber bleibt; der Hinweis erscheint strukturiert in `notes[]`.
3. **`LIEF 1.0.0` besitzt kein eingebautes Mandiant-`Imphash`:** Der `Imphash`-Abgleich erfolgt daher zwischen [`pe_metadata_triage.py`](pe_metadata_triage.py) und `pefile.get_imphash()`.
4. **`pefile 2024.8.26` und `UNWIND_INFO`:** `pefile` benennt das dritte `RUNTIME_FUNCTION`-Feld `UnwindData` und dekodiert `UNW_FLAG_EHANDLER` nicht automatisch als High-Level-Attribut; der Crosscheck liest dazu das 1-Byte-`ver_flags`-Headerfeld an `UnwindData`.
5. **Fazit:** Unsere reinen Stdlib-Parser aus Welle 15–19 sind über alle 15 PE32+-Artefakte hinweg vollständig konsistent mit zwei unabhängigen Industrie-Bibliotheken – bei gleichzeitig null externen Laufzeitabhängigkeiten.

---

## 4. CLI, Tests & Reproduktion

[`pe_parsers_crosscheck.py`](pe_parsers_crosscheck.py) delegiert beim Aufruf unter System-`python3` automatisch an `.venv/bin/python -B` (sofern `pefile`/`lief` dort installiert sind). [`test_pe_crosscheck.py`](test_pe_crosscheck.py) läuft sauber unter `run_all_re_tests.py` (`2/2 OK`, `3.323s`; `unittest.skipUnless` falls `.venv` fehlt).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_parsers_crosscheck.py --summary
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_parsers_crosscheck.py --dll re_lab/toy_fwd_proxy.dll --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_crosscheck.py -v
```
