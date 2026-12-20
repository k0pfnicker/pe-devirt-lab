# 92 – 4-Signal-Funktionsgrenzen-Konsens & `strip --strip-all`-Überlebensnachweis

Dieses Dokument beschreibt **RE-Lab Welle 31 (`re-pe-obf-custom-dispatcher-sync`)**: [`pe_func_boundary_consensus.py`](pe_func_boundary_consensus.py) gewinnt Funktionsstart-RVAs **vollständig symbolfrei** aus `4` unabhängigen PE64-Signalen (`0 glob/rglob`, alle DLLs & Altmodule read-only) und misst Precision, Recall und F1 gegen das read-only `x86_64-w64-mingw32-nm`-Orakel (**nur** zur Bewertung, niemals als Signal!):

- **`S1`:** **Export Directory** (Code-Exporte in `.text`, ohne Forwarder),
- **`S2`:** **`.pdata`** (`RUNTIME_FUNCTION.BeginAddress`),
- **`S3`:** **Direkte `call rel32`-Ziele** in `.text` (via `Capstone 5`, optional Stdlib-`0xE8`-Fallback mit `--no-venv`),
- **`S4`:** **`.reloc` `DIR64`-Codezeiger** (VTables, TLS-Callbacks, CRT-Handler).

## 1. CLI-Verwendung

```bash
# Vollständiger Lauf über alle 8 festen DLLs inkl. strip --strip-all Nachweis
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_func_boundary_consensus.py --summary --strip-check

# Maschinenlesbares JSON & reiner Stdlib-Fallback (0xE8-Scan)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_func_boundary_consensus.py --summary --strip-check --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_func_boundary_consensus.py --no-venv --summary

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_func_boundary_consensus.py -v
```

## 2. Micro-P/R/F1 über `8` feste DLLs (`GT = 569` `.text`-Symbole, `Capstone 5.0.7`)

| Signal | `TP` | `FP` | `FN` | `Precision` | `Recall` | `F1` |
|---|---:|---:|---:|---:|---:|---:|
| `S1_exports` | `41` | `0` | `528` | **`1.0000`** | `0.0721` | `0.1344` |
| `S2_pdata` | `331` | `16*` | `238` | `0.9539` | `0.5817` | `0.7227` |
| `S3_calls` (`Capstone 5`) | `248` | **`0`** | `321` | **`1.0000`** | `0.4359` | `0.6071` |
| `S4_reloc_dir64` | `40` | `0` | `529` | **`1.0000`** | `0.0703` | `0.1314` |
| **`UNION` (`S1∪S2∪S3∪S4`)** | **`445`** | `16*` | `124†` | **`0.9653`** | **`0.7821`** | **`0.8641`** |
| **`CONSENSUS_GE2` (`>= 2` Signale)** | `202` | **`0`** | `367` | **`1.0000`** | `0.3550` | `0.5240` |

> **Ehrliche Fehleranalyse:**
> - **`*` Alle `16` scheinbaren False Positives (`2` je DLL):** `0x1340` und `0x1350` sind echte `.pdata`-Einträge für `.weak.__register_frame_info.hmod_libgcc` und `.weak.__deregister_frame_info.hmod_libgcc`, die der `nm`-Ground-Truth-Filter über `.weak.` ausgeschlossen hat — **keine** echten Fehlalarme!
> - **`†` Alle `124` False Negatives (`missed_in_union`):** **0 reale Fach-/User-Funktionen verpasst!** Sämtliche `124` fehlenden Einträge sind unaufgerufene `jmp [rip+...]`-IAT-Thunks, da GCC `-O2` Importe direkt über `call [rip+__imp_...]` adressiert.
> - **Capstone 5 vs. naiver `0xE8`-Byte-Scan (`--no-venv`):** Der rohe `0xE8`-Scan erzeugt `4` Mid-Instruction-False-Positives (`S3 Prec=0.9841`), während **Capstone 5 exakt `0` FP (`Prec=1.0000`)** liefert.

## 3. Pro-DLL-Ergebnisse (inkl. `S4`-Stärke auf VTables & TLS)

| DLL | `GT` | `S1` (`TP/FP`) | `S2` (`TP/FP`) | `S3` (`TP/FP`) | `S4` (`TP/FP`) | `UNION F1` |
|---|---:|---|---|---|---|---:|
| `vmp_c_demo_sdk.dll` | `89` | `10/0` | `47/2` | `34/0` | `4/0` | `0.8182` |
| [`obf_bench.dll`](obf_bench.dll) | `69` | `6/0` | `41/2` | `30/0` | `4/0` | `0.8730` |
| [`toy_stack_vm.dll`](toy_stack_vm.dll) | `71` | `8/0` | `43/2` | `32/0` | `4/0` | `0.8769` |
| [`toy_reg_vm.dll`](toy_reg_vm.dll) | `68` | `6/0` | `40/2` | `30/0` | `4/0` | `0.8710` |
| [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) | `66` | `2/0` | `38/2` | `31/0` | `4/0` | `0.8667` |
| **[`toy_vtable_demo.dll`](toy_vtable_demo.dll)** | `72` | `3/0` | `44/2` | `30/0` | **`10/0`** *(+6 VTable-Leaves!)* | **`0.8788`** |
| **[`toy_tls_demo.dll`](toy_tls_demo.dll)** | `67` | `2/0` | `39/2` | `30/0` | **`6/0`** *(+2 Custom-TLS!)* | `0.8689` |
| [`toy_eh_demo.dll`](toy_eh_demo.dll) | `67` | `4/0` | `39/2` | `31/0` | `4/0` | `0.8689` |

## 4. `strip --strip-all`-Überlebensnachweis (`TemporaryDirectory`, `Δ = 0`)

| DLL | Größe vor → nach | Reduktion | `UNION` | Symm. Differenz (`S1 / S2 / S3 / S4 / UNION / GE2`) | `delta_zero` |
|---|---:|---:|---:|---|---|
| `vmp_c_demo_sdk.dll` | `137.291 → 19.470 B` | `-85,8 %` | `65` | `0 / 0 / 0 / 0 / 0 / 0` | **`True`** |
| `toy_vtable_demo.dll` | `106.798 → 14.350 B` | `-86,6 %` | `60` | `0 / 0 / 0 / 0 / 0 / 0` | **`True`** |

## 5. Welle-30-Querverweise

- Welle-30-Berichte jetzt im Index ([`re_lab/README.md`](README.md)): [87_three_paradigm_devirt_comparison.md](87_three_paradigm_devirt_comparison.md) (3-Paradigmen-Devirt-Benchmark, `18/18` Z3-`unsat`) und [88_encrypted_bytecode_vm_devirt.md](88_encrypted_bytecode_vm_devirt.md) (Encrypted-Bytecode-VM & Wipe-Epoch-Extractor auf `toy_enc_vm_demo.dll`).
- Verwandte Bausteine: [47_x64_unwind_info_and_stack_frames.md](47_x64_unwind_info_and_stack_frames.md), [67_capstone_cfg_and_xref_crosscheck.md](67_capstone_cfg_and_xref_crosscheck.md), [85_unicorn_indirect_call_and_vtable_recovery.md](85_unicorn_indirect_call_and_vtable_recovery.md).
